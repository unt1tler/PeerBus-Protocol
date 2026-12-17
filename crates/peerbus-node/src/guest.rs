use crate::{
    error::{NodeError, NodeResult},
    invite::InviteTicket,
    nat::{detect_local_endpoints, discover_public_addr_via_stun},
    relay::{connect_relay_ws, format_socket_addrs, parse_socket_addrs, RelayControlMsg},
    tun::TunIO,
    wire::{
        HandshakeAckPayload, HandshakeChallengePayload, HandshakeHelloPayload,
        HandshakeInitPayload, HandshakeRejectPayload, KickedPayload, PeerDirectoryChunkPayload,
        PeerDirectoryPayload, PingPayload, PongPayload,
    },
};
use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use peerbus_proto::{
    crypto::{compute_password_proof, hash_lobby_password, EphemeralKeypair, SessionKeys},
    identity::{verify_peer_signature, PeerIdentity},
    lobby::{ConnectedPeerInfo, LobbyInfo},
    packet::{
        is_lan_broadcast_or_multicast, parse_ipv4_endpoints, FrameHeader, FrameKind, HEADER_LEN,
        VIRTUAL_MTU,
    },
};
use serde::Serialize;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, RwLock,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::oneshot,
    task::JoinHandle,
};
use tokio_tungstenite::{tungstenite::Message, MaybeTlsStream, WebSocketStream};

const HANDSHAKE_ATTEMPTS: usize = 3;
const HANDSHAKE_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(800);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(4);
const HOST_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
const RELAY_STEP_TIMEOUT: Duration = Duration::from_secs(3);

type RelayWs = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Clone, Debug)]
pub struct GuestConfig {
    pub ticket: InviteTicket,
    pub password: Option<String>,
    pub bind_addr: SocketAddr,
    pub relay_ws_url: Option<String>,
}

impl GuestConfig {
    pub fn from_invite(ticket: InviteTicket, password: Option<String>) -> Self {
        let ipv6_only = !ticket.endpoints.iter().any(|e| e.is_ipv4())
            && ticket.endpoints.iter().any(|e| e.is_ipv6());
        let bind_addr = if ipv6_only {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        Self {
            ticket,
            password,
            bind_addr,
            relay_ws_url: None,
        }
    }

    pub fn with_relay_ws_url(mut self, url: impl Into<String>) -> Self {
        let trimmed = url.into().trim().to_owned();
        self.relay_ws_url = (!trimmed.is_empty()).then_some(trimmed);
        self
    }
}

struct GuestSnapshot {
    lobby_info: LobbyInfo,
    peers: Vec<ConnectedPeerInfo>,
    ping_ms: Option<u32>,
    disconnect_reason: Option<String>,
}

pub struct GuestHandle {
    assigned_slot: u16,
    assigned_ip: Ipv4Addr,
    host_ip: Ipv4Addr,
    subnet_mask: Ipv4Addr,
    connected: Arc<AtomicBool>,
    snapshot: Arc<RwLock<GuestSnapshot>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl GuestHandle {
    pub fn assigned_slot(&self) -> u16 {
        self.assigned_slot
    }

    pub fn assigned_ip(&self) -> Ipv4Addr {
        self.assigned_ip
    }

    pub fn host_ip(&self) -> Ipv4Addr {
        self.host_ip
    }

    pub fn subnet_mask(&self) -> Ipv4Addr {
        self.subnet_mask
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    pub fn lobby_info(&self) -> LobbyInfo {
        self.snapshot.read().unwrap().lobby_info.clone()
    }

    pub fn peers(&self) -> Vec<ConnectedPeerInfo> {
        self.snapshot.read().unwrap().peers.clone()
    }

    pub fn ping_ms(&self) -> Option<u32> {
        self.snapshot.read().unwrap().ping_ms
    }

    pub fn disconnect_reason(&self) -> Option<String> {
        self.snapshot.read().unwrap().disconnect_reason.clone()
    }

    pub async fn disconnect(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

pub struct GuestNode;

impl GuestNode {
    pub async fn connect(
        identity: PeerIdentity,
        config: GuestConfig,
        tun: TunIO,
    ) -> NodeResult<GuestHandle> {
        let sock = Arc::new(UdpSocket::bind(config.bind_addr).await?);
        let sock_local = sock.local_addr()?;
        let sock_v4 = sock_local.is_ipv4();
        let guest_eph = EphemeralKeypair::generate();
        let now = unix_now();
        let ed_pub = identity.verifying_key_bytes();

        let hello_signable = HandshakeHelloPayload::signable_bytes(
            &identity.peer_id,
            &identity.display_name,
            &ed_pub,
            &guest_eph.public,
            now,
        );
        let hello = HandshakeHelloPayload {
            peer_id: identity.peer_id.clone(),
            display_name: identity.display_name.clone(),
            ed25519_pub: ed_pub,
            x25519_pub: guest_eph.public,
            timestamp: now,
            signature: identity.sign(&hello_signable).to_vec(),
        };

        let mut udp_endpoints: Vec<SocketAddr> = config
            .ticket
            .endpoints
            .iter()
            .copied()
            .filter(|ep| ep.is_ipv4() == sock_v4)
            .collect();
        let mut ws_opt = match config.relay_ws_url.as_deref() {
            Some(url) => connect_relay_ws(url).await,
            None => None,
        };
        let mut host_offline_via_relay = false;

        if let Some(ref mut ws) = ws_opt {
            let mut guest_eps: Vec<SocketAddr> = detect_local_endpoints(sock_local.port())
                .into_iter()
                .filter(|ep| ep.is_ipv4() == sock_v4)
                .collect();
            if sock_v4 {
                if let Some(stun) = discover_public_addr_via_stun(&sock, Duration::from_millis(500)).await {
                    if !guest_eps.contains(&stun) {
                        guest_eps.insert(0, stun);
                    }
                }
            }
            let punch_msg = RelayControlMsg::Punch {
                conn_id: None,
                peer_id: Some(identity.peer_id.0.clone()),
                endpoints: format_socket_addrs(&guest_eps),
            };
            if let Ok(txt) = serde_json::to_string(&punch_msg) {
                let _ = ws.send(Message::Text(txt.into())).await;
            }

            let ack_deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
            loop {
                let rem = ack_deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                match tokio::time::timeout(rem, ws.next()).await {
                    Ok(Some(Ok(Message::Text(txt)))) => {
                        if let Ok(ctrl) = serde_json::from_str::<RelayControlMsg>(&txt) {
                            match ctrl {
                                RelayControlMsg::PunchAck { host_endpoints, .. } => {
                                    for ep in parse_socket_addrs(&host_endpoints) {
                                        if ep.is_ipv4() == sock_v4 && !udp_endpoints.contains(&ep) {
                                            udp_endpoints.push(ep);
                                        }
                                    }
                                    break;
                                }
                                RelayControlMsg::HostOffline | RelayControlMsg::HostClosed => {
                                    host_offline_via_relay = true;
                                    ws_opt = None;
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                    Ok(Some(Ok(Message::Ping(d)))) => {
                        let _ = ws.send(Message::Pong(d)).await;
                    }
                    Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => {
                        ws_opt = None;
                        break;
                    }
                    Ok(_) | Err(_) => break,
                }
            }
        }

        let mut buf = vec![0u8; 32768];
        let mut challenge_opt: Option<(HandshakeChallengePayload, SocketAddr)> = None;
        let attempts = if ws_opt.is_some() { 2 } else { HANDSHAKE_ATTEMPTS };
        let attempt_timeout = if ws_opt.is_some() {
            Duration::from_millis(650)
        } else {
            HANDSHAKE_ATTEMPT_TIMEOUT
        };

        'attempts: for _ in 0..attempts {
            for &endpoint in &udp_endpoints {
                let _ = send_cleartext_json(&sock, endpoint, FrameKind::HandshakeHello, &hello).await;
            }
            let deadline = tokio::time::Instant::now() + attempt_timeout;
            loop {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
                    Ok(Ok((len, from))) => {
                        if let Ok(hdr) = FrameHeader::decode(&buf[..len]) {
                            if hdr.kind == FrameKind::HandshakeChallenge {
                                if let Ok(ch) = serde_json::from_slice::<HandshakeChallengePayload>(
                                    &buf[HEADER_LEN..len],
                                ) {
                                    if verify_challenge(&ch, &config.ticket) {
                                        challenge_opt = Some((ch, from));
                                        break 'attempts;
                                    }
                                }
                            }
                        }
                    }
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Ok(Err(_)) | Err(_) => break,
                }
            }
        }

        if let Some((challenge, mut host_addr)) = challenge_opt {
            let init = build_init_payload(
                &identity,
                &ed_pub,
                &guest_eph.public,
                &challenge,
                &config,
            );
            let mut session_keys = guest_eph
                .derive_session(&challenge.host_x25519_pub, &config.ticket.lobby_id, true)?;

            let mut ack_opt: Option<HandshakeAckPayload> = None;
            for _ in 0..attempts {
                if send_cleartext_json(&sock, host_addr, FrameKind::HandshakeInit, &init)
                    .await
                    .is_err()
                {
                    break;
                }
                let deadline = tokio::time::Instant::now() + attempt_timeout;
                loop {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
                        Ok(Ok((len, from))) => {
                            let Ok(hdr) = FrameHeader::decode(&buf[..len]) else {
                                continue;
                            };
                            match hdr.kind {
                                FrameKind::HandshakeReject if from == host_addr => {
                                    if let Ok(rej) =
                                        serde_json::from_slice::<HandshakeRejectPayload>(
                                            &buf[HEADER_LEN..len],
                                        )
                                    {
                                        return Err(NodeError::HandshakeRejected(rej.reason));
                                    }
                                }
                                FrameKind::HandshakeAck => {
                                    if let Ok(plain) = session_keys.open(
                                        hdr.seq,
                                        &buf[..HEADER_LEN],
                                        &buf[HEADER_LEN..len],
                                    ) {
                                        if let Ok(ack) =
                                            serde_json::from_slice::<HandshakeAckPayload>(&plain)
                                        {
                                            host_addr = from;
                                            ack_opt = Some(ack);
                                            break;
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                        Ok(Err(_)) | Err(_) => break,
                    }
                }
                if ack_opt.is_some() {
                    break;
                }
            }

            if let Some(ack) = ack_opt {
                drop(ws_opt);
                return spawn_guest_session(
                    GuestTransport::Udp { sock, host_addr },
                    ack,
                    session_keys,
                    tun,
                );
            }
        }

        let Some(mut ws) = ws_opt else {
            return Err(if host_offline_via_relay {
                NodeError::Kicked("lobby is offline or host disconnected".into())
            } else {
                NodeError::Timeout
            });
        };

        let relay_eph = EphemeralKeypair::generate();
        let relay_now = unix_now();
        let relay_hello_signable = HandshakeHelloPayload::signable_bytes(
            &identity.peer_id,
            &identity.display_name,
            &ed_pub,
            &relay_eph.public,
            relay_now,
        );
        let relay_hello = HandshakeHelloPayload {
            peer_id: identity.peer_id.clone(),
            display_name: identity.display_name.clone(),
            ed25519_pub: ed_pub,
            x25519_pub: relay_eph.public,
            timestamp: relay_now,
            signature: identity.sign(&relay_hello_signable).to_vec(),
        };

        let hello_pkt = encode_cleartext_json(FrameKind::HandshakeHello, &relay_hello)?;
        ws.send(Message::Binary(hello_pkt.into()))
            .await
            .map_err(|_| NodeError::Timeout)?;

        let challenge = recv_relay_challenge(&mut ws, &config.ticket).await?;

        let init = build_init_payload(
            &identity,
            &ed_pub,
            &relay_eph.public,
            &challenge,
            &config,
        );
        let mut session_keys = relay_eph
            .derive_session(&challenge.host_x25519_pub, &config.ticket.lobby_id, true)?;

        let init_pkt = encode_cleartext_json(FrameKind::HandshakeInit, &init)?;
        ws.send(Message::Binary(init_pkt.into()))
            .await
            .map_err(|_| NodeError::Timeout)?;

        let ack = recv_relay_ack(&mut ws, &mut session_keys).await?;
        let (ws_sink, ws_stream) = ws.split();
        spawn_guest_session(
            GuestTransport::Relay { ws_sink, ws_stream },
            ack,
            session_keys,
            tun,
        )
    }
}

fn spawn_guest_session(
    transport: GuestTransport,
    ack: HandshakeAckPayload,
    session_keys: SessionKeys,
    tun: TunIO,
) -> NodeResult<GuestHandle> {
    let assigned_slot = ack.assigned_slot;
    let assigned_ip = ack.assigned_ip;
    let host_ip = ack.host_ip;
    let subnet_mask = ack.subnet_mask;
    let initial_dir_batch = ack.dir_batch_id.unwrap_or(0);

    let connected = Arc::new(AtomicBool::new(true));
    let snapshot = Arc::new(RwLock::new(GuestSnapshot {
        lobby_info: ack.lobby_info,
        peers: ack.peers,
        ping_ms: None,
        disconnect_reason: None,
    }));
    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let task = tokio::spawn(run_guest(
        transport,
        assigned_slot,
        assigned_ip,
        subnet_mask,
        initial_dir_batch,
        session_keys,
        tun,
        connected.clone(),
        snapshot.clone(),
        shutdown_rx,
    ));

    Ok(GuestHandle {
        assigned_slot,
        assigned_ip,
        host_ip,
        subnet_mask,
        connected,
        snapshot,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}

fn build_init_payload(
    identity: &PeerIdentity,
    ed_pub: &[u8; 32],
    x25519_pub: &[u8; 32],
    challenge: &HandshakeChallengePayload,
    config: &GuestConfig,
) -> HandshakeInitPayload {
    let password_proof = config
        .password
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|pw| {
            let hash = hash_lobby_password(&config.ticket.lobby_id, pw);
            compute_password_proof(&hash, &challenge.challenge_nonce)
        });

    let init_signable = HandshakeInitPayload::signable_bytes(
        &identity.peer_id,
        &identity.display_name,
        ed_pub,
        x25519_pub,
        &challenge.challenge_nonce,
        &challenge.cookie,
        password_proof.as_ref(),
    );
    HandshakeInitPayload {
        peer_id: identity.peer_id.clone(),
        display_name: identity.display_name.clone(),
        ed25519_pub: *ed_pub,
        x25519_pub: *x25519_pub,
        challenge_nonce: challenge.challenge_nonce,
        cookie: challenge.cookie,
        password_proof,
        signature: identity.sign(&init_signable).to_vec(),
    }
}

async fn recv_relay_challenge(
    ws: &mut RelayWs,
    ticket: &InviteTicket,
) -> NodeResult<HandshakeChallengePayload> {
    let deadline = tokio::time::Instant::now() + RELAY_STEP_TIMEOUT;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(NodeError::Timeout);
        }
        match tokio::time::timeout(rem, ws.next()).await {
            Ok(Some(Ok(Message::Binary(bin)))) => {
                if let Ok(hdr) = FrameHeader::decode(&bin) {
                    if hdr.kind == FrameKind::HandshakeChallenge {
                        if let Ok(ch) = serde_json::from_slice::<HandshakeChallengePayload>(
                            &bin[HEADER_LEN..],
                        ) {
                            if verify_challenge(&ch, ticket) {
                                return Ok(ch);
                            }
                        }
                    }
                }
            }
            Ok(Some(Ok(Message::Text(txt)))) => {
                if let Ok(RelayControlMsg::HostOffline | RelayControlMsg::HostClosed) =
                    serde_json::from_str::<RelayControlMsg>(&txt)
                {
                    return Err(NodeError::Kicked("lobby is offline or host disconnected".into()));
                }
            }
            Ok(Some(Ok(Message::Ping(d)))) => {
                let _ = ws.send(Message::Pong(d)).await;
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => {
                return Err(NodeError::TunnelClosed);
            }
            Err(_) => return Err(NodeError::Timeout),
            Ok(_) => {}
        }
    }
}

async fn recv_relay_ack(
    ws: &mut RelayWs,
    session_keys: &mut SessionKeys,
) -> NodeResult<HandshakeAckPayload> {
    let deadline = tokio::time::Instant::now() + RELAY_STEP_TIMEOUT;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(NodeError::Timeout);
        }
        match tokio::time::timeout(rem, ws.next()).await {
            Ok(Some(Ok(Message::Binary(bin)))) => {
                let Ok(hdr) = FrameHeader::decode(&bin) else {
                    continue;
                };
                match hdr.kind {
                    FrameKind::HandshakeReject => {
                        if let Ok(rej) =
                            serde_json::from_slice::<HandshakeRejectPayload>(&bin[HEADER_LEN..])
                        {
                            return Err(NodeError::HandshakeRejected(rej.reason));
                        }
                    }
                    FrameKind::HandshakeAck => {
                        if let Ok(plain) = session_keys.open(
                            hdr.seq,
                            &bin[..HEADER_LEN],
                            &bin[HEADER_LEN..],
                        ) {
                            if let Ok(ack) = serde_json::from_slice::<HandshakeAckPayload>(&plain) {
                                return Ok(ack);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Some(Ok(Message::Text(txt)))) => {
                if let Ok(RelayControlMsg::HostOffline | RelayControlMsg::HostClosed) =
                    serde_json::from_str::<RelayControlMsg>(&txt)
                {
                    return Err(NodeError::Kicked("lobby is offline or host disconnected".into()));
                }
            }
            Ok(Some(Ok(Message::Ping(d)))) => {
                let _ = ws.send(Message::Pong(d)).await;
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => {
                return Err(NodeError::TunnelClosed);
            }
            Err(_) => return Err(NodeError::Timeout),
            Ok(_) => {}
        }
    }
}

fn verify_challenge(ch: &HandshakeChallengePayload, ticket: &InviteTicket) -> bool {
    if ch.lobby_id != ticket.lobby_id
        || ch.host_peer_id != ticket.host_peer_id
        || ch.host_ed25519_pub != ticket.host_ed25519_pub
    {
        return false;
    }
    let Ok(sig): Result<[u8; 64], _> = ch.signature.clone().try_into() else {
        return false;
    };
    let signable = HandshakeChallengePayload::signable_bytes(
        &ch.lobby_id,
        &ch.cookie,
        &ch.challenge_nonce,
        &ch.host_peer_id,
        &ch.host_x25519_pub,
    );
    verify_peer_signature(&ch.host_peer_id, &ch.host_ed25519_pub, &signable, &sig).is_ok()
}

enum GuestTransport {
    Udp {
        sock: Arc<UdpSocket>,
        host_addr: SocketAddr,
    },
    Relay {
        ws_sink: SplitSink<RelayWs, Message>,
        ws_stream: SplitStream<RelayWs>,
    },
}

enum InboundEvent {
    Frame {
        bytes: Vec<u8>,
        udp_from: Option<SocketAddr>,
    },
    WsPing(Vec<u8>),
    Closed(Option<&'static str>),
}

impl GuestTransport {
    async fn send_packet(&mut self, pkt: Vec<u8>) -> NodeResult<()> {
        match self {
            GuestTransport::Udp { sock, host_addr } => {
                sock.send_to(&pkt, *host_addr).await?;
            }
            GuestTransport::Relay { ws_sink, .. } => {
                ws_sink
                    .send(Message::Binary(pkt.into()))
                    .await
                    .map_err(|_| NodeError::TunnelClosed)?;
            }
        }
        Ok(())
    }

    async fn close(&mut self) {
        if let GuestTransport::Relay { ws_sink, .. } = self {
            let _ = ws_sink.send(Message::Close(None)).await;
        }
    }
}

struct DirectoryAssembler {
    batch_id: u64,
    completed_batch_id: u64,
    total_chunks: u16,
    lobby_info: Option<LobbyInfo>,
    chunks: Vec<Option<Vec<ConnectedPeerInfo>>>,
}

impl DirectoryAssembler {
    fn new(initial_batch_id: u64) -> Self {
        Self {
            batch_id: initial_batch_id,
            completed_batch_id: initial_batch_id,
            total_chunks: 0,
            lobby_info: None,
            chunks: Vec::new(),
        }
    }

    fn mark_completed(&mut self, batch_id: u64) {
        if batch_id > self.completed_batch_id {
            self.completed_batch_id = batch_id;
        }
        if batch_id > self.batch_id {
            self.batch_id = batch_id;
            self.total_chunks = 0;
            self.lobby_info = None;
            self.chunks.clear();
        }
    }

    fn completed_batch(&self) -> Option<u64> {
        (self.completed_batch_id > 0).then_some(self.completed_batch_id)
    }

    fn ingest(
        &mut self,
        chunk: PeerDirectoryChunkPayload,
    ) -> Option<(Option<LobbyInfo>, Vec<ConnectedPeerInfo>)> {
        if chunk.total_chunks == 0 || chunk.chunk_index >= chunk.total_chunks {
            return None;
        }
        if chunk.batch_id < self.batch_id {
            return None;
        }
        if chunk.batch_id > self.batch_id {
            self.batch_id = chunk.batch_id;
            self.total_chunks = chunk.total_chunks;
            self.lobby_info = None;
            self.chunks = vec![None; chunk.total_chunks as usize];
        } else if self.chunks.len() != chunk.total_chunks as usize {
            self.total_chunks = chunk.total_chunks;
            self.chunks = vec![None; chunk.total_chunks as usize];
        }
        if let Some(info) = chunk.lobby_info {
            self.lobby_info = Some(info);
        }
        let idx = chunk.chunk_index as usize;
        if idx < self.chunks.len() {
            self.chunks[idx] = Some(chunk.peers);
        }
        if self.chunks.iter().all(Option::is_some) {
            let mut merged = Vec::new();
            for part in self.chunks.drain(..).flatten() {
                merged.extend(part);
            }
            merged.sort_by_key(|p| p.peer_slot);
            self.total_chunks = 0;
            self.completed_batch_id = self.batch_id;
            return Some((self.lobby_info.take(), merged));
        }
        None
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_guest(
    mut transport: GuestTransport,
    slot: u16,
    assigned_ip: Ipv4Addr,
    subnet_mask: Ipv4Addr,
    initial_dir_batch: u64,
    mut keys: SessionKeys,
    mut tun: TunIO,
    connected: Arc<AtomicBool>,
    snapshot: Arc<RwLock<GuestSnapshot>>,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    let subnet_net = Ipv4Addr::from(u32::from(assigned_ip) & u32::from(subnet_mask));
    let mut recv_buf = vec![0u8; 32768];
    let mut ticker = tokio::time::interval(KEEPALIVE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_host_rx = tokio::time::Instant::now();
    let mut dir_asm = DirectoryAssembler::new(initial_dir_batch);

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                let _ = send_guest_encrypted(&mut transport, slot, &mut keys, FrameKind::Disconnect, &[]).await;
                transport.close().await;
                break;
            }
            inbound = recv_inbound_event(&mut transport, &mut recv_buf) => {
                let (frame, udp_from) = match inbound {
                    InboundEvent::Frame { bytes, udp_from } => (bytes, udp_from),
                    InboundEvent::WsPing(data) => {
                        if let GuestTransport::Relay { ref mut ws_sink, .. } = transport {
                            if ws_sink.send(Message::Pong(data.into())).await.is_err() {
                                snapshot.write().unwrap().disconnect_reason = Some("relay disconnected".into());
                                break;
                            }
                        }
                        continue;
                    }
                    InboundEvent::Closed(reason) => {
                        if let Some(msg) = reason {
                            snapshot.write().unwrap().disconnect_reason = Some(msg.into());
                        }
                        break;
                    }
                };
                let Ok(header) = FrameHeader::decode(&frame) else {
                    continue;
                };
                if header.peer_slot != slot {
                    continue;
                }
                let Ok(plaintext) = keys.open(header.seq, &frame[..HEADER_LEN], &frame[HEADER_LEN..]) else {
                    continue;
                };
                if let (Some(from), GuestTransport::Udp { ref mut host_addr, .. }) = (udp_from, &mut transport) {
                    if *host_addr != from {
                        *host_addr = from;
                    }
                }
                last_host_rx = tokio::time::Instant::now();

                match header.kind {
                    FrameKind::UnicastIp | FrameKind::BroadcastIp => {
                        if plaintext.len() <= VIRTUAL_MTU {
                            if let Some((src, dst)) = parse_ipv4_endpoints(&plaintext) {
                                if src != assigned_ip
                                    && (dst == assigned_ip
                                        || is_lan_broadcast_or_multicast(dst, subnet_net, subnet_mask))
                                {
                                    let _ = tun.tx_to_os.try_send(plaintext);
                                }
                            }
                        }
                    }
                    FrameKind::Ping => {
                        if let Ok(ping) = serde_json::from_slice::<PingPayload>(&plaintext) {
                            let pong = PongPayload {
                                echoed_ms: ping.sent_at_ms,
                                acked_directory_gen: dir_asm.completed_batch(),
                            };
                            if let Ok(bytes) = serde_json::to_vec(&pong) {
                                let _ = send_guest_encrypted(&mut transport, slot, &mut keys, FrameKind::Pong, &bytes).await;
                            }
                        }
                    }
                    FrameKind::Pong => {
                        if let Ok(pong) = serde_json::from_slice::<PongPayload>(&plaintext) {
                            let rtt = unix_millis().saturating_sub(pong.echoed_ms).min(u32::MAX as u64) as u32;
                            snapshot.write().unwrap().ping_ms = Some(rtt);
                        }
                    }
                    FrameKind::PeerDirectory => {
                        if let Ok(dir) = serde_json::from_slice::<PeerDirectoryPayload>(&plaintext) {
                            if let Some(batch_id) = dir.batch_id {
                                dir_asm.mark_completed(batch_id);
                            }
                            let mut guard = snapshot.write().unwrap();
                            guard.lobby_info = dir.lobby_info;
                            guard.peers = dir.peers;
                        }
                    }
                    FrameKind::PeerDirectoryChunk => {
                        if let Ok(chunk) =
                            serde_json::from_slice::<PeerDirectoryChunkPayload>(&plaintext)
                        {
                            if let Some((maybe_info, peers)) = dir_asm.ingest(chunk) {
                                let mut guard = snapshot.write().unwrap();
                                if let Some(info) = maybe_info {
                                    guard.lobby_info = info;
                                }
                                guard.peers = peers;
                            }
                        }
                    }
                    FrameKind::Kicked => {
                        let reason = serde_json::from_slice::<KickedPayload>(&plaintext)
                            .map(|k| k.reason)
                            .unwrap_or_else(|_| "disconnected by host".into());
                        snapshot.write().unwrap().disconnect_reason = Some(reason);
                        break;
                    }
                    FrameKind::Keepalive => {}
                    _ => {}
                }
            }
            tun_pkt = tun.rx_from_os.recv() => {
                let Some(pkt) = tun_pkt else { break };
                if pkt.len() > VIRTUAL_MTU {
                    continue;
                }
                let Some((src, dst)) = parse_ipv4_endpoints(&pkt) else {
                    continue;
                };
                if src != assigned_ip {
                    continue;
                }
                let kind = if is_lan_broadcast_or_multicast(dst, subnet_net, subnet_mask) {
                    FrameKind::BroadcastIp
                } else {
                    FrameKind::UnicastIp
                };
                let _ = send_guest_encrypted(&mut transport, slot, &mut keys, kind, &pkt).await;
            }
            _ = ticker.tick() => {
                if last_host_rx.elapsed() > HOST_IDLE_TIMEOUT {
                    snapshot.write().unwrap().disconnect_reason = Some("host timed out".into());
                    break;
                }
                let ping = PingPayload { sent_at_ms: unix_millis() };
                if let Ok(bytes) = serde_json::to_vec(&ping) {
                    let _ = send_guest_encrypted(&mut transport, slot, &mut keys, FrameKind::Ping, &bytes).await;
                } else {
                    let _ = send_guest_encrypted(&mut transport, slot, &mut keys, FrameKind::Keepalive, &[]).await;
                }
            }
        }
    }

    connected.store(false, Ordering::Release);
}

async fn recv_inbound_event(
    transport: &mut GuestTransport,
    udp_buf: &mut [u8],
) -> InboundEvent {
    match transport {
        GuestTransport::Udp { sock, .. } => loop {
            match sock.recv_from(udp_buf).await {
                Ok((len, from)) => {
                    return InboundEvent::Frame {
                        bytes: udp_buf[..len].to_vec(),
                        udp_from: Some(from),
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(_) => return InboundEvent::Closed(Some("udp socket error")),
            }
        },
        GuestTransport::Relay { ws_stream, .. } => loop {
            match ws_stream.next().await {
                Some(Ok(Message::Binary(bin))) => {
                    return InboundEvent::Frame {
                        bytes: bin.to_vec(),
                        udp_from: None,
                    };
                }
                Some(Ok(Message::Ping(d))) => return InboundEvent::WsPing(d.to_vec()),
                Some(Ok(Message::Text(txt))) => {
                    if let Ok(RelayControlMsg::HostClosed | RelayControlMsg::HostOffline) =
                        serde_json::from_str::<RelayControlMsg>(&txt)
                    {
                        return InboundEvent::Closed(Some("host closed lobby"));
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                    return InboundEvent::Closed(Some("relay disconnected"));
                }
                _ => {}
            }
        },
    }
}

fn encode_cleartext_json<T: Serialize>(kind: FrameKind, payload: &T) -> NodeResult<Vec<u8>> {
    let body = serde_json::to_vec(payload)?;
    let header = FrameHeader {
        kind,
        flags: 0,
        peer_slot: 0,
        seq: 0,
    };
    let mut pkt = Vec::with_capacity(HEADER_LEN + body.len());
    pkt.extend_from_slice(&header.encode());
    pkt.extend_from_slice(&body);
    Ok(pkt)
}

async fn send_cleartext_json<T: Serialize>(
    sock: &UdpSocket,
    addr: SocketAddr,
    kind: FrameKind,
    payload: &T,
) -> NodeResult<()> {
    let pkt = encode_cleartext_json(kind, payload)?;
    sock.send_to(&pkt, addr).await?;
    Ok(())
}

async fn send_guest_encrypted(
    transport: &mut GuestTransport,
    slot: u16,
    keys: &mut SessionKeys,
    kind: FrameKind,
    plaintext: &[u8],
) -> NodeResult<()> {
    let seq = keys.next_tx_seq();
    let header = FrameHeader {
        kind,
        flags: 0,
        peer_slot: slot,
        seq,
    };
    let hdr_bytes = header.encode();
    let (used_seq, ciphertext) = keys.seal(&hdr_bytes, plaintext)?;
    debug_assert_eq!(used_seq, seq);
    let mut pkt = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    pkt.extend_from_slice(&hdr_bytes);
    pkt.extend_from_slice(&ciphertext);
    transport.send_packet(pkt).await
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
