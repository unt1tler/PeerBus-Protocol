use crate::{
    error::{NodeError, NodeResult},
    invite::InviteTicket,
    tun::TunIO,
    wire::{
        HandshakeAckPayload, HandshakeChallengePayload, HandshakeHelloPayload,
        HandshakeInitPayload, HandshakeRejectPayload, KickedPayload, PeerDirectoryPayload,
        PingPayload, PongPayload,
    },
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
    net::UdpSocket,
    sync::oneshot,
    task::JoinHandle,
};

const HANDSHAKE_ATTEMPTS: usize = 3;
const HANDSHAKE_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(800);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(4);
const HOST_IDLE_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Debug)]
pub struct GuestConfig {
    pub ticket: InviteTicket,
    pub password: Option<String>,
    pub bind_addr: SocketAddr,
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
        }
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

        let mut buf = vec![0u8; 32768];
        let mut challenge_opt: Option<(HandshakeChallengePayload, SocketAddr)> = None;

        'attempts: for _ in 0..HANDSHAKE_ATTEMPTS {
            for &endpoint in &config.ticket.endpoints {
                let _ = send_cleartext_json(&sock, endpoint, FrameKind::HandshakeHello, &hello).await;
            }
            let deadline = tokio::time::Instant::now() + HANDSHAKE_ATTEMPT_TIMEOUT;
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
                    Ok(Err(_)) => continue,
                    Err(_) => break,
                }
            }
        }

        let (challenge, mut host_addr) = challenge_opt.ok_or(NodeError::Timeout)?;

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
            &ed_pub,
            &guest_eph.public,
            &challenge.challenge_nonce,
            &challenge.cookie,
            password_proof.as_ref(),
        );
        let init = HandshakeInitPayload {
            peer_id: identity.peer_id.clone(),
            display_name: identity.display_name.clone(),
            ed25519_pub: ed_pub,
            x25519_pub: guest_eph.public,
            challenge_nonce: challenge.challenge_nonce,
            cookie: challenge.cookie,
            password_proof,
            signature: identity.sign(&init_signable).to_vec(),
        };

        let mut session_keys =
            guest_eph.derive_session(&challenge.host_x25519_pub, &config.ticket.lobby_id, true);

        let mut ack_opt: Option<HandshakeAckPayload> = None;
        for _ in 0..HANDSHAKE_ATTEMPTS {
            send_cleartext_json(&sock, host_addr, FrameKind::HandshakeInit, &init).await?;
            let deadline = tokio::time::Instant::now() + HANDSHAKE_ATTEMPT_TIMEOUT;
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
                            FrameKind::HandshakeReject => {
                                if from == host_addr {
                                    if let Ok(rej) =
                                        serde_json::from_slice::<HandshakeRejectPayload>(
                                            &buf[HEADER_LEN..len],
                                        )
                                    {
                                        return Err(NodeError::HandshakeRejected(rej.reason));
                                    }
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
                    Ok(Err(_)) => continue,
                    Err(_) => break,
                }
            }
            if ack_opt.is_some() {
                break;
            }
        }

        let ack = ack_opt.ok_or(NodeError::Timeout)?;
        let assigned_slot = ack.assigned_slot;
        let assigned_ip = ack.assigned_ip;
        let host_ip = ack.host_ip;
        let subnet_mask = ack.subnet_mask;

        let connected = Arc::new(AtomicBool::new(true));
        let snapshot = Arc::new(RwLock::new(GuestSnapshot {
            lobby_info: ack.lobby_info,
            peers: ack.peers,
            ping_ms: None,
            disconnect_reason: None,
        }));
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        let task = tokio::spawn(run_guest(
            sock,
            host_addr,
            assigned_slot,
            assigned_ip,
            subnet_mask,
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

#[allow(clippy::too_many_arguments)]
async fn run_guest(
    sock: Arc<UdpSocket>,
    mut host_addr: SocketAddr,
    slot: u16,
    assigned_ip: Ipv4Addr,
    subnet_mask: Ipv4Addr,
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

    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                let _ = send_guest_encrypted(&sock, host_addr, slot, &mut keys, FrameKind::Disconnect, &[]).await;
                break;
            }
            udp_res = sock.recv_from(&mut recv_buf) => {
                let Ok((len, from)) = udp_res else { continue };
                let Ok(header) = FrameHeader::decode(&recv_buf[..len]) else {
                    continue;
                };
                if header.peer_slot != slot {
                    continue;
                }
                let Ok(plaintext) = keys.open(header.seq, &recv_buf[..HEADER_LEN], &recv_buf[HEADER_LEN..len]) else {
                    continue;
                };
                if host_addr != from {
                    host_addr = from;
                }
                last_host_rx = tokio::time::Instant::now();

                match header.kind {
                    FrameKind::UnicastIp | FrameKind::BroadcastIp => {
                        if plaintext.len() <= VIRTUAL_MTU && parse_ipv4_endpoints(&plaintext).is_some() {
                            let _ = tun.tx_to_os.try_send(plaintext);
                        }
                    }
                    FrameKind::Ping => {
                        if let Ok(ping) = serde_json::from_slice::<PingPayload>(&plaintext) {
                            let pong = PongPayload { echoed_ms: ping.sent_at_ms };
                            if let Ok(bytes) = serde_json::to_vec(&pong) {
                                let _ = send_guest_encrypted(&sock, host_addr, slot, &mut keys, FrameKind::Pong, &bytes).await;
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
                            let mut guard = snapshot.write().unwrap();
                            guard.lobby_info = dir.lobby_info;
                            guard.peers = dir.peers;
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
                let _ = send_guest_encrypted(&sock, host_addr, slot, &mut keys, kind, &pkt).await;
            }
            _ = ticker.tick() => {
                if last_host_rx.elapsed() > HOST_IDLE_TIMEOUT {
                    snapshot.write().unwrap().disconnect_reason = Some("host timed out".into());
                    break;
                }
                let ping = PingPayload { sent_at_ms: unix_millis() };
                if let Ok(bytes) = serde_json::to_vec(&ping) {
                    let _ = send_guest_encrypted(&sock, host_addr, slot, &mut keys, FrameKind::Ping, &bytes).await;
                } else {
                    let _ = send_guest_encrypted(&sock, host_addr, slot, &mut keys, FrameKind::Keepalive, &[]).await;
                }
            }
        }
    }

    connected.store(false, Ordering::Release);
}

async fn send_cleartext_json<T: Serialize>(
    sock: &UdpSocket,
    addr: SocketAddr,
    kind: FrameKind,
    payload: &T,
) -> NodeResult<()> {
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
    sock.send_to(&pkt, addr).await?;
    Ok(())
}

async fn send_guest_encrypted(
    sock: &UdpSocket,
    host_addr: SocketAddr,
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
    sock.send_to(&pkt, host_addr).await?;
    Ok(())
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
