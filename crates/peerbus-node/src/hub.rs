use crate::{
    error::{NodeError, NodeResult},
    invite::InviteTicket,
    nat::{
        detect_local_endpoints, discover_public_addr_via_stun, parse_stun_binding_response,
        resolve_stun_targets, send_stun_probes_to, NatReport, UpnpLease,
    },
    relay::{spawn_host_relay, HostRelayEvent, HostRelayOut, PUNCH_MARKER},
    tun::TunIO,
    wire::{
        HandshakeAckPayload, HandshakeChallengePayload, HandshakeHelloPayload,
        HandshakeInitPayload, HandshakeRejectPayload, KickedPayload, PeerDirectoryChunkPayload,
        PeerDirectoryPayload, PingPayload, PongPayload,
    },
};
use peerbus_proto::{
    crypto::{EphemeralKeypair, SessionKeys},
    identity::{verify_peer_signature, PeerId, PeerIdentity},
    lobby::{
        AccessControl, BlockEntry, ConnectedPeerInfo, GameDescriptor, LobbyInfo, LobbyVisibility,
        NatPathKind, SubnetAllocator, DEFAULT_SUBNET_MASK, DEFAULT_SUBNET_PREFIX,
    },
    packet::{
        is_lan_broadcast_or_multicast, parse_ipv4_endpoints, FrameHeader, FrameKind, HEADER_LEN,
        VIRTUAL_MTU,
    },
    ProtoError,
};
use rand::RngCore;
use serde::Serialize;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, RwLock as StdRwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

const MAX_PENDING_CHALLENGES: usize = 256;
const CHALLENGE_TTL: Duration = Duration::from_secs(15);
const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(20);
const TICK_INTERVAL: Duration = Duration::from_secs(2);
const DIRECTORY_PEERS_PER_CHUNK: usize = 4;
const COMPACT_ACK_PEER_LIMIT: usize = 4;
const LARGE_LOBBY_COALESCE_THRESHOLD: usize = 6;

#[derive(Clone, Debug)]
pub struct HostConfig {
    pub lobby_id: String,
    pub name: String,
    pub game: Option<GameDescriptor>,
    pub tags: Vec<String>,
    pub visibility: LobbyVisibility,
    pub password: Option<String>,
    pub max_players: u16,
    pub bind_addr: SocketAddr,
    pub subnet_prefix: [u8; 2],
    pub enable_stun: bool,
    pub enable_upnp: bool,
    pub relay_ws_url: Option<String>,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            lobby_id: format!("pb-{}", rand::random::<u32>()),
            name: String::new(),
            game: None,
            tags: Vec::new(),
            visibility: LobbyVisibility::Private,
            password: None,
            max_players: 8,
            bind_addr: "0.0.0.0:0".parse().unwrap(),
            subnet_prefix: DEFAULT_SUBNET_PREFIX,
            enable_stun: true,
            enable_upnp: true,
            relay_ws_url: None,
        }
    }
}

enum HostCommand {
    LobbyInfo(oneshot::Sender<LobbyInfo>),
    ConnectedPeers(oneshot::Sender<Vec<ConnectedPeerInfo>>),
    SetPassword(Option<String>, oneshot::Sender<()>),
    SetLocked(bool, oneshot::Sender<()>),
    SetVisibility(LobbyVisibility, oneshot::Sender<()>),
    SetWhitelistOnly(bool, oneshot::Sender<()>),
    AddWhitelist(PeerId, oneshot::Sender<()>),
    RemoveWhitelist(PeerId, oneshot::Sender<()>),
    Whitelist(oneshot::Sender<Vec<PeerId>>),
    Blocklist(oneshot::Sender<Vec<BlockEntry>>),
    KickPeer(PeerId, String, oneshot::Sender<bool>),
    BlockPeer(PeerId, String, oneshot::Sender<bool>),
    UnblockPeer(PeerId, oneshot::Sender<bool>),
    Shutdown(oneshot::Sender<()>),
}

struct PendingChallenge {
    keypair: EphemeralKeypair,
    challenge_nonce: [u8; 16],
    peer_id: PeerId,
    created_at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PeerTransport {
    Udp(SocketAddr),
    Relay(u32),
}

struct PendingPunchProbe {
    conn_ids: Vec<u32>,
    txn_ids: Vec<[u8; 12]>,
    deadline: tokio::time::Instant,
}

fn classify_nat_path(transport: PeerTransport, hint: NatPathKind) -> NatPathKind {
    match transport {
        PeerTransport::Relay(_) => NatPathKind::ManualRelay,
        PeerTransport::Udp(addr) => {
            if addr.ip().is_loopback() {
                NatPathKind::HostLocal
            } else if addr.is_ipv6() {
                NatPathKind::DirectIpv6
            } else {
                hint
            }
        }
    }
}

struct ConnectedSession {
    peer_id: PeerId,
    display_name: String,
    slot: u16,
    virtual_ip: Ipv4Addr,
    remote_addr: PeerTransport,
    keys: SessionKeys,
    nat_path: NatPathKind,
    ping_ms: Option<u32>,
    rx_bytes: u64,
    tx_bytes: u64,
    joined_at: u64,
    last_seen: Instant,
    last_dir_resend: Option<Instant>,
}

pub struct HostHandle {
    cmd_tx: mpsc::Sender<HostCommand>,
    local_addr: SocketAddr,
    nat_report: Arc<StdRwLock<NatReport>>,
    host_peer_id: PeerId,
    host_ed25519_pub: [u8; 32],
    lobby_id: String,
    host_ip: Ipv4Addr,
    task: Option<JoinHandle<()>>,
}

impl HostHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn virtual_ip(&self) -> Ipv4Addr {
        self.host_ip
    }

    pub fn subnet_mask(&self) -> Ipv4Addr {
        DEFAULT_SUBNET_MASK
    }

    pub fn endpoints(&self) -> Vec<SocketAddr> {
        let mut list = self.nat_report.read().unwrap().collect_endpoints();
        if !self.local_addr.ip().is_unspecified() && !list.contains(&self.local_addr) {
            list.push(self.local_addr);
        }
        list
    }

    pub async fn invite_ticket(&self) -> NodeResult<String> {
        let info = self.lobby_info().await?;
        let ticket = InviteTicket {
            lobby_id: self.lobby_id.clone(),
            lobby_name: info.name,
            endpoints: self.endpoints(),
            host_peer_id: self.host_peer_id.clone(),
            host_ed25519_pub: self.host_ed25519_pub,
            has_password: info.has_password,
            game: info.game,
        };
        ticket.encode()
    }

    pub async fn lobby_info(&self) -> NodeResult<LobbyInfo> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::LobbyInfo(tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn connected_peers(&self) -> NodeResult<Vec<ConnectedPeerInfo>> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::ConnectedPeers(tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn set_password(&self, password: Option<String>) -> NodeResult<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::SetPassword(password, tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn set_locked(&self, locked: bool) -> NodeResult<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::SetLocked(locked, tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn set_visibility(&self, visibility: LobbyVisibility) -> NodeResult<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::SetVisibility(visibility, tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn set_whitelist_only(&self, enabled: bool) -> NodeResult<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::SetWhitelistOnly(enabled, tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn add_whitelist(&self, peer_id: PeerId) -> NodeResult<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::AddWhitelist(peer_id, tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn remove_whitelist(&self, peer_id: PeerId) -> NodeResult<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::RemoveWhitelist(peer_id, tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn whitelist(&self) -> NodeResult<Vec<PeerId>> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::Whitelist(tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn blocklist(&self) -> NodeResult<Vec<BlockEntry>> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::Blocklist(tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn kick_peer(&self, peer_id: PeerId, reason: impl Into<String>) -> NodeResult<bool> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::KickPeer(peer_id, reason.into(), tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn block_peer(
        &self,
        peer_id: PeerId,
        reason: impl Into<String>,
    ) -> NodeResult<bool> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::BlockPeer(peer_id, reason.into(), tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn unblock_peer(&self, peer_id: PeerId) -> NodeResult<bool> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(HostCommand::UnblockPeer(peer_id, tx))
            .await
            .map_err(|_| NodeError::TunnelClosed)?;
        rx.await.map_err(|_| NodeError::TunnelClosed)
    }

    pub async fn shutdown(mut self) {
        let (tx, rx) = oneshot::channel();
        if self.cmd_tx.send(HostCommand::Shutdown(tx)).await.is_ok() {
            let _ = rx.await;
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

pub struct HostHub;

impl HostHub {
    pub async fn start(
        identity: PeerIdentity,
        config: HostConfig,
        tun: TunIO,
    ) -> NodeResult<HostHandle> {
        let sock = Arc::new(UdpSocket::bind(config.bind_addr).await?);
        let local_addr = sock.local_addr()?;

        let mut local_addrs = if local_addr.ip().is_unspecified() {
            detect_local_endpoints(local_addr.port())
        } else {
            vec![local_addr]
        };
        if local_addr.ip().is_unspecified() {
            local_addrs.retain(|addr| addr.is_ipv4() == local_addr.is_ipv4());
            if local_addrs.is_empty() {
                let fallback = if local_addr.is_ipv4() {
                    SocketAddr::from((Ipv4Addr::LOCALHOST, local_addr.port()))
                } else {
                    SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, local_addr.port()))
                };
                local_addrs.push(fallback);
            }
        }

        let mut upnp_lease = None;
        let mut upnp_addr = None;
        if config.enable_upnp {
            if let Some(lan_ip) = local_addrs.iter().find(|a| a.is_ipv4()).map(|a| a.ip()) {
                if let Some(lease) =
                    UpnpLease::try_map_udp(lan_ip, local_addr.port(), "PeerBus Host", 3600).await
                {
                    upnp_addr = Some(lease.external_addr);
                    upnp_lease = Some(lease);
                }
            }
        }

        let stun_addr = if config.enable_stun && local_addr.is_ipv4() {
            discover_public_addr_via_stun(&sock, Duration::from_millis(900)).await
        } else {
            None
        };

        let nat_report = NatReport {
            upnp_addr,
            stun_addr,
            local_addrs,
        };
        let nat_path_hint = if nat_report.upnp_addr.is_some() {
            NatPathKind::DirectUpnp
        } else if nat_report.stun_addr.is_some() {
            NatPathKind::DirectPunch
        } else {
            NatPathKind::HostLocal
        };
        let shared_nat = Arc::new(StdRwLock::new(nat_report));

        let stun_targets = if config.enable_stun && local_addr.is_ipv4() {
            resolve_stun_targets().await
        } else {
            Vec::new()
        };

        let (relay_evt_tx, relay_evt_rx) = mpsc::channel(256);
        let (relay_out_tx, relay_stop_tx, relay_task) =
            if let Some(ws_url) = config.relay_ws_url.clone().filter(|u| !u.trim().is_empty()) {
                let (ready_tx, ready_rx) = oneshot::channel();
                let (tx, stop_tx, task) = spawn_host_relay(ws_url, relay_evt_tx, Some(ready_tx));
                let _ = tokio::time::timeout(Duration::from_millis(1200), ready_rx).await;
                (Some(tx), Some(stop_tx), Some(task))
            } else {
                (None, None, None)
            };

        let host_peer_id = identity.peer_id.clone();
        let host_ed25519_pub = identity.verifying_key_bytes();
        let lobby_id = config.lobby_id.clone();
        let allocator = SubnetAllocator::new(
            config.subnet_prefix[0],
            config.subnet_prefix[1],
            config.max_players,
        );
        let host_ip = allocator.host_ip();
        let (cmd_tx, cmd_rx) = mpsc::channel(64);

        let state = HubState {
            identity,
            config,
            acl_created_at: unix_now(),
            acl: None,
            allocator,
            sock: sock.clone(),
            tun,
            local_addr,
            nat_report: shared_nat.clone(),
            stun_targets,
            relay_out_tx,
            nat_path_hint,
            peers_by_slot: HashMap::new(),
            slot_by_peer_id: HashMap::new(),
            slot_by_ip: HashMap::new(),
            slot_by_addr: HashMap::new(),
            pending_challenges: HashMap::new(),
            recent_acks: HashMap::new(),
            next_dir_batch_id: 1,
            current_dir_gen: 0,
            last_dir_frames: Vec::new(),
            pending_dir_flush: None,
        };

        let task = tokio::spawn(run_hub(
            state,
            cmd_rx,
            relay_evt_rx,
            relay_stop_tx,
            relay_task,
            upnp_lease,
        ));

        Ok(HostHandle {
            cmd_tx,
            local_addr,
            nat_report: shared_nat,
            host_peer_id,
            host_ed25519_pub,
            lobby_id,
            host_ip,
            task: Some(task),
        })
    }
}

struct HubState {
    identity: PeerIdentity,
    config: HostConfig,
    acl_created_at: u64,
    acl: Option<AccessControl>,
    allocator: SubnetAllocator,
    sock: Arc<UdpSocket>,
    tun: TunIO,
    local_addr: SocketAddr,
    nat_report: Arc<StdRwLock<NatReport>>,
    stun_targets: Vec<SocketAddr>,
    relay_out_tx: Option<mpsc::Sender<HostRelayOut>>,
    nat_path_hint: NatPathKind,
    peers_by_slot: HashMap<u16, ConnectedSession>,
    slot_by_peer_id: HashMap<PeerId, u16>,
    slot_by_ip: HashMap<Ipv4Addr, u16>,
    slot_by_addr: HashMap<PeerTransport, u16>,
    pending_challenges: HashMap<[u8; 32], PendingChallenge>,
    recent_acks: HashMap<[u8; 32], (PeerId, Vec<u8>, Instant)>,
    next_dir_batch_id: u64,
    current_dir_gen: u64,
    last_dir_frames: Vec<(FrameKind, Vec<u8>)>,
    pending_dir_flush: Option<tokio::time::Instant>,
}

impl HubState {
    fn ensure_acl(&mut self) -> &mut AccessControl {
        if self.acl.is_none() {
            self.acl = Some(AccessControl::new(
                self.config.lobby_id.clone(),
                self.config.visibility,
                self.config.password.as_deref(),
                self.config.max_players,
            ));
        }
        self.acl.as_mut().unwrap()
    }

    fn lobby_info(&mut self) -> LobbyInfo {
        let host_ip = self.allocator.host_ip();
        let player_count = 1 + self.peers_by_slot.len() as u16;
        let name = self.config.name.clone();
        let game = self.config.game.clone();
        let tags = self.config.tags.clone();
        let host_peer_id = self.identity.peer_id.clone();
        let host_name = self.identity.display_name.clone();
        let created_at = self.acl_created_at;
        let acl = self.ensure_acl();
        LobbyInfo {
            lobby_id: acl.lobby_id.clone(),
            name,
            game,
            tags,
            host_peer_id,
            host_name,
            visibility: acl.visibility,
            has_password: acl.has_password(),
            locked: acl.locked,
            whitelist_only: acl.whitelist_only,
            max_players: acl.max_players,
            player_count,
            host_virtual_ip: host_ip,
            created_at,
        }
    }

    fn peer_list(&self) -> Vec<ConnectedPeerInfo> {
        let mut list = Vec::with_capacity(1 + self.peers_by_slot.len());
        list.push(ConnectedPeerInfo {
            peer_id: self.identity.peer_id.clone(),
            display_name: self.identity.display_name.clone(),
            peer_slot: 1,
            virtual_ip: self.allocator.host_ip(),
            ping_ms: Some(0),
            rx_bytes: 0,
            tx_bytes: 0,
            nat_path: NatPathKind::HostLocal,
            joined_at: self.acl_created_at,
            is_host: true,
        });
        let mut guests: Vec<&ConnectedSession> = self.peers_by_slot.values().collect();
        guests.sort_by_key(|p| p.slot);
        for p in guests {
            list.push(ConnectedPeerInfo {
                peer_id: p.peer_id.clone(),
                display_name: p.display_name.clone(),
                peer_slot: p.slot,
                virtual_ip: p.virtual_ip,
                ping_ms: p.ping_ms,
                rx_bytes: p.rx_bytes,
                tx_bytes: p.tx_bytes,
                nat_path: p.nat_path,
                joined_at: p.joined_at,
                is_host: false,
            });
        }
        list
    }

    fn subnet_net(&self) -> Ipv4Addr {
        Ipv4Addr::new(
            self.config.subnet_prefix[0],
            self.config.subnet_prefix[1],
            0,
            0,
        )
    }

    async fn handle_inbound(&mut self, packet: &[u8], remote_addr: PeerTransport) {
        let Ok(header) = FrameHeader::decode(packet) else {
            return;
        };
        let payload = &packet[HEADER_LEN..];

        match header.kind {
            FrameKind::HandshakeHello => {
                self.handle_hello(payload, remote_addr).await;
            }
            FrameKind::HandshakeInit => {
                self.handle_init(payload, remote_addr).await;
            }
            FrameKind::UnicastIp
            | FrameKind::BroadcastIp
            | FrameKind::Keepalive
            | FrameKind::Ping
            | FrameKind::Pong
            | FrameKind::Disconnect => {
                self.handle_encrypted_frame(header, &packet[..HEADER_LEN], payload, remote_addr)
                    .await;
            }
            _ => {}
        }
    }

    fn collect_endpoints(&self) -> Vec<SocketAddr> {
        let mut list = self.nat_report.read().unwrap().collect_endpoints();
        if !self.local_addr.ip().is_unspecified() && !list.contains(&self.local_addr) {
            list.push(self.local_addr);
        }
        list
    }

    fn emit_punch_ack(&self, conn_id: u32) {
        if let Some(ref tx) = self.relay_out_tx {
            let _ = tx.try_send(HostRelayOut::PunchAck {
                conn_id,
                host_endpoints: self.collect_endpoints(),
            });
        }
    }

    async fn handle_hello(&mut self, payload: &[u8], remote_addr: PeerTransport) {
        let Ok(hello) = serde_json::from_slice::<HandshakeHelloPayload>(payload) else {
            return;
        };
        if hello.peer_id == self.identity.peer_id {
            return;
        }
        let Ok(sig): Result<[u8; 64], _> = hello.signature.try_into() else {
            return;
        };
        let signable = HandshakeHelloPayload::signable_bytes(
            &hello.peer_id,
            &hello.display_name,
            &hello.ed25519_pub,
            &hello.x25519_pub,
            hello.timestamp,
        );
        if verify_peer_signature(&hello.peer_id, &hello.ed25519_pub, &signable, &sig).is_err() {
            return;
        }

        if self.pending_challenges.len() >= MAX_PENDING_CHALLENGES {
            let now = Instant::now();
            self.pending_challenges
                .retain(|_, ch| now.duration_since(ch.created_at) < CHALLENGE_TTL);
            if self.pending_challenges.len() >= MAX_PENDING_CHALLENGES {
                if let Some(oldest_key) = self
                    .pending_challenges
                    .iter()
                    .min_by_key(|(_, ch)| ch.created_at)
                    .map(|(k, _)| *k)
                {
                    self.pending_challenges.remove(&oldest_key);
                }
            }
        }

        let keypair = EphemeralKeypair::generate();
        let mut cookie = [0u8; 32];
        let mut challenge_nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut cookie);
        rand::thread_rng().fill_bytes(&mut challenge_nonce);

        let sign_bytes = HandshakeChallengePayload::signable_bytes(
            &self.config.lobby_id,
            &cookie,
            &challenge_nonce,
            &self.identity.peer_id,
            &keypair.public,
        );
        let host_sig = self.identity.sign(&sign_bytes).to_vec();

        let challenge = HandshakeChallengePayload {
            lobby_id: self.config.lobby_id.clone(),
            cookie,
            challenge_nonce,
            host_peer_id: self.identity.peer_id.clone(),
            host_ed25519_pub: self.identity.verifying_key_bytes(),
            host_x25519_pub: keypair.public,
            signature: host_sig,
        };

        self.pending_challenges.insert(
            cookie,
            PendingChallenge {
                keypair,
                challenge_nonce,
                peer_id: hello.peer_id,
                created_at: Instant::now(),
            },
        );

        let _ = send_cleartext_json(
            &self.sock,
            self.relay_out_tx.as_ref(),
            remote_addr,
            FrameKind::HandshakeChallenge,
            &challenge,
        )
        .await;
    }

    async fn handle_init(&mut self, payload: &[u8], remote_addr: PeerTransport) {
        let Ok(init) = serde_json::from_slice::<HandshakeInitPayload>(payload) else {
            return;
        };
        let Ok(sig): Result<[u8; 64], _> = init.signature.try_into() else {
            return;
        };
        let signable = HandshakeInitPayload::signable_bytes(
            &init.peer_id,
            &init.display_name,
            &init.ed25519_pub,
            &init.x25519_pub,
            &init.challenge_nonce,
            &init.cookie,
            init.password_proof.as_ref(),
        );
        if verify_peer_signature(&init.peer_id, &init.ed25519_pub, &signable, &sig).is_err() {
            return;
        }

        let Some(pending) = self.pending_challenges.remove(&init.cookie) else {
            if let Some((_, cached_ack, created)) = self.recent_acks.get(&init.cookie) {
                if created.elapsed() < CHALLENGE_TTL {
                    let _ = send_raw_bytes(
                        &self.sock,
                        self.relay_out_tx.as_ref(),
                        remote_addr,
                        cached_ack,
                    )
                    .await;
                }
            }
            return;
        };
        if pending.created_at.elapsed() > CHALLENGE_TTL
            || pending.challenge_nonce != init.challenge_nonce
            || pending.peer_id != init.peer_id
        {
            return;
        }

        let active_guests = if self.slot_by_peer_id.contains_key(&init.peer_id) {
            self.peers_by_slot.len().saturating_sub(1)
        } else {
            self.peers_by_slot.len()
        };
        let current_players = 1 + active_guests as u16;
        let check_res = self.ensure_acl().check_join(
            &init.peer_id,
            current_players,
            &pending.challenge_nonce,
            init.password_proof.as_ref(),
        );

        if let Err(ProtoError::AccessDenied(reason)) = check_res {
            let reject = HandshakeRejectPayload { reason };
            let _ = send_cleartext_json(
                &self.sock,
                self.relay_out_tx.as_ref(),
                remote_addr,
                FrameKind::HandshakeReject,
                &reject,
            )
            .await;
            return;
        } else if check_res.is_err() {
            return;
        }

        if let Some(old_slot) = self.slot_by_peer_id.remove(&init.peer_id) {
            if let Some(old_session) = self.peers_by_slot.remove(&old_slot) {
                self.slot_by_ip.remove(&old_session.virtual_ip);
                self.slot_by_addr.remove(&old_session.remote_addr);
            }
            self.allocator.release(&init.peer_id);
        }

        let Ok((slot, virtual_ip)) = self.allocator.allocate_guest(init.peer_id.clone()) else {
            let reject = HandshakeRejectPayload {
                reason: peerbus_proto::lobby::JoinRejection::LobbyFull,
            };
            let _ = send_cleartext_json(
                &self.sock,
                self.relay_out_tx.as_ref(),
                remote_addr,
                FrameKind::HandshakeReject,
                &reject,
            )
            .await;
            return;
        };

        let Ok(keys) = pending
            .keypair
            .derive_session(&init.x25519_pub, &self.config.lobby_id, false)
        else {
            return;
        };
        let nat_path = classify_nat_path(remote_addr, self.nat_path_hint);

        let session = ConnectedSession {
            peer_id: init.peer_id.clone(),
            display_name: peerbus_proto::identity::sanitize_display_name(init.display_name),
            slot,
            virtual_ip,
            remote_addr,
            keys,
            nat_path,
            ping_ms: None,
            rx_bytes: 0,
            tx_bytes: 0,
            joined_at: unix_now(),
            last_seen: Instant::now(),
            last_dir_resend: None,
        };

        self.slot_by_peer_id.insert(init.peer_id.clone(), slot);
        self.slot_by_ip.insert(virtual_ip, slot);
        self.slot_by_addr.insert(remote_addr, slot);
        self.peers_by_slot.insert(slot, session);

        let lobby_info = self.lobby_info();
        let peers = self.peer_list();
        let needs_chunked_sync = peers.len() > COMPACT_ACK_PEER_LIMIT;
        let sync_batch_id = self.allocate_dir_batch_id();
        let ack_peers = if needs_chunked_sync {
            peers
                .iter()
                .filter(|p| p.is_host || p.peer_slot == slot)
                .cloned()
                .collect()
        } else {
            peers.clone()
        };
        let ack = HandshakeAckPayload {
            assigned_slot: slot,
            assigned_ip: virtual_ip,
            host_ip: self.allocator.host_ip(),
            subnet_mask: DEFAULT_SUBNET_MASK,
            lobby_info: lobby_info.clone(),
            peers: ack_peers,
            dir_batch_id: (!needs_chunked_sync).then_some(sync_batch_id),
        };
        if let Ok(bytes) = serde_json::to_vec(&ack) {
            if let Some(session) = self.peers_by_slot.get_mut(&slot) {
                if let Ok(wire_pkt) = build_encrypted_packet(session, FrameKind::HandshakeAck, &bytes)
                {
                    let _ = send_raw_bytes(
                        &self.sock,
                        self.relay_out_tx.as_ref(),
                        session.remote_addr,
                        &wire_pkt,
                    )
                    .await;
                    if self.recent_acks.len() >= MAX_PENDING_CHALLENGES {
                        let now = Instant::now();
                        self.recent_acks
                            .retain(|_, (_, _, ts)| now.duration_since(*ts) < CHALLENGE_TTL);
                    }
                    if self.recent_acks.len() < MAX_PENDING_CHALLENGES {
                        self.recent_acks
                            .insert(init.cookie, (init.peer_id, wire_pkt, Instant::now()));
                    }
                }
            }
        }
        if needs_chunked_sync {
            let frames = self.build_directory_frames_with_id(sync_batch_id, &lobby_info, &peers);
            self.current_dir_gen = sync_batch_id;
            self.last_dir_frames = frames.clone();
            if let Some(sess) = self.peers_by_slot.get_mut(&slot) {
                for (kind, payload) in &frames {
                    let _ = send_encrypted(
                        &self.sock,
                        self.relay_out_tx.as_ref(),
                        sess,
                        *kind,
                        payload,
                    )
                    .await;
                }
            }
        }
        if self.peers_by_slot.len() > LARGE_LOBBY_COALESCE_THRESHOLD {
            if self.pending_dir_flush.is_none() {
                self.pending_dir_flush =
                    Some(tokio::time::Instant::now() + Duration::from_millis(60));
            }
        } else {
            self.pending_dir_flush = None;
            let reuse_id = (!needs_chunked_sync).then_some(sync_batch_id);
            self.broadcast_directory_except_with_id(Some(slot), reuse_id).await;
        }
    }

    async fn handle_encrypted_frame(
        &mut self,
        header: FrameHeader,
        aad: &[u8],
        ciphertext: &[u8],
        remote_addr: PeerTransport,
    ) {
        let Some(session) = self.peers_by_slot.get_mut(&header.peer_slot) else {
            return;
        };
        let Ok(plaintext) = session.keys.open(header.seq, aad, ciphertext) else {
            return;
        };
        if session.remote_addr != remote_addr {
            self.slot_by_addr.remove(&session.remote_addr);
            session.remote_addr = remote_addr;
            self.slot_by_addr.insert(remote_addr, header.peer_slot);
            if matches!(remote_addr, PeerTransport::Udp(_)) {
                session.nat_path = classify_nat_path(remote_addr, self.nat_path_hint);
            }
        }
        session.last_seen = Instant::now();
        session.rx_bytes = session.rx_bytes.saturating_add(plaintext.len() as u64);
        let src_vip = session.virtual_ip;
        let peer_id = session.peer_id.clone();

        match header.kind {
            FrameKind::Disconnect => {
                self.disconnect_peer(&peer_id, None, true).await;
            }
            FrameKind::Keepalive => {}
            FrameKind::Ping => {
                if let Ok(ping) = serde_json::from_slice::<PingPayload>(&plaintext) {
                    let pong = PongPayload {
                        echoed_ms: ping.sent_at_ms,
                        acked_directory_gen: None,
                    };
                    if let Ok(bytes) = serde_json::to_vec(&pong) {
                        if let Some(sess) = self.peers_by_slot.get_mut(&header.peer_slot) {
                            let _ = send_encrypted(
                                &self.sock,
                                self.relay_out_tx.as_ref(),
                                sess,
                                FrameKind::Pong,
                                &bytes,
                            )
                            .await;
                        }
                    }
                }
            }
            FrameKind::Pong => {
                if let Ok(pong) = serde_json::from_slice::<PongPayload>(&plaintext) {
                    let now_ms = unix_millis();
                    let rtt = now_ms.saturating_sub(pong.echoed_ms).min(u32::MAX as u64) as u32;
                    let needs_resync = self.current_dir_gen > 0
                        && !self.last_dir_frames.is_empty()
                        && pong.acked_directory_gen != Some(self.current_dir_gen);
                    if let Some(sess) = self.peers_by_slot.get_mut(&header.peer_slot) {
                        sess.ping_ms = Some(rtt);
                        if needs_resync {
                            let now = Instant::now();
                            let due = sess
                                .last_dir_resend
                                .map(|t| now.duration_since(t) >= Duration::from_secs(2))
                                .unwrap_or(true);
                            if due {
                                sess.last_dir_resend = Some(now);
                                for (kind, bytes) in &self.last_dir_frames {
                                    let _ = send_encrypted(
                                        &self.sock,
                                        self.relay_out_tx.as_ref(),
                                        sess,
                                        *kind,
                                        bytes,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
            }
            FrameKind::UnicastIp => {
                if plaintext.len() > VIRTUAL_MTU {
                    return;
                }
                let Some((src, dst)) = parse_ipv4_endpoints(&plaintext) else {
                    return;
                };
                if src != src_vip {
                    return;
                }
                if is_lan_broadcast_or_multicast(dst, self.subnet_net(), DEFAULT_SUBNET_MASK) {
                    self.forward_broadcast(header.peer_slot, &plaintext).await;
                } else if dst == self.allocator.host_ip() {
                    let _ = self.tun.tx_to_os.try_send(plaintext);
                } else if let Some(&dst_slot) = self.slot_by_ip.get(&dst) {
                    if dst_slot != header.peer_slot {
                        if let Some(dst_sess) = self.peers_by_slot.get_mut(&dst_slot) {
                            let _ = send_encrypted(
                                &self.sock,
                                self.relay_out_tx.as_ref(),
                                dst_sess,
                                FrameKind::UnicastIp,
                                &plaintext,
                            )
                            .await;
                        }
                    }
                }
            }
            FrameKind::BroadcastIp => {
                if plaintext.len() > VIRTUAL_MTU {
                    return;
                }
                let Some((src, dst)) = parse_ipv4_endpoints(&plaintext) else {
                    return;
                };
                if src != src_vip {
                    return;
                }
                if is_lan_broadcast_or_multicast(dst, self.subnet_net(), DEFAULT_SUBNET_MASK) {
                    self.forward_broadcast(header.peer_slot, &plaintext).await;
                }
            }
            _ => {}
        }
    }

    async fn forward_broadcast(&mut self, from_slot: u16, packet: &[u8]) {
        let _ = self.tun.tx_to_os.try_send(packet.to_vec());
        let targets: Vec<u16> = self
            .peers_by_slot
            .keys()
            .copied()
            .filter(|&s| s != from_slot)
            .collect();
        for slot in targets {
            if let Some(sess) = self.peers_by_slot.get_mut(&slot) {
                let _ = send_encrypted(
                    &self.sock,
                    self.relay_out_tx.as_ref(),
                    sess,
                    FrameKind::BroadcastIp,
                    packet,
                )
                .await;
            }
        }
    }

    async fn handle_tun_outbound(&mut self, packet: Vec<u8>) {
        if packet.len() > VIRTUAL_MTU {
            return;
        }
        let Some((src, dst)) = parse_ipv4_endpoints(&packet) else {
            return;
        };
        if src != self.allocator.host_ip() {
            return;
        }
        if is_lan_broadcast_or_multicast(dst, self.subnet_net(), DEFAULT_SUBNET_MASK) {
            let targets: Vec<u16> = self.peers_by_slot.keys().copied().collect();
            for slot in targets {
                if let Some(sess) = self.peers_by_slot.get_mut(&slot) {
                    let _ = send_encrypted(
                        &self.sock,
                        self.relay_out_tx.as_ref(),
                        sess,
                        FrameKind::BroadcastIp,
                        &packet,
                    )
                    .await;
                }
            }
        } else if let Some(&dst_slot) = self.slot_by_ip.get(&dst) {
            if let Some(sess) = self.peers_by_slot.get_mut(&dst_slot) {
                let _ = send_encrypted(
                    &self.sock,
                    self.relay_out_tx.as_ref(),
                    sess,
                    FrameKind::UnicastIp,
                    &packet,
                )
                .await;
            }
        }
    }

    async fn disconnect_peer(
        &mut self,
        peer_id: &PeerId,
        reason: Option<&str>,
        broadcast_dir: bool,
    ) -> bool {
        self.recent_acks.retain(|_, (pid, _, _)| pid != peer_id);
        let Some(slot) = self.slot_by_peer_id.remove(peer_id) else {
            return false;
        };
        if let Some(mut sess) = self.peers_by_slot.remove(&slot) {
            self.slot_by_ip.remove(&sess.virtual_ip);
            self.slot_by_addr.remove(&sess.remote_addr);
            self.allocator.release(peer_id);
            if let Some(msg) = reason {
                let payload = KickedPayload {
                    reason: msg.to_owned(),
                };
                if let Ok(bytes) = serde_json::to_vec(&payload) {
                    let _ = send_encrypted(
                        &self.sock,
                        self.relay_out_tx.as_ref(),
                        &mut sess,
                        FrameKind::Kicked,
                        &bytes,
                    )
                    .await;
                }
            }
            if broadcast_dir {
                self.broadcast_directory_except(None).await;
            }
            return true;
        }
        false
    }

    fn allocate_dir_batch_id(&mut self) -> u64 {
        let batch_id = self.next_dir_batch_id;
        self.next_dir_batch_id = self.next_dir_batch_id.wrapping_add(1).max(1);
        batch_id
    }

    fn build_directory_frames_with_id(
        &self,
        batch_id: u64,
        lobby_info: &LobbyInfo,
        peers: &[ConnectedPeerInfo],
    ) -> Vec<(FrameKind, Vec<u8>)> {
        if peers.len() <= DIRECTORY_PEERS_PER_CHUNK {
            let dir = PeerDirectoryPayload {
                lobby_info: lobby_info.clone(),
                peers: peers.to_vec(),
                batch_id: Some(batch_id),
            };
            if let Ok(bytes) = serde_json::to_vec(&dir) {
                if bytes.len() <= 1150 {
                    return vec![(FrameKind::PeerDirectory, bytes)];
                }
            }
        }

        let total_chunks = peers.chunks(DIRECTORY_PEERS_PER_CHUNK).len().max(1) as u16;
        let mut out = Vec::with_capacity(total_chunks as usize);
        if peers.is_empty() {
            let chunk = PeerDirectoryChunkPayload {
                batch_id,
                chunk_index: 0,
                total_chunks: 1,
                lobby_info: Some(lobby_info.clone()),
                peers: Vec::new(),
            };
            if let Ok(bytes) = serde_json::to_vec(&chunk) {
                out.push((FrameKind::PeerDirectoryChunk, bytes));
            }
            return out;
        }
        for (idx, slice) in peers.chunks(DIRECTORY_PEERS_PER_CHUNK).enumerate() {
            let chunk = PeerDirectoryChunkPayload {
                batch_id,
                chunk_index: idx as u16,
                total_chunks,
                lobby_info: (idx == 0).then(|| lobby_info.clone()),
                peers: slice.to_vec(),
            };
            if let Ok(bytes) = serde_json::to_vec(&chunk) {
                out.push((FrameKind::PeerDirectoryChunk, bytes));
            }
        }
        out
    }

    async fn broadcast_directory_except(&mut self, skip_slot: Option<u16>) {
        self.broadcast_directory_except_with_id(skip_slot, None).await;
    }

    async fn broadcast_directory_except_with_id(
        &mut self,
        skip_slot: Option<u16>,
        reuse_batch_id: Option<u64>,
    ) {
        self.pending_dir_flush = None;
        let lobby_info = self.lobby_info();
        let peers = self.peer_list();
        let batch_id = reuse_batch_id.unwrap_or_else(|| self.allocate_dir_batch_id());
        let frames = self.build_directory_frames_with_id(batch_id, &lobby_info, &peers);
        if frames.is_empty() {
            return;
        }
        self.current_dir_gen = batch_id;
        self.last_dir_frames = frames.clone();
        let targets: Vec<u16> = self
            .peers_by_slot
            .keys()
            .copied()
            .filter(|&s| Some(s) != skip_slot)
            .collect();
        for slot in targets {
            if let Some(sess) = self.peers_by_slot.get_mut(&slot) {
                for (kind, bytes) in &frames {
                    let _ = send_encrypted(
                        &self.sock,
                        self.relay_out_tx.as_ref(),
                        sess,
                        *kind,
                        bytes,
                    )
                    .await;
                }
            }
        }
    }

    async fn tick(&mut self) {
        let now = Instant::now();
        self.pending_challenges
            .retain(|_, ch| now.duration_since(ch.created_at) < CHALLENGE_TTL);
        self.recent_acks
            .retain(|_, (_, _, ts)| now.duration_since(*ts) < CHALLENGE_TTL);

        let stale: Vec<PeerId> = self
            .peers_by_slot
            .values()
            .filter(|s| now.duration_since(s.last_seen) > PEER_IDLE_TIMEOUT)
            .map(|s| s.peer_id.clone())
            .collect();
        for peer_id in stale {
            self.disconnect_peer(&peer_id, None, true).await;
        }

        let ping = PingPayload {
            sent_at_ms: unix_millis(),
        };
        if let Ok(bytes) = serde_json::to_vec(&ping) {
            let slots: Vec<u16> = self.peers_by_slot.keys().copied().collect();
            for slot in slots {
                if let Some(sess) = self.peers_by_slot.get_mut(&slot) {
                    let _ = send_encrypted(
                        &self.sock,
                        self.relay_out_tx.as_ref(),
                        sess,
                        FrameKind::Ping,
                        &bytes,
                    )
                    .await;
                }
            }
        }
    }
}

async fn run_hub(
    mut state: HubState,
    mut cmd_rx: mpsc::Receiver<HostCommand>,
    mut relay_evt_rx: mpsc::Receiver<HostRelayEvent>,
    mut relay_stop_tx: Option<oneshot::Sender<()>>,
    relay_task: Option<JoinHandle<()>>,
    upnp_lease: Option<UpnpLease>,
) {
    let mut recv_buf = vec![0u8; 32768];
    let mut ticker = tokio::time::interval(TICK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut upnp_renew = tokio::time::interval(Duration::from_secs(1800));
    upnp_renew.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    upnp_renew.tick().await;
    let mut pending_punch: Option<PendingPunchProbe> = None;

    loop {
        let punch_wait = async {
            if let Some(ref p) = pending_punch {
                tokio::time::sleep_until(p.deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        let dir_wait = async {
            if let Some(deadline) = state.pending_dir_flush {
                tokio::time::sleep_until(deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        tokio::select! {
            udp_res = state.sock.recv_from(&mut recv_buf) => {
                if let Ok((len, addr)) = udp_res {
                    let pkt = &recv_buf[..len];
                    if len >= 20 && pkt[4..8] == 0x2112_A442u32.to_be_bytes() {
                        if let Some(ref probe) = pending_punch {
                            if let Some(mapped) = probe
                                .txn_ids
                                .iter()
                                .find_map(|txn| parse_stun_binding_response(pkt, txn))
                            {
                                state.nat_report.write().unwrap().stun_addr = Some(mapped);
                                if let Some(done) = pending_punch.take() {
                                    for cid in done.conn_ids {
                                        state.emit_punch_ack(cid);
                                    }
                                }
                                continue;
                            }
                        }
                    }
                    state.handle_inbound(pkt, PeerTransport::Udp(addr)).await;
                }
            }
            relay_evt = relay_evt_rx.recv() => {
                if let Some(evt) = relay_evt {
                    match evt {
                        HostRelayEvent::Punch { conn_id, endpoints } => {
                            for ep in endpoints {
                                if ep.is_ipv4() == state.local_addr.is_ipv4() {
                                    let _ = state.sock.send_to(PUNCH_MARKER, ep).await;
                                }
                            }
                            let has_upnp = state.nat_report.read().unwrap().upnp_addr.is_some();
                            if state.config.enable_stun && state.local_addr.is_ipv4() && !has_upnp && !state.stun_targets.is_empty() {
                                if let Some(ref mut existing) = pending_punch {
                                    if !existing.conn_ids.contains(&conn_id) {
                                        existing.conn_ids.push(conn_id);
                                    }
                                } else {
                                    let txns = send_stun_probes_to(&state.sock, &state.stun_targets).await;
                                    if txns.is_empty() {
                                        state.emit_punch_ack(conn_id);
                                    } else {
                                        pending_punch = Some(PendingPunchProbe {
                                            conn_ids: vec![conn_id],
                                            txn_ids: txns,
                                            deadline: tokio::time::Instant::now() + Duration::from_millis(250),
                                        });
                                    }
                                }
                            } else {
                                state.emit_punch_ack(conn_id);
                            }
                        }
                        HostRelayEvent::Packet { conn_id, bytes } => {
                            state.handle_inbound(&bytes, PeerTransport::Relay(conn_id)).await;
                        }
                        HostRelayEvent::GuestClosed { conn_id } => {
                            if let Some(&slot) = state.slot_by_addr.get(&PeerTransport::Relay(conn_id)) {
                                if let Some(pid) = state.peers_by_slot.get(&slot).map(|s| s.peer_id.clone()) {
                                    state.disconnect_peer(&pid, None, true).await;
                                }
                            }
                        }
                    }
                }
            }
            _ = punch_wait => {
                if let Some(probe) = pending_punch.take() {
                    for cid in probe.conn_ids {
                        state.emit_punch_ack(cid);
                    }
                }
            }
            _ = dir_wait => {
                state.broadcast_directory_except(None).await;
            }
            tun_pkt = state.tun.rx_from_os.recv() => {
                match tun_pkt {
                    Some(pkt) => state.handle_tun_outbound(pkt).await,
                    None => break,
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    HostCommand::LobbyInfo(reply) => {
                        let _ = reply.send(state.lobby_info());
                    }
                    HostCommand::ConnectedPeers(reply) => {
                        let _ = reply.send(state.peer_list());
                    }
                    HostCommand::SetPassword(pw, reply) => {
                        state.ensure_acl().set_password(pw.as_deref());
                        state.broadcast_directory_except(None).await;
                        let _ = reply.send(());
                    }
                    HostCommand::SetLocked(locked, reply) => {
                        state.ensure_acl().set_locked(locked);
                        state.broadcast_directory_except(None).await;
                        let _ = reply.send(());
                    }
                    HostCommand::SetVisibility(vis, reply) => {
                        state.ensure_acl().set_visibility(vis);
                        state.broadcast_directory_except(None).await;
                        let _ = reply.send(());
                    }
                    HostCommand::SetWhitelistOnly(enabled, reply) => {
                        state.ensure_acl().set_whitelist_only(enabled);
                        state.broadcast_directory_except(None).await;
                        let _ = reply.send(());
                    }
                    HostCommand::AddWhitelist(peer_id, reply) => {
                        state.ensure_acl().add_to_whitelist(peer_id);
                        let _ = reply.send(());
                    }
                    HostCommand::RemoveWhitelist(peer_id, reply) => {
                        state.ensure_acl().remove_from_whitelist(&peer_id);
                        let _ = reply.send(());
                    }
                    HostCommand::Whitelist(reply) => {
                        let _ = reply.send(state.ensure_acl().whitelist());
                    }
                    HostCommand::Blocklist(reply) => {
                        let _ = reply.send(state.ensure_acl().blocklist());
                    }
                    HostCommand::KickPeer(peer_id, reason, reply) => {
                        let kicked = state.disconnect_peer(&peer_id, Some(&reason), true).await;
                        let _ = reply.send(kicked);
                    }
                    HostCommand::BlockPeer(peer_id, reason, reply) => {
                        let display_name = state
                            .slot_by_peer_id
                            .get(&peer_id)
                            .and_then(|s| state.peers_by_slot.get(s))
                            .map(|s| s.display_name.clone())
                            .unwrap_or_else(|| "Unknown".into());
                        let now = unix_now();
                        state.ensure_acl().block_peer(peer_id.clone(), display_name, now, reason.clone());
                        let was_online = state.disconnect_peer(&peer_id, Some(&reason), true).await;
                        let _ = reply.send(was_online);
                    }
                    HostCommand::UnblockPeer(peer_id, reply) => {
                        let removed = state.ensure_acl().unblock_peer(&peer_id);
                        let _ = reply.send(removed);
                    }
                    HostCommand::Shutdown(reply) => {
                        let online: Vec<PeerId> = state.slot_by_peer_id.keys().cloned().collect();
                        for pid in online {
                            state.disconnect_peer(&pid, Some("host closed lobby"), false).await;
                        }
                        if let Some(stop) = relay_stop_tx.take() {
                            let _ = stop.send(());
                        }
                        drop(state.relay_out_tx.take());
                        let _ = reply.send(());
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                state.tick().await;
            }
            _ = upnp_renew.tick() => {
                if let Some(ref lease) = upnp_lease {
                    let _ = lease.renew(3600).await;
                }
            }
        }
    }

    if let Some(stop) = relay_stop_tx.take() {
        let _ = stop.send(());
    }
    if let Some(task) = relay_task {
        let _ = tokio::time::timeout(Duration::from_millis(500), task).await;
    }
    if let Some(lease) = upnp_lease {
        lease.unmap().await;
    }
}

async fn send_raw_bytes(
    sock: &UdpSocket,
    relay_tx: Option<&mpsc::Sender<HostRelayOut>>,
    addr: PeerTransport,
    pkt: &[u8],
) -> NodeResult<()> {
    match addr {
        PeerTransport::Udp(udp) => {
            sock.send_to(pkt, udp).await?;
        }
        PeerTransport::Relay(conn_id) => {
            if let Some(tx) = relay_tx {
                let _ = tx.try_send(HostRelayOut::Packet {
                    conn_id,
                    bytes: pkt.to_vec(),
                });
            }
        }
    }
    Ok(())
}

async fn send_cleartext_json<T: Serialize>(
    sock: &UdpSocket,
    relay_tx: Option<&mpsc::Sender<HostRelayOut>>,
    addr: PeerTransport,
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
    send_raw_bytes(sock, relay_tx, addr, &pkt).await
}

async fn send_encrypted(
    sock: &UdpSocket,
    relay_tx: Option<&mpsc::Sender<HostRelayOut>>,
    session: &mut ConnectedSession,
    kind: FrameKind,
    plaintext: &[u8],
) -> NodeResult<()> {
    let pkt = build_encrypted_packet(session, kind, plaintext)?;
    send_raw_bytes(sock, relay_tx, session.remote_addr, &pkt).await
}

fn build_encrypted_packet(
    session: &mut ConnectedSession,
    kind: FrameKind,
    plaintext: &[u8],
) -> NodeResult<Vec<u8>> {
    let seq = session.keys.next_tx_seq();
    let header = FrameHeader {
        kind,
        flags: 0,
        peer_slot: session.slot,
        seq,
    };
    let hdr_bytes = header.encode();
    let (used_seq, ciphertext) = session.keys.seal(&hdr_bytes, plaintext)?;
    debug_assert_eq!(used_seq, seq);
    let mut pkt = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    pkt.extend_from_slice(&hdr_bytes);
    pkt.extend_from_slice(&ciphertext);
    session.tx_bytes = session.tx_bytes.saturating_add(plaintext.len() as u64);
    Ok(pkt)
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
