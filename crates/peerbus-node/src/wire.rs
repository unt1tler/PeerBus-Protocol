use peerbus_proto::{
    identity::PeerId,
    lobby::{ConnectedPeerInfo, JoinRejection, LobbyInfo},
};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeHelloPayload {
    pub peer_id: PeerId,
    pub display_name: String,
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub timestamp: u64,
    pub signature: Vec<u8>,
}

impl HandshakeHelloPayload {
    pub fn signable_bytes(
        peer_id: &PeerId,
        display_name: &str,
        ed25519_pub: &[u8; 32],
        x25519_pub: &[u8; 32],
        timestamp: u64,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(b"PB01-HELLO:");
        out.extend_from_slice(peer_id.as_str().as_bytes());
        out.push(0);
        out.extend_from_slice(display_name.as_bytes());
        out.push(0);
        out.extend_from_slice(ed25519_pub);
        out.extend_from_slice(x25519_pub);
        out.extend_from_slice(&timestamp.to_be_bytes());
        out
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeChallengePayload {
    pub lobby_id: String,
    pub cookie: [u8; 32],
    pub challenge_nonce: [u8; 16],
    pub host_peer_id: PeerId,
    pub host_ed25519_pub: [u8; 32],
    pub host_x25519_pub: [u8; 32],
    pub signature: Vec<u8>,
}

impl HandshakeChallengePayload {
    pub fn signable_bytes(
        lobby_id: &str,
        cookie: &[u8; 32],
        challenge_nonce: &[u8; 16],
        host_peer_id: &PeerId,
        host_x25519_pub: &[u8; 32],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(b"PB01-CHALLENGE:");
        out.extend_from_slice(lobby_id.as_bytes());
        out.push(0);
        out.extend_from_slice(cookie);
        out.extend_from_slice(challenge_nonce);
        out.extend_from_slice(host_peer_id.as_str().as_bytes());
        out.push(0);
        out.extend_from_slice(host_x25519_pub);
        out
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeInitPayload {
    pub peer_id: PeerId,
    pub display_name: String,
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub challenge_nonce: [u8; 16],
    pub cookie: [u8; 32],
    pub password_proof: Option<[u8; 32]>,
    pub signature: Vec<u8>,
}

impl HandshakeInitPayload {
    pub fn signable_bytes(
        peer_id: &PeerId,
        display_name: &str,
        ed25519_pub: &[u8; 32],
        x25519_pub: &[u8; 32],
        challenge_nonce: &[u8; 16],
        cookie: &[u8; 32],
        password_proof: Option<&[u8; 32]>,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(224);
        out.extend_from_slice(b"PB01-INIT:");
        out.extend_from_slice(peer_id.as_str().as_bytes());
        out.push(0);
        out.extend_from_slice(display_name.as_bytes());
        out.push(0);
        out.extend_from_slice(ed25519_pub);
        out.extend_from_slice(x25519_pub);
        out.extend_from_slice(challenge_nonce);
        out.extend_from_slice(cookie);
        if let Some(proof) = password_proof {
            out.push(1);
            out.extend_from_slice(proof);
        } else {
            out.push(0);
        }
        out
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeAckPayload {
    pub assigned_slot: u16,
    pub assigned_ip: Ipv4Addr,
    pub host_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub lobby_info: LobbyInfo,
    pub peers: Vec<ConnectedPeerInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_batch_id: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeRejectPayload {
    pub reason: JoinRejection,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PingPayload {
    pub sent_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PongPayload {
    pub echoed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acked_directory_gen: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KickedPayload {
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerDirectoryPayload {
    pub lobby_info: LobbyInfo,
    pub peers: Vec<ConnectedPeerInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerDirectoryChunkPayload {
    pub batch_id: u64,
    pub chunk_index: u16,
    pub total_chunks: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lobby_info: Option<LobbyInfo>,
    pub peers: Vec<ConnectedPeerInfo>,
}
