use crate::{
    identity::PeerId,
    lobby::{LobbyFilter, LobbyInfo},
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SignalingRequest {
    PublishLobby {
        lobby: LobbyInfo,
        host_endpoints: Vec<SocketAddr>,
        host_x25519_pub: String,
        host_ed25519_pub: String,
        signature_hex: String,
    },
    UpdateLobby {
        lobby_id: String,
        player_count: u16,
        locked: bool,
        has_password: bool,
        whitelist_only: bool,
        visibility: crate::lobby::LobbyVisibility,
        host_peer_id: PeerId,
        signature_hex: String,
    },
    CloseLobby {
        lobby_id: String,
        host_peer_id: PeerId,
        signature_hex: String,
    },
    ListPublicLobbies {
        filter: LobbyFilter,
    },
    RequestJoin {
        lobby_id: String,
        guest_peer_id: PeerId,
        guest_name: String,
        guest_endpoints: Vec<SocketAddr>,
        guest_x25519_pub: String,
        guest_ed25519_pub: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SignalingResponse {
    Published {
        lobby_id: String,
        expires_in_secs: u64,
    },
    PublicLobbies {
        lobbies: Vec<LobbyInfo>,
    },
    PunchTarget {
        lobby: LobbyInfo,
        host_endpoints: Vec<SocketAddr>,
        host_x25519_pub: String,
        host_ed25519_pub: String,
    },
    IncomingGuest {
        lobby_id: String,
        guest_peer_id: PeerId,
        guest_name: String,
        guest_endpoints: Vec<SocketAddr>,
        guest_x25519_pub: String,
        guest_ed25519_pub: String,
    },
    Error {
        message: String,
    },
}
