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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lobby::{GameDescriptor, LobbyVisibility};
    use std::net::Ipv4Addr;

    #[test]
    fn signaling_json_roundtrips() {
        let req = SignalingRequest::PublishLobby {
            lobby: LobbyInfo {
                lobby_id: "pb-pub-1".into(),
                name: "General LAN".into(),
                game: Some(GameDescriptor {
                    app_id: Some(480),
                    title: "Spacewar".into(),
                    version_tag: "1.0".into(),
                    mode_tag: "Co-op".into(),
                }),
                tags: vec!["coop".into()],
                host_peer_id: PeerId("pb_00112233445566778899aabb".into()),
                host_name: "Host".into(),
                visibility: LobbyVisibility::Public,
                has_password: false,
                locked: false,
                whitelist_only: false,
                max_players: 8,
                player_count: 1,
                host_virtual_ip: Ipv4Addr::new(100, 88, 0, 1),
                created_at: 1000,
            },
            host_endpoints: vec!["203.0.113.10:51820".parse().unwrap()],
            host_x25519_pub: "aa".repeat(32),
            host_ed25519_pub: "bb".repeat(32),
            signature_hex: "cc".repeat(64),
        };
        let encoded = serde_json::to_string(&req).unwrap();
        let decoded: SignalingRequest = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(decoded, SignalingRequest::PublishLobby { .. }));

        let resp = SignalingResponse::Published {
            lobby_id: "pb-pub-1".into(),
            expires_in_secs: 60,
        };
        let resp_json = serde_json::to_string(&resp).unwrap();
        let resp_decoded: SignalingResponse = serde_json::from_str(&resp_json).unwrap();
        assert!(matches!(resp_decoded, SignalingResponse::Published { expires_in_secs: 60, .. }));
    }
}
