pub mod error;
pub mod guest;
pub mod hub;
pub mod invite;
pub mod nat;
pub mod tun;
#[cfg(windows)]
pub mod wintun_nic;
mod wire;

pub use error::{NodeError, NodeResult};
pub use guest::{GuestConfig, GuestHandle, GuestNode};
pub use hub::{HostConfig, HostHandle, HostHub};
pub use invite::{InviteTicket, INVITE_PREFIX};
pub use nat::{NatReport, UpnpLease};
pub use tun::{build_test_ipv4_udp_packet, loopback_nic, AppNicHandle, TunIO};
#[cfg(windows)]
pub use wintun_nic::{locate_wintun_dll, WintunNic, WintunNicConfig};

#[cfg(test)]
mod tests {
    use super::*;
    use peerbus_proto::{
        identity::PeerIdentity,
        lobby::{JoinRejection, LobbyVisibility},
    };
    use std::net::Ipv4Addr;
    use std::time::Duration;

    fn test_host_config(password: Option<&str>) -> HostConfig {
        HostConfig {
            lobby_id: "pb-e2e-room".into(),
            name: "LAN Test Room".into(),
            game: None,
            tags: vec![],
            visibility: LobbyVisibility::Private,
            password: password.map(str::to_owned),
            max_players: 8,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            enable_stun: false,
            enable_upnp: false,
        }
    }

    #[tokio::test]
    async fn host_two_guests_unicast_broadcast_and_moderation() {
        let host_id = PeerIdentity::generate("HostPlayer");
        let guest_a_id = PeerIdentity::generate("Alice");
        let guest_b_id = PeerIdentity::generate("Bob");

        let (host_tun, mut host_nic) = loopback_nic(64);
        let (a_tun, mut a_nic) = loopback_nic(64);
        let (b_tun, mut b_nic) = loopback_nic(64);

        let host = HostHub::start(host_id, test_host_config(Some("secret123")), host_tun)
            .await
            .unwrap();
        assert_eq!(host.virtual_ip(), Ipv4Addr::new(100, 88, 0, 1));

        let invite_str = host.invite_ticket().await.unwrap();
        let ticket = InviteTicket::decode(&invite_str).unwrap();

        let (wrong_tun, _) = loopback_nic(8);
        let bad_join = GuestNode::connect(
            guest_a_id.clone(),
            GuestConfig::from_invite(ticket.clone(), Some("wrong".into())),
            wrong_tun,
        )
        .await;
        assert!(matches!(
            bad_join,
            Err(NodeError::HandshakeRejected(JoinRejection::InvalidPassword))
        ));

        let guest_a = GuestNode::connect(
            guest_a_id.clone(),
            GuestConfig::from_invite(ticket.clone(), Some("secret123".into())),
            a_tun,
        )
        .await
        .unwrap();
        let guest_b = GuestNode::connect(
            guest_b_id.clone(),
            GuestConfig::from_invite(ticket.clone(), Some("secret123".into())),
            b_tun,
        )
        .await
        .unwrap();

        assert_eq!(guest_a.assigned_ip(), Ipv4Addr::new(100, 88, 0, 2));
        assert_eq!(guest_b.assigned_ip(), Ipv4Addr::new(100, 88, 0, 3));
        assert_eq!(host.connected_peers().await.unwrap().len(), 3);

        let a_to_host = build_test_ipv4_udp_packet(
            guest_a.assigned_ip(),
            host.virtual_ip(),
            27015,
            27015,
            b"hello host",
        );
        a_nic.send_packet(a_to_host.clone()).await.unwrap();
        let rx_host = tokio::time::timeout(Duration::from_secs(2), host_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_host, a_to_host);

        let a_to_b = build_test_ipv4_udp_packet(
            guest_a.assigned_ip(),
            guest_b.assigned_ip(),
            27015,
            27016,
            b"peer to peer via hub",
        );
        a_nic.send_packet(a_to_b.clone()).await.unwrap();
        let rx_b = tokio::time::timeout(Duration::from_secs(2), b_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_b, a_to_b);

        let bcast = build_test_ipv4_udp_packet(
            host.virtual_ip(),
            Ipv4Addr::new(100, 88, 0, 255),
            47777,
            47777,
            b"lan game server discovery",
        );
        host_nic.send_packet(bcast.clone()).await.unwrap();
        let rx_a_bcast = tokio::time::timeout(Duration::from_secs(2), a_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        let rx_b_bcast = tokio::time::timeout(Duration::from_secs(2), b_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_a_bcast, bcast);
        assert_eq!(rx_b_bcast, bcast);

        host.set_password(Some("rotatedpw".into())).await.unwrap();
        let guest_c_id = PeerIdentity::generate("Charlie");
        let (c_tun, _) = loopback_nic(8);
        let old_pw_res = GuestNode::connect(
            guest_c_id.clone(),
            GuestConfig::from_invite(ticket.clone(), Some("secret123".into())),
            c_tun,
        )
        .await;
        assert!(matches!(
            old_pw_res,
            Err(NodeError::HandshakeRejected(JoinRejection::InvalidPassword))
        ));

        assert!(host.block_peer(guest_b_id.peer_id.clone(), "griefing").await.unwrap());
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!guest_b.is_connected());
        assert_eq!(guest_b.disconnect_reason().as_deref(), Some("griefing"));

        let (b2_tun, _) = loopback_nic(8);
        let blocked_rejoin = GuestNode::connect(
            guest_b_id.clone(),
            GuestConfig::from_invite(ticket.clone(), Some("rotatedpw".into())),
            b2_tun,
        )
        .await;
        assert!(matches!(
            blocked_rejoin,
            Err(NodeError::HandshakeRejected(JoinRejection::Blocked))
        ));

        assert!(host.unblock_peer(guest_b_id.peer_id.clone()).await.unwrap());
        let (b3_tun, _) = loopback_nic(8);
        let unblocked_join = GuestNode::connect(
            guest_b_id,
            GuestConfig::from_invite(ticket, Some("rotatedpw".into())),
            b3_tun,
        )
        .await;
        assert!(unblocked_join.is_ok());

        unblocked_join.unwrap().disconnect().await;
        guest_a.disconnect().await;
        host.shutdown().await;
    }
}
