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

    #[tokio::test]
    async fn lobby_full_lock_whitelist_and_self_join_guard() {
        let host_id = PeerIdentity::generate("Host");
        let p1 = PeerIdentity::generate("One");
        let p2 = PeerIdentity::generate("Two");
        let p3 = PeerIdentity::generate("Three");

        let mut cfg = test_host_config(None);
        cfg.max_players = 2;
        let (host_tun, _host_nic) = loopback_nic(16);
        let host = HostHub::start(host_id.clone(), cfg, host_tun).await.unwrap();
        let ticket = InviteTicket::decode(&host.invite_ticket().await.unwrap()).unwrap();

        let (self_tun, _self_nic) = loopback_nic(4);
        let self_join = tokio::time::timeout(
            Duration::from_secs(4),
            GuestNode::connect(host_id, GuestConfig::from_invite(ticket.clone(), None), self_tun),
        )
        .await;
        assert!(matches!(self_join, Ok(Err(NodeError::Timeout))));

        let (t1, _t1_nic) = loopback_nic(16);
        let g1 = GuestNode::connect(p1.clone(), GuestConfig::from_invite(ticket.clone(), None), t1)
            .await
            .unwrap();
        assert_eq!(g1.assigned_ip(), Ipv4Addr::new(100, 88, 0, 2));

        let (t2, _t2_nic) = loopback_nic(16);
        let full_res =
            GuestNode::connect(p2.clone(), GuestConfig::from_invite(ticket.clone(), None), t2)
                .await;
        assert!(matches!(
            full_res,
            Err(NodeError::HandshakeRejected(JoinRejection::LobbyFull))
        ));

        assert!(host.kick_peer(p1.peer_id.clone(), "slot needed").await.unwrap());
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!g1.is_connected());
        assert_eq!(g1.disconnect_reason().as_deref(), Some("slot needed"));

        let (t2b, _t2b_nic) = loopback_nic(16);
        let g2 = GuestNode::connect(p2.clone(), GuestConfig::from_invite(ticket.clone(), None), t2b)
            .await
            .unwrap();
        assert_eq!(g2.assigned_ip(), Ipv4Addr::new(100, 88, 0, 2));
        g2.disconnect().await;

        host.set_locked(true).await.unwrap();
        let (t3a, _t3a_nic) = loopback_nic(16);
        let locked_res =
            GuestNode::connect(p3.clone(), GuestConfig::from_invite(ticket.clone(), None), t3a)
                .await;
        assert!(matches!(
            locked_res,
            Err(NodeError::HandshakeRejected(JoinRejection::LobbyLocked))
        ));

        host.set_locked(false).await.unwrap();
        host.set_whitelist_only(true).await.unwrap();
        let (t3b, _t3b_nic) = loopback_nic(16);
        let wl_res =
            GuestNode::connect(p3.clone(), GuestConfig::from_invite(ticket.clone(), None), t3b)
                .await;
        assert!(matches!(
            wl_res,
            Err(NodeError::HandshakeRejected(JoinRejection::WhitelistRequired))
        ));

        host.add_whitelist(p3.peer_id.clone()).await.unwrap();
        assert_eq!(host.whitelist().await.unwrap(), vec![p3.peer_id.clone()]);

        let (t3c, _t3c_nic) = loopback_nic(16);
        let g3 = GuestNode::connect(p3.clone(), GuestConfig::from_invite(ticket.clone(), None), t3c)
            .await
            .unwrap();

        host.block_peer(p1.peer_id.clone(), "toxic").await.unwrap();
        let blocks = host.blocklist().await.unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].peer_id, p1.peer_id);
        assert_eq!(blocks[0].reason, "toxic");

        g3.disconnect().await;
        host.shutdown().await;
    }

    #[tokio::test]
    async fn anti_spoof_oversized_fast_reconnect_and_ack_retransmit() {
        use peerbus_proto::{
            crypto::EphemeralKeypair,
            packet::{FrameHeader, FrameKind, HEADER_LEN, VIRTUAL_MTU},
        };
        use tokio::net::UdpSocket;

        let host_id = PeerIdentity::generate("Host");
        let a_id = PeerIdentity::generate("Alice");
        let b_id = PeerIdentity::generate("Bob");

        let (host_tun, mut host_nic) = loopback_nic(32);
        let (a_tun, a_nic) = loopback_nic(32);
        let (b_tun, mut b_nic) = loopback_nic(32);

        let host = HostHub::start(host_id, test_host_config(None), host_tun)
            .await
            .unwrap();
        let ticket = InviteTicket::decode(&host.invite_ticket().await.unwrap()).unwrap();

        let guest_a = GuestNode::connect(
            a_id.clone(),
            GuestConfig::from_invite(ticket.clone(), None),
            a_tun,
        )
        .await
        .unwrap();
        let guest_b = GuestNode::connect(
            b_id.clone(),
            GuestConfig::from_invite(ticket.clone(), None),
            b_tun,
        )
        .await
        .unwrap();

        let spoofed_pkt = build_test_ipv4_udp_packet(
            guest_b.assigned_ip(),
            host.virtual_ip(),
            27015,
            27015,
            b"spoofed",
        );
        a_nic.send_packet(spoofed_pkt).await.unwrap();

        let oversized = vec![0x45u8; VIRTUAL_MTU + 50];
        a_nic.send_packet(oversized).await.unwrap();

        let non_ipv4 = vec![0x60u8; 40];
        a_nic.send_packet(non_ipv4).await.unwrap();

        assert!(
            tokio::time::timeout(Duration::from_millis(120), host_nic.recv_packet())
                .await
                .is_err()
        );

        let valid = build_test_ipv4_udp_packet(
            guest_a.assigned_ip(),
            guest_b.assigned_ip(),
            27015,
            27015,
            b"legit",
        );
        a_nic.send_packet(valid.clone()).await.unwrap();
        let rx_b = tokio::time::timeout(Duration::from_secs(2), b_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_b, valid);

        let (a2_tun, a2_nic) = loopback_nic(32);
        let guest_a2 = GuestNode::connect(a_id, GuestConfig::from_invite(ticket.clone(), None), a2_tun)
            .await
            .unwrap();
        assert_eq!(guest_a2.assigned_ip(), Ipv4Addr::new(100, 88, 0, 2));

        let valid2 = build_test_ipv4_udp_packet(
            guest_a2.assigned_ip(),
            guest_b.assigned_ip(),
            27020,
            27021,
            b"reconnected",
        );
        a2_nic.send_packet(valid2.clone()).await.unwrap();
        let rx_b2 = tokio::time::timeout(Duration::from_secs(2), b_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_b2, valid2);

        let raw_peer = PeerIdentity::generate("RawPeer");
        let raw_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raw_eph = EphemeralKeypair::generate();
        let ed_pub = raw_peer.verifying_key_bytes();
        let hello_signable = crate::wire::HandshakeHelloPayload::signable_bytes(
            &raw_peer.peer_id,
            "RawPeer",
            &ed_pub,
            &raw_eph.public,
            1,
        );
        let hello = crate::wire::HandshakeHelloPayload {
            peer_id: raw_peer.peer_id.clone(),
            display_name: "RawPeer".into(),
            ed25519_pub: ed_pub,
            x25519_pub: raw_eph.public,
            timestamp: 1,
            signature: raw_peer.sign(&hello_signable).to_vec(),
        };
        let hello_hdr = FrameHeader {
            kind: FrameKind::HandshakeHello,
            flags: 0,
            peer_slot: 0,
            seq: 0,
        };
        let mut pkt = hello_hdr.encode().to_vec();
        pkt.extend_from_slice(&serde_json::to_vec(&hello).unwrap());
        raw_sock.send_to(&pkt, host.local_addr()).await.unwrap();

        let mut buf = [0u8; 4096];
        let (len, _) = raw_sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(FrameHeader::decode(&buf[..len]).unwrap().kind, FrameKind::HandshakeChallenge);
        let ch: crate::wire::HandshakeChallengePayload =
            serde_json::from_slice(&buf[HEADER_LEN..len]).unwrap();

        let init_signable = crate::wire::HandshakeInitPayload::signable_bytes(
            &raw_peer.peer_id,
            "RawPeer",
            &ed_pub,
            &raw_eph.public,
            &ch.challenge_nonce,
            &ch.cookie,
            None,
        );
        let init = crate::wire::HandshakeInitPayload {
            peer_id: raw_peer.peer_id.clone(),
            display_name: "RawPeer".into(),
            ed25519_pub: ed_pub,
            x25519_pub: raw_eph.public,
            challenge_nonce: ch.challenge_nonce,
            cookie: ch.cookie,
            password_proof: None,
            signature: raw_peer.sign(&init_signable).to_vec(),
        };
        let init_hdr = FrameHeader {
            kind: FrameKind::HandshakeInit,
            flags: 0,
            peer_slot: 0,
            seq: 0,
        };
        let mut init_pkt = init_hdr.encode().to_vec();
        init_pkt.extend_from_slice(&serde_json::to_vec(&init).unwrap());

        raw_sock.send_to(&init_pkt, host.local_addr()).await.unwrap();
        let (len1, _) = tokio::time::timeout(Duration::from_secs(2), raw_sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let ack1 = buf[..len1].to_vec();
        assert_eq!(FrameHeader::decode(&ack1).unwrap().kind, FrameKind::HandshakeAck);

        raw_sock.send_to(&init_pkt, host.local_addr()).await.unwrap();
        let (len2, _) = tokio::time::timeout(Duration::from_secs(2), raw_sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let ack2 = buf[..len2].to_vec();
        assert_eq!(ack1, ack2);

        guest_a.disconnect().await;
        guest_a2.disconnect().await;
        guest_b.disconnect().await;
        host.shutdown().await;
    }

    #[tokio::test]
    async fn large_lobby_directory_over_4kb_succeeds() {
        let host_id = PeerIdentity::generate("BigRoomHost");
        let mut cfg = test_host_config(None);
        cfg.max_players = 32;
        let (host_tun, _host_nic) = loopback_nic(128);
        let host = HostHub::start(host_id, cfg, host_tun).await.unwrap();
        let ticket = InviteTicket::decode(&host.invite_ticket().await.unwrap()).unwrap();

        let mut guests = Vec::new();
        let mut nics = Vec::new();
        for i in 0..24 {
            let pid = PeerIdentity::generate(format!("PlayerWithLongName_{i:02}"));
            let (tun, nic) = loopback_nic(16);
            let g = GuestNode::connect(pid, GuestConfig::from_invite(ticket.clone(), None), tun)
                .await
                .unwrap();
            guests.push(g);
            nics.push(nic);
        }

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(guests[0].peers().len(), 25);
        assert_eq!(guests[23].peers().len(), 25);

        for g in guests {
            g.disconnect().await;
        }
        host.shutdown().await;
    }
}
