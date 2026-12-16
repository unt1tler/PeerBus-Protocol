pub mod error;
pub mod guest;
pub mod hub;
pub mod invite;
pub mod nat;
pub mod relay;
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
            subnet_prefix: [100, 88],
            enable_stun: false,
            enable_upnp: false,
            relay_ws_url: None,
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
        cfg.max_players = 48;
        let (host_tun, _host_nic) = loopback_nic(128);
        let host = HostHub::start(host_id, cfg, host_tun).await.unwrap();
        let ticket = InviteTicket::decode(&host.invite_ticket().await.unwrap()).unwrap();

        let mut guests = Vec::new();
        let mut nics = Vec::new();
        for i in 0..32 {
            let pid = PeerIdentity::generate(format!("PlayerWithLongName_{i:02}"));
            let (tun, nic) = loopback_nic(16);
            let g = GuestNode::connect(pid, GuestConfig::from_invite(ticket.clone(), None), tun)
                .await
                .unwrap();
            guests.push(g);
            nics.push(nic);
        }

        let mut converged = false;
        for _ in 0..25 {
            if guests[0].peers().len() == 33
                && guests[15].peers().len() == 33
                && guests[31].peers().len() == 33
            {
                converged = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            converged,
            "32-guest directory did not converge: g0={}, g15={}, g31={}",
            guests[0].peers().len(),
            guests[15].peers().len(),
            guests[31].peers().len()
        );

        for g in guests {
            g.disconnect().await;
        }
        host.shutdown().await;
    }

    #[tokio::test]
    async fn malformed_tampered_replay_and_rogue_challenge_resilience() {
        use peerbus_proto::{
            crypto::EphemeralKeypair,
            packet::{FrameHeader, FrameKind, HEADER_LEN},
        };
        use tokio::net::UdpSocket;

        let host_id = PeerIdentity::generate("RealHost");
        let rogue_id = PeerIdentity::generate("RogueHost");
        let guest_id = PeerIdentity::generate("RealGuest");

        let (host_tun, mut host_nic) = loopback_nic(32);
        let host = HostHub::start(host_id.clone(), test_host_config(None), host_tun)
            .await
            .unwrap();
        let ticket = InviteTicket::decode(&host.invite_ticket().await.unwrap()).unwrap();

        let rogue_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rogue_addr = rogue_sock.local_addr().unwrap();
        let mut rogue_ticket = ticket.clone();
        rogue_ticket.endpoints = vec![rogue_addr];

        let rogue_handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((len, from)) =
                tokio::time::timeout(Duration::from_secs(2), rogue_sock.recv_from(&mut buf))
                    .await
                    .unwrap_or(Err(std::io::Error::other("timeout")))
            {
                if FrameHeader::decode(&buf[..len]).is_ok() {
                    let eph = EphemeralKeypair::generate();
                    let cookie = [9u8; 32];
                    let nonce = [8u8; 16];
                    let sign_bytes = crate::wire::HandshakeChallengePayload::signable_bytes(
                        &rogue_ticket.lobby_id,
                        &cookie,
                        &nonce,
                        &rogue_id.peer_id,
                        &eph.public,
                    );
                    let fake = crate::wire::HandshakeChallengePayload {
                        lobby_id: rogue_ticket.lobby_id.clone(),
                        cookie,
                        challenge_nonce: nonce,
                        host_peer_id: rogue_id.peer_id.clone(),
                        host_ed25519_pub: rogue_id.verifying_key_bytes(),
                        host_x25519_pub: eph.public,
                        signature: rogue_id.sign(&sign_bytes).to_vec(),
                    };
                    let hdr = FrameHeader {
                        kind: FrameKind::HandshakeChallenge,
                        flags: 0,
                        peer_slot: 0,
                        seq: 0,
                    };
                    let mut out = hdr.encode().to_vec();
                    out.extend_from_slice(&serde_json::to_vec(&fake).unwrap());
                    let _ = rogue_sock.send_to(&out, from).await;
                }
            }
        });

        let (bad_tun, _bad_nic) = loopback_nic(8);
        let mut mixed_ticket = ticket.clone();
        mixed_ticket.endpoints.insert(0, rogue_addr);
        let joined = GuestNode::connect(
            guest_id.clone(),
            GuestConfig::from_invite(mixed_ticket, None),
            bad_tun,
        )
        .await
        .unwrap();
        let _ = rogue_handle.await;

        let junk_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _ = junk_sock.send_to(b"PB01", host.local_addr()).await;
        let _ = junk_sock.send_to(b"BAD!123456789012", host.local_addr()).await;
        let unknown_hdr = [b'P', b'B', b'0', b'1', 250, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1];
        let _ = junk_sock.send_to(&unknown_hdr, host.local_addr()).await;

        let raw_peer = PeerIdentity::generate("RawTamperPeer");
        let raw_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raw_eph = EphemeralKeypair::generate();
        let ed_pub = raw_peer.verifying_key_bytes();
        let hs = crate::wire::HandshakeHelloPayload::signable_bytes(
            &raw_peer.peer_id,
            "RawTamperPeer",
            &ed_pub,
            &raw_eph.public,
            1,
        );
        let hello = crate::wire::HandshakeHelloPayload {
            peer_id: raw_peer.peer_id.clone(),
            display_name: "RawTamperPeer".into(),
            ed25519_pub: ed_pub,
            x25519_pub: raw_eph.public,
            timestamp: 1,
            signature: raw_peer.sign(&hs).to_vec(),
        };
        let mut hpkt = FrameHeader {
            kind: FrameKind::HandshakeHello,
            flags: 0,
            peer_slot: 0,
            seq: 0,
        }
        .encode()
        .to_vec();
        hpkt.extend_from_slice(&serde_json::to_vec(&hello).unwrap());
        raw_sock.send_to(&hpkt, host.local_addr()).await.unwrap();

        let mut buf = [0u8; 4096];
        let (len, _) = raw_sock.recv_from(&mut buf).await.unwrap();
        let ch: crate::wire::HandshakeChallengePayload =
            serde_json::from_slice(&buf[HEADER_LEN..len]).unwrap();
        let isig = crate::wire::HandshakeInitPayload::signable_bytes(
            &raw_peer.peer_id,
            "RawTamperPeer",
            &ed_pub,
            &raw_eph.public,
            &ch.challenge_nonce,
            &ch.cookie,
            None,
        );
        let init = crate::wire::HandshakeInitPayload {
            peer_id: raw_peer.peer_id.clone(),
            display_name: "RawTamperPeer".into(),
            ed25519_pub: ed_pub,
            x25519_pub: raw_eph.public,
            challenge_nonce: ch.challenge_nonce,
            cookie: ch.cookie,
            password_proof: None,
            signature: raw_peer.sign(&isig).to_vec(),
        };
        let mut ipkt = FrameHeader {
            kind: FrameKind::HandshakeInit,
            flags: 0,
            peer_slot: 0,
            seq: 0,
        }
        .encode()
        .to_vec();
        ipkt.extend_from_slice(&serde_json::to_vec(&init).unwrap());
        raw_sock.send_to(&ipkt, host.local_addr()).await.unwrap();

        let (alen, _) = raw_sock.recv_from(&mut buf).await.unwrap();
        let ahdr = FrameHeader::decode(&buf[..alen]).unwrap();
        assert_eq!(ahdr.kind, FrameKind::HandshakeAck);

        let mut keys = raw_eph
            .derive_session(&ch.host_x25519_pub, &ticket.lobby_id, true)
            .unwrap();
        let plain = keys.open(ahdr.seq, &buf[..HEADER_LEN], &buf[HEADER_LEN..alen]).unwrap();
        let ack: crate::wire::HandshakeAckPayload = serde_json::from_slice(&plain).unwrap();

        let good_ip = build_test_ipv4_udp_packet(ack.assigned_ip, ack.host_ip, 5000, 5000, b"ok");
        let hdr = FrameHeader {
            kind: FrameKind::UnicastIp,
            flags: 0,
            peer_slot: ack.assigned_slot,
            seq: keys.next_tx_seq(),
        };
        let mut hdr_bytes = hdr.encode();
        let (_, ct) = keys.seal(&hdr_bytes, &good_ip).unwrap();

        let mut tampered_ct = hdr_bytes.to_vec();
        tampered_ct.extend_from_slice(&ct);
        let last = tampered_ct.len() - 1;
        tampered_ct[last] ^= 0xFF;
        raw_sock.send_to(&tampered_ct, host.local_addr()).await.unwrap();

        hdr_bytes[5] = 0x77;
        let mut tampered_aad = hdr_bytes.to_vec();
        tampered_aad.extend_from_slice(&ct);
        raw_sock.send_to(&tampered_aad, host.local_addr()).await.unwrap();

        hdr_bytes[5] = 0;
        let mut valid_wire = hdr_bytes.to_vec();
        valid_wire.extend_from_slice(&ct);
        raw_sock.send_to(&valid_wire, host.local_addr()).await.unwrap();

        let rx1 = tokio::time::timeout(Duration::from_secs(2), host_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx1, good_ip);

        raw_sock.send_to(&valid_wire, host.local_addr()).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), host_nic.recv_packet())
                .await
                .is_err()
        );

        joined.disconnect().await;
        host.shutdown().await;
    }

    #[tokio::test]
    async fn live_directory_rtt_disconnect_shutdown_and_stress() {
        let host_id = PeerIdentity::generate("Host");
        let a_id = PeerIdentity::generate("Alice");
        let b_id = PeerIdentity::generate("Bob");

        let (host_tun, host_nic) = loopback_nic(256);
        let (a_tun, a_nic) = loopback_nic(256);
        let (b_tun, mut b_nic) = loopback_nic(256);

        let host = HostHub::start(host_id, test_host_config(None), host_tun)
            .await
            .unwrap();
        let ticket = InviteTicket::decode(&host.invite_ticket().await.unwrap()).unwrap();

        let guest_a = GuestNode::connect(a_id, GuestConfig::from_invite(ticket.clone(), None), a_tun)
            .await
            .unwrap();
        assert_eq!(guest_a.peers().len(), 2);

        let guest_b = GuestNode::connect(b_id, GuestConfig::from_invite(ticket, None), b_tun)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(guest_a.peers().len(), 3);
        assert_eq!(guest_b.peers().len(), 3);

        host.set_locked(true).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(guest_a.lobby_info().locked);
        assert!(guest_b.lobby_info().locked);

        tokio::time::sleep(Duration::from_millis(2200)).await;
        let peers = host.connected_peers().await.unwrap();
        assert!(peers.iter().filter(|p| !p.is_host).all(|p| p.ping_ms.is_some()));

        let a_ip = guest_a.assigned_ip();
        let b_ip = guest_b.assigned_ip();
        let h_ip = host.virtual_ip();
        let a_send = tokio::spawn(async move {
            for i in 0u16..40 {
                let pkt = build_test_ipv4_udp_packet(
                    a_ip,
                    b_ip,
                    3000 + i,
                    4000 + i,
                    format!("msg-{i}").as_bytes(),
                );
                a_nic.send_packet(pkt).await.unwrap();
            }
            a_nic
        });
        let b_send = tokio::spawn(async move {
            for _ in 0..40 {
                let pkt = tokio::time::timeout(Duration::from_secs(3), b_nic.recv_packet())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(pkt[12..16], a_ip.octets());
            }
            b_nic
        });
        let _a_nic = a_send.await.unwrap();
        let mut _b_nic = b_send.await.unwrap();

        let mcast = build_test_ipv4_udp_packet(
            h_ip,
            Ipv4Addr::new(224, 0, 0, 251),
            5353,
            5353,
            b"mdns-query",
        );
        host_nic.send_packet(mcast.clone()).await.unwrap();
        let rx_mcast = tokio::time::timeout(Duration::from_secs(2), _b_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_mcast, mcast);

        let peers_after = host.connected_peers().await.unwrap();
        let alice_info = peers_after.iter().find(|p| p.virtual_ip == a_ip).unwrap();
        assert!(alice_info.rx_bytes >= 40 * 30);

        guest_b.disconnect().await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(host.connected_peers().await.unwrap().len(), 2);
        assert_eq!(guest_a.peers().len(), 2);

        host.shutdown().await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!guest_a.is_connected());
        assert_eq!(guest_a.disconnect_reason().as_deref(), Some("host closed lobby"));
    }

    #[tokio::test]
    async fn ipv6_host_and_guest_end_to_end() {
        let host_id = PeerIdentity::generate("V6Host");
        let guest_id = PeerIdentity::generate("V6Guest");
        let (host_tun, mut host_nic) = loopback_nic(16);
        let (guest_tun, guest_nic) = loopback_nic(16);

        let mut cfg = test_host_config(Some("v6pass"));
        cfg.bind_addr = "[::1]:0".parse().unwrap();

        let host = HostHub::start(host_id, cfg, host_tun).await.unwrap();
        assert!(host.local_addr().is_ipv6());

        let invite = host.invite_ticket().await.unwrap();
        let ticket = InviteTicket::decode(&invite).unwrap();
        assert!(ticket.endpoints.iter().all(|e| e.is_ipv6()));

        let g_cfg = GuestConfig::from_invite(ticket, Some("v6pass".into()));
        assert!(g_cfg.bind_addr.is_ipv6());

        let guest = GuestNode::connect(guest_id, g_cfg, guest_tun).await.unwrap();
        let pkt = build_test_ipv4_udp_packet(
            guest.assigned_ip(),
            host.virtual_ip(),
            9000,
            9001,
            b"ipv6-tunnel-ok",
        );
        guest_nic.send_packet(pkt.clone()).await.unwrap();
        let rx = tokio::time::timeout(Duration::from_secs(2), host_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx, pkt);

        guest.disconnect().await;
        host.shutdown().await;
    }

    #[tokio::test]
    async fn concurrent_joins_and_authenticated_nat_roaming() {
        use peerbus_proto::{
            crypto::EphemeralKeypair,
            packet::{FrameHeader, FrameKind, HEADER_LEN},
        };
        use tokio::net::UdpSocket;

        let host_id = PeerIdentity::generate("RaceHost");
        let mut cfg = test_host_config(Some("racepw"));
        cfg.max_players = 16;
        let (host_tun, host_nic) = loopback_nic(64);
        let host = HostHub::start(host_id, cfg, host_tun).await.unwrap();
        let ticket = InviteTicket::decode(&host.invite_ticket().await.unwrap()).unwrap();

        let mut join_handles = Vec::new();
        for i in 0..10 {
            let pid = PeerIdentity::generate(format!("Racer{i}"));
            let t = ticket.clone();
            join_handles.push(tokio::spawn(async move {
                let (tun, nic) = loopback_nic(16);
                let g = GuestNode::connect(pid, GuestConfig::from_invite(t, Some("racepw".into())), tun)
                    .await
                    .unwrap();
                (g, nic)
            }));
        }

        let mut guests = Vec::new();
        let mut nics = Vec::new();
        for h in join_handles {
            let (g, nic) = h.await.unwrap();
            guests.push(g);
            nics.push(nic);
        }

        let ips: std::collections::BTreeSet<Ipv4Addr> =
            guests.iter().map(|g| g.assigned_ip()).collect();
        assert_eq!(ips.len(), 10);
        assert_eq!(host.connected_peers().await.unwrap().len(), 11);

        let roam_peer = PeerIdentity::generate("Roamer");
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let eph = EphemeralKeypair::generate();
        let ed_pub = roam_peer.verifying_key_bytes();
        let hs = crate::wire::HandshakeHelloPayload::signable_bytes(
            &roam_peer.peer_id,
            "Roamer",
            &ed_pub,
            &eph.public,
            1,
        );
        let hello = crate::wire::HandshakeHelloPayload {
            peer_id: roam_peer.peer_id.clone(),
            display_name: "Roamer".into(),
            ed25519_pub: ed_pub,
            x25519_pub: eph.public,
            timestamp: 1,
            signature: roam_peer.sign(&hs).to_vec(),
        };
        let mut hpkt = FrameHeader {
            kind: FrameKind::HandshakeHello,
            flags: 0,
            peer_slot: 0,
            seq: 0,
        }
        .encode()
        .to_vec();
        hpkt.extend_from_slice(&serde_json::to_vec(&hello).unwrap());
        sock_a.send_to(&hpkt, host.local_addr()).await.unwrap();

        let mut buf = [0u8; 4096];
        let (len, _) = sock_a.recv_from(&mut buf).await.unwrap();
        let ch: crate::wire::HandshakeChallengePayload =
            serde_json::from_slice(&buf[HEADER_LEN..len]).unwrap();
        let pw_proof = peerbus_proto::crypto::compute_password_proof(
            &peerbus_proto::crypto::hash_lobby_password(&ticket.lobby_id, "racepw"),
            &ch.challenge_nonce,
        );
        let isig = crate::wire::HandshakeInitPayload::signable_bytes(
            &roam_peer.peer_id,
            "Roamer",
            &ed_pub,
            &eph.public,
            &ch.challenge_nonce,
            &ch.cookie,
            Some(&pw_proof),
        );
        let init = crate::wire::HandshakeInitPayload {
            peer_id: roam_peer.peer_id.clone(),
            display_name: "Roamer".into(),
            ed25519_pub: ed_pub,
            x25519_pub: eph.public,
            challenge_nonce: ch.challenge_nonce,
            cookie: ch.cookie,
            password_proof: Some(pw_proof),
            signature: roam_peer.sign(&isig).to_vec(),
        };
        let mut ipkt = FrameHeader {
            kind: FrameKind::HandshakeInit,
            flags: 0,
            peer_slot: 0,
            seq: 0,
        }
        .encode()
        .to_vec();
        ipkt.extend_from_slice(&serde_json::to_vec(&init).unwrap());
        sock_a.send_to(&ipkt, host.local_addr()).await.unwrap();

        let (alen, _) = sock_a.recv_from(&mut buf).await.unwrap();
        let ahdr = FrameHeader::decode(&buf[..alen]).unwrap();
        let mut keys = eph
            .derive_session(&ch.host_x25519_pub, &ticket.lobby_id, true)
            .unwrap();
        let plain = keys.open(ahdr.seq, &buf[..HEADER_LEN], &buf[HEADER_LEN..alen]).unwrap();
        let ack: crate::wire::HandshakeAckPayload = serde_json::from_slice(&plain).unwrap();

        let ping_payload = serde_json::to_vec(&crate::wire::PingPayload { sent_at_ms: 42 }).unwrap();
        let ping_hdr = FrameHeader {
            kind: FrameKind::Ping,
            flags: 0,
            peer_slot: ack.assigned_slot,
            seq: keys.next_tx_seq(),
        }
        .encode();
        let (_, ping_ct) = keys.seal(&ping_hdr, &ping_payload).unwrap();
        let mut roamed_pkt = ping_hdr.to_vec();
        roamed_pkt.extend_from_slice(&ping_ct);

        sock_b.send_to(&roamed_pkt, host.local_addr()).await.unwrap();
        let (plen, _) = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let phdr = FrameHeader::decode(&buf[..plen]).unwrap();
        assert_eq!(phdr.kind, FrameKind::Pong);

        let reply_pkt =
            build_test_ipv4_udp_packet(host.virtual_ip(), ack.assigned_ip, 8000, 8001, b"after-roam");
        host_nic.send_packet(reply_pkt.clone()).await.unwrap();
        let (rlen, _) = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let rhdr = FrameHeader::decode(&buf[..rlen]).unwrap();
        assert_eq!(rhdr.kind, FrameKind::UnicastIp);
        let decrypted = keys
            .open(rhdr.seq, &buf[..HEADER_LEN], &buf[HEADER_LEN..rlen])
            .unwrap();
        assert_eq!(decrypted, reply_pkt);

        for g in guests {
            g.disconnect().await;
        }
        host.shutdown().await;
    }

    #[tokio::test]
    async fn multi_live_rooms_on_distinct_subnets() {
        let host_a_id = PeerIdentity::generate("HostA");
        let host_b_id = PeerIdentity::generate("HostB");
        let guest_a_id = PeerIdentity::generate("GuestA");
        let guest_b_id = PeerIdentity::generate("GuestB");

        let (ha_tun, mut ha_nic) = loopback_nic(64);
        let (hb_tun, mut hb_nic) = loopback_nic(64);
        let (ga_tun, mut ga_nic) = loopback_nic(64);
        let (gb_tun, mut gb_nic) = loopback_nic(64);

        let mut cfg_a = test_host_config(None);
        cfg_a.lobby_id = "room-a".into();
        cfg_a.name = "Room A".into();
        cfg_a.subnet_prefix = [100, 88];

        let mut cfg_b = test_host_config(None);
        cfg_b.lobby_id = "room-b".into();
        cfg_b.name = "Room B".into();
        cfg_b.subnet_prefix = [100, 89];

        let host_a = HostHub::start(host_a_id, cfg_a, ha_tun).await.unwrap();
        let host_b = HostHub::start(host_b_id, cfg_b, hb_tun).await.unwrap();
        assert_eq!(host_a.virtual_ip(), Ipv4Addr::new(100, 88, 0, 1));
        assert_eq!(host_b.virtual_ip(), Ipv4Addr::new(100, 89, 0, 1));

        let ticket_a = InviteTicket::decode(&host_a.invite_ticket().await.unwrap()).unwrap();
        let ticket_b = InviteTicket::decode(&host_b.invite_ticket().await.unwrap()).unwrap();

        let guest_a = GuestNode::connect(guest_a_id, GuestConfig::from_invite(ticket_a, None), ga_tun)
            .await
            .unwrap();
        let guest_b = GuestNode::connect(guest_b_id, GuestConfig::from_invite(ticket_b, None), gb_tun)
            .await
            .unwrap();
        assert_eq!(guest_a.assigned_ip(), Ipv4Addr::new(100, 88, 0, 2));
        assert_eq!(guest_b.assigned_ip(), Ipv4Addr::new(100, 89, 0, 2));

        let pkt_a = build_test_ipv4_udp_packet(
            guest_a.assigned_ip(),
            host_a.virtual_ip(),
            40001,
            40002,
            b"ping-room-a",
        );
        let pkt_b = build_test_ipv4_udp_packet(
            guest_b.assigned_ip(),
            host_b.virtual_ip(),
            40003,
            40004,
            b"ping-room-b",
        );
        ga_nic.send_packet(pkt_a.clone()).await.unwrap();
        gb_nic.send_packet(pkt_b.clone()).await.unwrap();

        let rx_a = tokio::time::timeout(Duration::from_secs(2), ha_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        let rx_b = tokio::time::timeout(Duration::from_secs(2), hb_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_a, pkt_a);
        assert_eq!(rx_b, pkt_b);

        let bcast_b = build_test_ipv4_udp_packet(
            host_b.virtual_ip(),
            Ipv4Addr::new(100, 89, 0, 255),
            40005,
            40005,
            b"bcast-room-b",
        );
        hb_nic.send_packet(bcast_b.clone()).await.unwrap();
        let rx_bcast = tokio::time::timeout(Duration::from_secs(2), gb_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_bcast, bcast_b);
        assert!(
            tokio::time::timeout(Duration::from_millis(80), ga_nic.recv_packet())
                .await
                .is_err()
        );

        guest_a.disconnect().await;
        guest_b.disconnect().await;
        host_a.shutdown().await;
        host_b.shutdown().await;
    }

    async fn spawn_mock_relay_server(hide_punch_ack: bool) -> (String, tokio::task::JoinHandle<()>) {
        use std::collections::HashMap;
        use futures_util::{SinkExt, StreamExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::Message;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_base = format!("ws://{addr}");

        let task = tokio::spawn(async move {
            let mut host_tx_opt: Option<tokio::sync::mpsc::UnboundedSender<Message>> = None;
            let mut guests: HashMap<u32, tokio::sync::mpsc::UnboundedSender<Message>> = HashMap::new();
            let (hub_evt_tx, mut hub_evt_rx) = tokio::sync::mpsc::unbounded_channel::<(u32, Message)>();
            let mut next_id = 1u32;

            loop {
                tokio::select! {
                    Ok((stream, _)) = listener.accept() => {
                        let mut role = String::from("guest");
                        let ws = tokio_tungstenite::accept_hdr_async(
                            stream,
                            |req: &tokio_tungstenite::tungstenite::handshake::server::Request, resp| {
                                if let Some(q) = req.uri().query() {
                                    if q.contains("role=host") {
                                        role = "host".into();
                                    }
                                }
                                Ok(resp)
                            },
                        )
                        .await
                        .unwrap();

                        let conn_id = if role == "host" { 0 } else { let id = next_id; next_id += 1; id };
                        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<Message>();
                        if conn_id == 0 {
                            host_tx_opt = Some(out_tx);
                        } else {
                            guests.insert(conn_id, out_tx);
                        }

                        let evt_tx = hub_evt_tx.clone();
                        let (mut sink, mut rx) = ws.split();
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    Some(out) = out_rx.recv() => {
                                        if sink.send(out).await.is_err() {
                                            break;
                                        }
                                    }
                                    msg = rx.next() => {
                                        let Some(Ok(m)) = msg else { break; };
                                        let _ = evt_tx.send((conn_id, m));
                                    }
                                }
                            }
                        });
                    }
                    Some((cid, msg)) = hub_evt_rx.recv() => {
                        if cid == 0 {
                            match msg {
                                Message::Text(txt) => {
                                    if let Ok(mut ctrl) = serde_json::from_str::<relay::RelayControlMsg>(&txt) {
                                        if let relay::RelayControlMsg::PunchAck { conn_id: Some(gid), ref mut host_endpoints } = ctrl {
                                            if hide_punch_ack {
                                                host_endpoints.clear();
                                            }
                                            if let Some(gtx) = guests.get(&gid) {
                                                let fwd = relay::RelayControlMsg::PunchAck {
                                                    conn_id: None,
                                                    host_endpoints: std::mem::take(host_endpoints),
                                                };
                                                let _ = gtx.send(Message::Text(serde_json::to_string(&fwd).unwrap().into()));
                                            }
                                        }
                                    }
                                }
                                Message::Binary(bin) => {
                                    if let Some((gid, payload)) = relay::decode_host_relay_frame(&bin) {
                                        if let Some(gtx) = guests.get(&gid) {
                                            let _ = gtx.send(Message::Binary(payload.to_vec().into()));
                                        }
                                    }
                                }
                                _ => {}
                            }
                        } else if let Some(ref htx) = host_tx_opt {
                            match msg {
                                Message::Text(txt) => {
                                    if let Ok(relay::RelayControlMsg::Punch { peer_id, endpoints, .. }) =
                                        serde_json::from_str::<relay::RelayControlMsg>(&txt)
                                    {
                                        let fwd = relay::RelayControlMsg::Punch {
                                            conn_id: Some(cid),
                                            peer_id,
                                            endpoints,
                                        };
                                        let _ = htx.send(Message::Text(serde_json::to_string(&fwd).unwrap().into()));
                                    }
                                }
                                Message::Binary(bin) => {
                                    let _ = htx.send(Message::Binary(
                                        relay::encode_host_relay_frame(cid, &bin).into(),
                                    ));
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        });
        (ws_base, task)
    }

    #[tokio::test]
    async fn relay_fallback_when_udp_blocked_routes_encrypted_lan_packets() {
        let (ws_base, srv_task) = spawn_mock_relay_server(true).await;

        let host_id = PeerIdentity::generate("HostRelay");
        let guest_id = PeerIdentity::generate("GuestRelay");
        let (host_tun, mut host_nic) = loopback_nic(64);
        let (guest_tun, mut guest_nic) = loopback_nic(64);

        let mut cfg = test_host_config(Some("relaypw"));
        cfg.relay_ws_url = Some(format!("{ws_base}/?role=host"));

        let host = HostHub::start(host_id, cfg, host_tun).await.unwrap();
        let mut ticket = InviteTicket::decode(&host.invite_ticket().await.unwrap()).unwrap();
        // Force guest UDP to fail against an unreachable discard endpoint so relay fallback runs.
        ticket.endpoints = vec!["127.0.0.1:9".parse().unwrap()];

        let g_cfg = GuestConfig::from_invite(ticket, Some("relaypw".into()))
            .with_relay_ws_url(format!("{ws_base}/?role=guest"));
        let guest = GuestNode::connect(guest_id, g_cfg, guest_tun).await.unwrap();
        assert_eq!(guest.assigned_ip(), Ipv4Addr::new(100, 88, 0, 2));

        let peers = host.connected_peers().await.unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[1].nat_path, peerbus_proto::lobby::NatPathKind::ManualRelay);

        let pkt = build_test_ipv4_udp_packet(
            guest.assigned_ip(),
            host.virtual_ip(),
            27015,
            27015,
            b"via-encrypted-relay",
        );
        guest_nic.send_packet(pkt.clone()).await.unwrap();
        let rx_host = tokio::time::timeout(Duration::from_secs(2), host_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_host, pkt);

        let bcast = build_test_ipv4_udp_packet(
            host.virtual_ip(),
            Ipv4Addr::new(100, 88, 0, 255),
            27016,
            27016,
            b"host-broadcast-relay",
        );
        host_nic.send_packet(bcast.clone()).await.unwrap();
        let rx_guest = tokio::time::timeout(Duration::from_secs(2), guest_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_guest, bcast);

        guest.disconnect().await;
        host.shutdown().await;
        srv_task.abort();
    }

    #[tokio::test]
    async fn signaling_punch_ack_delivers_live_udp_endpoint_and_keeps_direct_udp() {
        let (ws_base, srv_task) = spawn_mock_relay_server(false).await;

        let host_id = PeerIdentity::generate("HostPunch");
        let guest_id = PeerIdentity::generate("GuestPunch");
        let (host_tun, mut host_nic) = loopback_nic(64);
        let (guest_tun, mut guest_nic) = loopback_nic(64);

        let mut cfg = test_host_config(None);
        cfg.relay_ws_url = Some(format!("{ws_base}/?role=host"));

        let host = HostHub::start(host_id, cfg, host_tun).await.unwrap();
        let mut ticket = InviteTicket::decode(&host.invite_ticket().await.unwrap()).unwrap();
        // Simulate stale ticket endpoints; PunchAck must supply the real host UDP socket.
        ticket.endpoints = vec!["127.0.0.1:9".parse().unwrap()];

        let g_cfg = GuestConfig::from_invite(ticket, None)
            .with_relay_ws_url(format!("{ws_base}/?role=guest"));
        let guest = GuestNode::connect(guest_id, g_cfg, guest_tun).await.unwrap();

        let peers = host.connected_peers().await.unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[1].nat_path, peerbus_proto::lobby::NatPathKind::HostLocal);

        let pkt = build_test_ipv4_udp_packet(
            guest.assigned_ip(),
            host.virtual_ip(),
            28000,
            28001,
            b"direct-udp-after-punch-ack",
        );
        guest_nic.send_packet(pkt.clone()).await.unwrap();
        let rx_host = tokio::time::timeout(Duration::from_secs(2), host_nic.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx_host, pkt);

        let _ = guest_nic.recv_packet();
        guest.disconnect().await;
        host.shutdown().await;
        srv_task.abort();
    }
}
