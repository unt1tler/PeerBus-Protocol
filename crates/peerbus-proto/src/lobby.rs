use crate::{
    crypto::{constant_time_eq_32, hash_lobby_password},
    identity::PeerId,
    ProtoError, ProtoResult,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    net::Ipv4Addr,
};

pub const DEFAULT_SUBNET_PREFIX: [u8; 2] = [100, 88];
pub const DEFAULT_SUBNET_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LobbyVisibility {
    Public,
    Private,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NatPathKind {
    HostLocal,
    DirectUpnp,
    DirectPunch,
    DirectIpv6,
    ManualRelay,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GameDescriptor {
    pub app_id: Option<u32>,
    pub title: String,
    #[serde(default)]
    pub version_tag: String,
    #[serde(default)]
    pub mode_tag: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LobbyInfo {
    pub lobby_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game: Option<GameDescriptor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub host_peer_id: PeerId,
    pub host_name: String,
    pub visibility: LobbyVisibility,
    pub has_password: bool,
    pub locked: bool,
    pub whitelist_only: bool,
    pub max_players: u16,
    pub player_count: u16,
    pub host_virtual_ip: Ipv4Addr,
    pub created_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LobbyFilter {
    #[serde(default)]
    pub installed_app_ids: Vec<u32>,
    #[serde(default)]
    pub installed_titles: Vec<String>,
    #[serde(default)]
    pub search_query: String,
    #[serde(default)]
    pub only_installed: bool,
}

impl LobbyFilter {
    pub fn matches(&self, lobby: &LobbyInfo) -> bool {
        if lobby.visibility != LobbyVisibility::Public {
            return false;
        }
        if self.only_installed {
            let Some(ref game) = lobby.game else {
                return false;
            };
            let app_match = game
                .app_id
                .is_some_and(|id| self.installed_app_ids.contains(&id));
            let title_match = self
                .installed_titles
                .iter()
                .any(|t| t.eq_ignore_ascii_case(game.title.trim()));
            if !app_match && !title_match {
                return false;
            }
        }
        let q = self.search_query.trim().to_ascii_lowercase();
        if !q.is_empty() {
            let game_hit = lobby
                .game
                .as_ref()
                .is_some_and(|g| g.title.to_ascii_lowercase().contains(&q));
            let tag_hit = lobby
                .tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(&q));
            let hit = lobby.name.to_ascii_lowercase().contains(&q)
                || game_hit
                || tag_hit
                || lobby.host_name.to_ascii_lowercase().contains(&q)
                || lobby.lobby_id.to_ascii_lowercase().contains(&q);
            if !hit {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JoinRejection {
    Blocked,
    LobbyLocked,
    LobbyFull,
    WhitelistRequired,
    InvalidPassword,
}

impl fmt::Display for JoinRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked => f.write_str("you are blocked by this host"),
            Self::LobbyLocked => f.write_str("this lobby is locked"),
            Self::LobbyFull => f.write_str("this lobby is full"),
            Self::WhitelistRequired => f.write_str("this lobby is whitelist-only"),
            Self::InvalidPassword => f.write_str("incorrect lobby password"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedPeerInfo {
    pub peer_id: PeerId,
    pub display_name: String,
    pub peer_slot: u16,
    pub virtual_ip: Ipv4Addr,
    pub ping_ms: Option<u32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub nat_path: NatPathKind,
    pub joined_at: u64,
    pub is_host: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockEntry {
    pub peer_id: PeerId,
    pub display_name: String,
    pub blocked_at: u64,
    #[serde(default)]
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct AccessControl {
    pub lobby_id: String,
    pub visibility: LobbyVisibility,
    pub locked: bool,
    pub whitelist_only: bool,
    pub max_players: u16,
    password_hash: Option<[u8; 32]>,
    whitelist: BTreeSet<PeerId>,
    blocklist: HashMap<PeerId, BlockEntry>,
}

impl AccessControl {
    pub fn new(
        lobby_id: impl Into<String>,
        visibility: LobbyVisibility,
        password: Option<&str>,
        max_players: u16,
    ) -> Self {
        let lobby_id = lobby_id.into();
        let password_hash = password
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| hash_lobby_password(&lobby_id, p));
        Self {
            lobby_id,
            visibility,
            locked: false,
            whitelist_only: false,
            max_players: max_players.clamp(2, 64),
            password_hash,
            whitelist: BTreeSet::new(),
            blocklist: HashMap::new(),
        }
    }

    pub fn has_password(&self) -> bool {
        self.password_hash.is_some()
    }

    pub fn set_password(&mut self, new_password: Option<&str>) {
        self.password_hash = new_password
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| hash_lobby_password(&self.lobby_id, p));
    }

    pub fn set_visibility(&mut self, visibility: LobbyVisibility) {
        self.visibility = visibility;
    }

    pub fn set_locked(&mut self, locked: bool) {
        self.locked = locked;
    }

    pub fn set_whitelist_only(&mut self, enabled: bool) {
        self.whitelist_only = enabled;
    }

    pub fn add_to_whitelist(&mut self, peer_id: PeerId) {
        self.blocklist.remove(&peer_id);
        self.whitelist.insert(peer_id);
    }

    pub fn remove_from_whitelist(&mut self, peer_id: &PeerId) -> bool {
        self.whitelist.remove(peer_id)
    }

    pub fn block_peer(
        &mut self,
        peer_id: PeerId,
        display_name: impl Into<String>,
        blocked_at: u64,
        reason: impl Into<String>,
    ) {
        self.whitelist.remove(&peer_id);
        self.blocklist.insert(
            peer_id.clone(),
            BlockEntry {
                peer_id,
                display_name: display_name.into(),
                blocked_at,
                reason: reason.into(),
            },
        );
    }

    pub fn unblock_peer(&mut self, peer_id: &PeerId) -> bool {
        self.blocklist.remove(peer_id).is_some()
    }

    pub fn whitelist(&self) -> Vec<PeerId> {
        self.whitelist.iter().cloned().collect()
    }

    pub fn blocklist(&self) -> Vec<BlockEntry> {
        self.blocklist.values().cloned().collect()
    }

    pub fn is_blocked(&self, peer_id: &PeerId) -> bool {
        self.blocklist.contains_key(peer_id)
    }

    pub fn check_join(
        &self,
        peer_id: &PeerId,
        current_players: u16,
        challenge_nonce: &[u8; 16],
        client_proof: Option<&[u8; 32]>,
    ) -> ProtoResult<()> {
        if self.blocklist.contains_key(peer_id) {
            return Err(ProtoError::AccessDenied(JoinRejection::Blocked));
        }
        if self.locked {
            return Err(ProtoError::AccessDenied(JoinRejection::LobbyLocked));
        }
        if current_players >= self.max_players {
            return Err(ProtoError::AccessDenied(JoinRejection::LobbyFull));
        }
        if self.whitelist_only && !self.whitelist.contains(peer_id) {
            return Err(ProtoError::AccessDenied(JoinRejection::WhitelistRequired));
        }
        if let Some(ref pw_hash) = self.password_hash {
            let Some(proof) = client_proof else {
                return Err(ProtoError::AccessDenied(JoinRejection::InvalidPassword));
            };
            let expected = crate::crypto::compute_password_proof(pw_hash, challenge_nonce);
            if !constant_time_eq_32(&expected, proof) {
                return Err(ProtoError::AccessDenied(JoinRejection::InvalidPassword));
            }
        }
        Ok(())
    }
}

pub struct SubnetAllocator {
    prefix_a: u8,
    prefix_b: u8,
    max_host_octets: u16,
    assigned: HashMap<u16, PeerId>,
}

impl SubnetAllocator {
    pub fn new(prefix_a: u8, prefix_b: u8, max_players: u16) -> Self {
        Self {
            prefix_a,
            prefix_b,
            max_host_octets: max_players.clamp(2, 250),
            assigned: HashMap::new(),
        }
    }

    pub fn host_ip(&self) -> Ipv4Addr {
        Ipv4Addr::new(self.prefix_a, self.prefix_b, 0, 1)
    }

    pub fn allocate_guest(&mut self, peer_id: PeerId) -> ProtoResult<(u16, Ipv4Addr)> {
        if let Some((&slot, _)) = self.assigned.iter().find(|(_, p)| *p == &peer_id) {
            return Ok((slot, self.ip_for_slot(slot)));
        }
        for slot in 2..=self.max_host_octets {
            if let std::collections::hash_map::Entry::Vacant(e) = self.assigned.entry(slot) {
                e.insert(peer_id);
                return Ok((slot, self.ip_for_slot(slot)));
            }
        }
        Err(ProtoError::SubnetFull(self.max_host_octets))
    }

    pub fn release(&mut self, peer_id: &PeerId) -> Option<u16> {
        let slot = self
            .assigned
            .iter()
            .find_map(|(&s, p)| (p == peer_id).then_some(s))?;
        self.assigned.remove(&slot);
        Some(slot)
    }

    pub fn ip_for_slot(&self, slot: u16) -> Ipv4Addr {
        Ipv4Addr::new(self.prefix_a, self.prefix_b, 0, slot as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::compute_password_proof;

    #[test]
    fn access_control_password_block_and_whitelist() {
        let mut acl = AccessControl::new("pb-room-1", LobbyVisibility::Private, Some("pass123"), 4);
        let alice = PeerId("pb_111111111111111111111111".to_owned());
        let bob = PeerId("pb_222222222222222222222222".to_owned());
        let nonce = [9u8; 16];

        let good_hash = hash_lobby_password("pb-room-1", "pass123");
        let good_proof = compute_password_proof(&good_hash, &nonce);
        let bad_hash = hash_lobby_password("pb-room-1", "wrong");
        let bad_proof = compute_password_proof(&bad_hash, &nonce);

        assert!(acl.check_join(&alice, 1, &nonce, Some(&good_proof)).is_ok());
        assert!(matches!(
            acl.check_join(&alice, 1, &nonce, Some(&bad_proof)),
            Err(ProtoError::AccessDenied(JoinRejection::InvalidPassword))
        ));

        acl.set_password(Some("newpass"));
        assert!(matches!(
            acl.check_join(&alice, 1, &nonce, Some(&good_proof)),
            Err(ProtoError::AccessDenied(JoinRejection::InvalidPassword))
        ));
        let new_proof = compute_password_proof(&hash_lobby_password("pb-room-1", "newpass"), &nonce);
        assert!(acl.check_join(&alice, 1, &nonce, Some(&new_proof)).is_ok());

        acl.block_peer(bob.clone(), "Bob", 100, "griefing");
        assert!(matches!(
            acl.check_join(&bob, 1, &nonce, Some(&new_proof)),
            Err(ProtoError::AccessDenied(JoinRejection::Blocked))
        ));

        acl.set_whitelist_only(true);
        assert!(matches!(
            acl.check_join(&alice, 1, &nonce, Some(&new_proof)),
            Err(ProtoError::AccessDenied(JoinRejection::WhitelistRequired))
        ));
        acl.add_to_whitelist(alice.clone());
        assert!(acl.check_join(&alice, 1, &nonce, Some(&new_proof)).is_ok());
    }

    #[test]
    fn installed_game_filter_matches_only_installed_public_lobbies() {
        let public_pbz = LobbyInfo {
            lobby_id: "pb-1".to_owned(),
            name: "Co-op Run".to_owned(),
            game: Some(GameDescriptor {
                app_id: Some(4115450),
                title: "Phantom Blade Zero".to_owned(),
                version_tag: "1.0".to_owned(),
                mode_tag: "Goldberg".to_owned(),
            }),
            tags: vec![],
            host_peer_id: PeerId("pb_111111111111111111111111".to_owned()),
            host_name: "Host".to_owned(),
            visibility: LobbyVisibility::Public,
            has_password: false,
            locked: false,
            whitelist_only: false,
            max_players: 4,
            player_count: 1,
            host_virtual_ip: Ipv4Addr::new(100, 88, 0, 1),
            created_at: 1,
        };
        let mut private_pbz = public_pbz.clone();
        private_pbz.visibility = LobbyVisibility::Private;

        let general_room = LobbyInfo {
            lobby_id: "pb-2".to_owned(),
            name: String::new(),
            game: None,
            tags: vec!["general".to_owned()],
            host_peer_id: PeerId("pb_111111111111111111111111".to_owned()),
            host_name: "Host".to_owned(),
            visibility: LobbyVisibility::Public,
            has_password: false,
            locked: false,
            whitelist_only: false,
            max_players: 8,
            player_count: 1,
            host_virtual_ip: Ipv4Addr::new(100, 88, 0, 1),
            created_at: 2,
        };

        let filter = LobbyFilter {
            installed_app_ids: vec![4115450],
            installed_titles: vec![],
            search_query: String::new(),
            only_installed: true,
        };
        assert!(filter.matches(&public_pbz));
        assert!(!filter.matches(&private_pbz));
        assert!(!filter.matches(&general_room));

        let general_filter = LobbyFilter::default();
        assert!(general_filter.matches(&general_room));

        let other_filter = LobbyFilter {
            installed_app_ids: vec![2406770],
            only_installed: true,
            ..Default::default()
        };
        assert!(!other_filter.matches(&public_pbz));
    }

    #[test]
    fn subnet_allocator_assigns_and_recycles_guest_ips() {
        let mut alloc = SubnetAllocator::new(100, 88, 3);
        let p1 = PeerId("pb_111111111111111111111111".to_owned());
        let p2 = PeerId("pb_222222222222222222222222".to_owned());
        let p3 = PeerId("pb_333333333333333333333333".to_owned());

        assert_eq!(alloc.host_ip(), Ipv4Addr::new(100, 88, 0, 1));
        assert_eq!(alloc.allocate_guest(p1.clone()).unwrap(), (2, Ipv4Addr::new(100, 88, 0, 2)));
        assert_eq!(alloc.allocate_guest(p2.clone()).unwrap(), (3, Ipv4Addr::new(100, 88, 0, 3)));
        assert!(matches!(alloc.allocate_guest(p3.clone()), Err(ProtoError::SubnetFull(3))));

        assert_eq!(alloc.release(&p1), Some(2));
        assert_eq!(alloc.allocate_guest(p3).unwrap(), (2, Ipv4Addr::new(100, 88, 0, 2)));
    }
}
