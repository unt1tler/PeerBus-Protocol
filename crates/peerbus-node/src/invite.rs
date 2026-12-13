use crate::error::{NodeError, NodeResult};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use peerbus_proto::{identity::PeerId, lobby::GameDescriptor};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const INVITE_PREFIX: &str = "pb1:";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteTicket {
    pub lobby_id: String,
    #[serde(default)]
    pub lobby_name: String,
    pub endpoints: Vec<SocketAddr>,
    pub host_peer_id: PeerId,
    pub host_ed25519_pub: [u8; 32],
    pub has_password: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game: Option<GameDescriptor>,
}

impl InviteTicket {
    pub fn encode(&self) -> NodeResult<String> {
        if self.lobby_id.trim().is_empty() || self.endpoints.is_empty() {
            return Err(NodeError::Invite("missing lobby id or host endpoints"));
        }
        if !self.host_peer_id.is_valid_format() {
            return Err(NodeError::Invite("invalid host peer id"));
        }
        let json = serde_json::to_vec(self)?;
        Ok(format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
    }

    pub fn decode(raw: &str) -> NodeResult<Self> {
        let trimmed = raw.trim();
        let encoded = trimmed
            .strip_prefix(INVITE_PREFIX)
            .ok_or(NodeError::Invite("expected pb1: prefix"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| NodeError::Invite("invalid base64url payload"))?;
        let ticket: Self = serde_json::from_slice(&bytes)?;
        if ticket.lobby_id.trim().is_empty() || ticket.endpoints.is_empty() {
            return Err(NodeError::Invite("missing lobby id or host endpoints"));
        }
        if !ticket.host_peer_id.is_valid_format() {
            return Err(NodeError::Invite("invalid host peer id"));
        }
        Ok(ticket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peerbus_proto::identity::PeerIdentity;

    #[test]
    fn invite_roundtrip() {
        let host = PeerIdentity::generate("Host");
        let ticket = InviteTicket {
            lobby_id: "pb-room-77".into(),
            lobby_name: "Late Night Co-op".into(),
            endpoints: vec!["203.0.113.42:51820".parse().unwrap()],
            host_peer_id: host.peer_id.clone(),
            host_ed25519_pub: host.verifying_key_bytes(),
            has_password: true,
            game: None,
        };
        let encoded = ticket.encode().unwrap();
        assert!(encoded.starts_with(INVITE_PREFIX));
        let decoded = InviteTicket::decode(&encoded).unwrap();
        assert_eq!(decoded, ticket);
    }
}
