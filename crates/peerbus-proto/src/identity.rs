use crate::{ProtoError, ProtoResult};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PeerId(pub String);

impl PeerId {
    pub fn from_verifying_key(key: &VerifyingKey) -> Self {
        let hash = Sha256::digest(key.as_bytes());
        Self(format!("pb_{}", hex::encode(&hash[..12])))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_valid_format(&self) -> bool {
        self.0.starts_with("pb_")
            && self.0.len() == 27
            && self.0[3..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SavedIdentity {
    pub secret_hex: String,
    pub display_name: String,
}

#[derive(Clone)]
pub struct PeerIdentity {
    signing_key: SigningKey,
    pub peer_id: PeerId,
    pub display_name: String,
}

impl PeerIdentity {
    pub fn generate(display_name: impl Into<String>) -> Self {
        let mut rng = OsRng;
        let signing_key = SigningKey::generate(&mut rng);
        let peer_id = PeerId::from_verifying_key(&signing_key.verifying_key());
        Self {
            signing_key,
            peer_id,
            display_name: sanitize_display_name(display_name.into()),
        }
    }

    pub fn from_saved(saved: &SavedIdentity) -> ProtoResult<Self> {
        let raw = hex::decode(saved.secret_hex.trim())
            .map_err(|_| ProtoError::InvalidIdentity("invalid hex secret"))?;
        let bytes: [u8; 32] = raw
            .try_into()
            .map_err(|_| ProtoError::InvalidIdentity("secret key must be 32 bytes"))?;
        let signing_key = SigningKey::from_bytes(&bytes);
        let peer_id = PeerId::from_verifying_key(&signing_key.verifying_key());
        Ok(Self {
            signing_key,
            peer_id,
            display_name: sanitize_display_name(saved.display_name.clone()),
        })
    }

    pub fn to_saved(&self) -> SavedIdentity {
        SavedIdentity {
            secret_hex: hex::encode(self.signing_key.to_bytes()),
            display_name: self.display_name.clone(),
        }
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }
}

pub fn verify_peer_signature(
    claimed_peer_id: &PeerId,
    verifying_key_bytes: &[u8; 32],
    message: &[u8],
    signature_bytes: &[u8; 64],
) -> ProtoResult<()> {
    let vk = VerifyingKey::from_bytes(verifying_key_bytes)
        .map_err(|_| ProtoError::InvalidIdentity("invalid ed25519 verifying key"))?;
    let derived = PeerId::from_verifying_key(&vk);
    if &derived != claimed_peer_id {
        return Err(ProtoError::InvalidSignature);
    }
    let sig = Signature::from_bytes(signature_bytes);
    vk.verify(message, &sig)
        .map_err(|_| ProtoError::InvalidSignature)
}

pub fn sanitize_display_name(raw: String) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(32)
        .collect::<String>()
        .trim()
        .to_owned();
    if cleaned.is_empty() {
        "Player".to_owned()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_roundtrip_and_signature_verification() {
        let alice = PeerIdentity::generate("Alice");
        assert!(alice.peer_id.is_valid_format());

        let saved = alice.to_saved();
        let restored = PeerIdentity::from_saved(&saved).unwrap();
        assert_eq!(restored.peer_id, alice.peer_id);

        let msg = b"join-lobby-123";
        let sig = alice.sign(msg);
        let pub_bytes = alice.verifying_key_bytes();
        assert!(verify_peer_signature(&alice.peer_id, &pub_bytes, msg, &sig).is_ok());

        let bob = PeerIdentity::generate("Bob");
        assert!(verify_peer_signature(&bob.peer_id, &pub_bytes, msg, &sig).is_err());
        assert!(verify_peer_signature(&alice.peer_id, &pub_bytes, b"tampered", &sig).is_err());
    }
}
