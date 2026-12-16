use crate::{ProtoError, ProtoResult};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

pub const AEAD_TAG_LEN: usize = 16;

pub struct EphemeralKeypair {
    secret: X25519Secret,
    pub public: [u8; 32],
}

impl EphemeralKeypair {
    pub fn generate() -> Self {
        let secret = X25519Secret::random_from_rng(OsRng);
        let public = X25519Public::from(&secret).to_bytes();
        Self { secret, public }
    }

    pub fn derive_session(
        self,
        remote_public: &[u8; 32],
        lobby_id: &str,
        is_initiator: bool,
    ) -> ProtoResult<SessionKeys> {
        let remote = X25519Public::from(*remote_public);
        let shared = self.secret.diffie_hellman(&remote);
        if !shared.was_contributory() {
            return Err(ProtoError::CryptoFailure);
        }

        let tx_label = if is_initiator {
            b"peerbus-c2s-v1"
        } else {
            b"peerbus-s2c-v1"
        };
        let rx_label = if is_initiator {
            b"peerbus-s2c-v1"
        } else {
            b"peerbus-c2s-v1"
        };

        let tx_key = kdf_key(shared.as_bytes(), lobby_id.as_bytes(), tx_label);
        let rx_key = kdf_key(shared.as_bytes(), lobby_id.as_bytes(), rx_label);

        Ok(SessionKeys {
            tx: ChaCha20Poly1305::new((&tx_key).into()),
            rx: ChaCha20Poly1305::new((&rx_key).into()),
            next_tx_seq: 1,
            replay: ReplayWindow::default(),
        })
    }
}

fn kdf_key(shared: &[u8; 32], lobby_id: &[u8], label: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(label);
    h.update(b":");
    h.update(shared);
    h.update(b":");
    h.update(lobby_id);
    h.finalize().into()
}

#[derive(Default)]
struct ReplayWindow {
    highest_seq: u64,
    bitmap: u64,
}

impl ReplayWindow {
    fn check(&self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.highest_seq {
            return true;
        }
        let diff = self.highest_seq - seq;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    fn commit(&mut self, seq: u64) {
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest_seq = seq;
            return;
        }
        let diff = self.highest_seq - seq;
        if diff < 64 {
            self.bitmap |= 1u64 << diff;
        }
    }
}

pub struct SessionKeys {
    tx: ChaCha20Poly1305,
    rx: ChaCha20Poly1305,
    next_tx_seq: u64,
    replay: ReplayWindow,
}

impl SessionKeys {
    pub fn next_tx_seq(&self) -> u64 {
        self.next_tx_seq
    }

    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> ProtoResult<(u64, Vec<u8>)> {
        let seq = self.next_tx_seq;
        self.next_tx_seq = self
            .next_tx_seq
            .checked_add(1)
            .ok_or(ProtoError::CryptoFailure)?;
        let nonce = seq_to_nonce(seq);
        let ct = self
            .tx
            .encrypt(&nonce, Payload { msg: plaintext, aad })
            .map_err(|_| ProtoError::CryptoFailure)?;
        Ok((seq, ct))
    }

    pub fn open(&mut self, seq: u64, aad: &[u8], ciphertext: &[u8]) -> ProtoResult<Vec<u8>> {
        if !self.replay.check(seq) {
            return Err(ProtoError::ReplayRejected(seq));
        }
        let nonce = seq_to_nonce(seq);
        let plaintext = self
            .rx
            .decrypt(&nonce, Payload { msg: ciphertext, aad })
            .map_err(|_| ProtoError::CryptoFailure)?;
        self.replay.commit(seq);
        Ok(plaintext)
    }
}

fn seq_to_nonce(seq: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..12].copy_from_slice(&seq.to_be_bytes());
    Nonce::from(bytes)
}

pub fn hash_lobby_password(lobby_id: &str, password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"peerbus-lobby-pw-v1:");
    h.update(lobby_id.as_bytes());
    h.update(b":");
    h.update(password.as_bytes());
    h.finalize().into()
}

pub fn compute_password_proof(password_hash: &[u8; 32], challenge_nonce: &[u8; 16]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"peerbus-pw-proof-v1:");
    h.update(password_hash);
    h.update(challenge_nonce);
    h.finalize().into()
}

pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdh_aead_roundtrip_and_replay_protection() {
        let client_kp = EphemeralKeypair::generate();
        let host_kp = EphemeralKeypair::generate();
        let client_pub = client_kp.public;
        let host_pub = host_kp.public;

        let mut client = client_kp.derive_session(&host_pub, "lobby-42", true).unwrap();
        let mut host = host_kp.derive_session(&client_pub, "lobby-42", false).unwrap();

        let bad_kp = EphemeralKeypair::generate();
        assert!(matches!(
            bad_kp.derive_session(&[0u8; 32], "lobby-42", true),
            Err(ProtoError::CryptoFailure)
        ));

        let aad = b"hdr";
        let (s1, ct1) = client.seal(aad, b"hello-lan").unwrap();
        let (s2, ct2) = client.seal(aad, b"packet-two").unwrap();

        assert_eq!(host.open(s2, aad, &ct2).unwrap(), b"packet-two");
        assert_eq!(host.open(s1, aad, &ct1).unwrap(), b"hello-lan");

        assert!(matches!(host.open(s1, aad, &ct1), Err(ProtoError::ReplayRejected(1))));

        let (s3, ct3) = client.seal(aad, b"secret").unwrap();
        assert!(matches!(host.open(s3, b"bad", &ct3), Err(ProtoError::CryptoFailure)));
        assert!(matches!(
            host.open(u64::MAX, aad, b"forged-high-seq-dos"),
            Err(ProtoError::CryptoFailure)
        ));
        assert_eq!(host.open(s3, aad, &ct3).unwrap(), b"secret");
    }

    #[test]
    fn password_challenge_proof_matches() {
        let hash = hash_lobby_password("room-1", "hunter2");
        let nonce = [7u8; 16];
        let proof = compute_password_proof(&hash, &nonce);
        let expected = compute_password_proof(&hash, &nonce);
        assert!(constant_time_eq_32(&proof, &expected));

        let wrong = hash_lobby_password("room-1", "wrong");
        assert!(!constant_time_eq_32(&compute_password_proof(&wrong, &nonce), &expected));
    }
}
