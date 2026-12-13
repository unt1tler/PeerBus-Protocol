pub mod crypto;
pub mod identity;
pub mod lobby;
pub mod packet;
pub mod signaling;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("invalid packet magic or unsupported protocol version")]
    InvalidMagic,
    #[error("packet truncated or malformed: {0}")]
    MalformedPacket(&'static str),
    #[error("payload exceeds maximum tunnel MTU ({0} bytes)")]
    PayloadTooLarge(usize),
    #[error("cryptographic failure")]
    CryptoFailure,
    #[error("replayed or stale packet sequence ({0})")]
    ReplayRejected(u64),
    #[error("invalid peer signature")]
    InvalidSignature,
    #[error("invalid peer identity encoding: {0}")]
    InvalidIdentity(&'static str),
    #[error("lobby access denied: {0}")]
    AccessDenied(lobby::JoinRejection),
    #[error("virtual subnet exhausted (max {0} peers)")]
    SubnetFull(u16),
}

pub type ProtoResult<T> = Result<T, ProtoError>;
