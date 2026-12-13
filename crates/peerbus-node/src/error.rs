use peerbus_proto::{lobby::JoinRejection, ProtoError};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NodeError {
    #[error(transparent)]
    Proto(#[from] ProtoError),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid invite ticket: {0}")]
    Invite(&'static str),
    #[error("nat traversal failed: {0}")]
    Nat(&'static str),
    #[error("handshake rejected: {0}")]
    HandshakeRejected(JoinRejection),
    #[error("kicked from lobby: {0}")]
    Kicked(String),
    #[error("operation timed out")]
    Timeout,
    #[error("tunnel closed")]
    TunnelClosed,
    #[error("adapter error: {0}")]
    Adapter(String),
}

pub type NodeResult<T> = Result<T, NodeError>;
