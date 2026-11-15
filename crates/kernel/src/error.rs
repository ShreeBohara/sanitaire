//! Kernel errors. Every error maps to an [`ErrorCode`] so it can cross the language boundary.

use sanitaire_schema::{ApiResponse, ErrorCode, NodeId};

/// Why a kernel operation failed. A failed operation leaves the kernel's state unchanged.
#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    /// The request was malformed or inconsistent.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// The request named a node that was never registered.
    #[error("unknown node: {}", .0.0)]
    UnknownNode(NodeId),
    /// The request asked for a compartment transition the semantics forbid (§4.2).
    #[error("invalid transition: {0}")]
    InvalidTransition(String),
    /// A policy failed to parse, validate or evaluate.
    #[error("policy error: {0}")]
    Policy(String),
    /// A key, signature or token was invalid.
    #[error("crypto error: {0}")]
    Crypto(String),
}

impl KernelError {
    /// The machine-readable category of this error.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidRequest(_) => ErrorCode::InvalidRequest,
            Self::UnknownNode(_) => ErrorCode::UnknownNode,
            Self::InvalidTransition(_) => ErrorCode::InvalidTransition,
            Self::Policy(_) => ErrorCode::Policy,
            Self::Crypto(_) => ErrorCode::Crypto,
        }
    }
}

impl From<KernelError> for ApiResponse {
    fn from(error: KernelError) -> Self {
        Self::Error {
            code: error.code(),
            message: error.to_string(),
        }
    }
}

impl From<serde_json::Error> for KernelError {
    fn from(error: serde_json::Error) -> Self {
        Self::InvalidRequest(error.to_string())
    }
}
