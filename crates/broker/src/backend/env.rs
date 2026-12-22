//! A static secret from the broker's environment, for development.
//!
//! It cannot be revoked or probed, so the broker never reports it revoked: when a holder is
//! fenced, the secret is listed for the user to rotate at its issuer, and the holder's
//! revocations do not count as complete.

use serde_json::json;
use zeroize::Zeroizing;

use super::{Backend, Held, Minted, Probe, Scope, Sight};

/// The development backend.
#[derive(Debug, Clone, Copy)]
pub struct Env;

impl Backend for Env {
    fn kind(&self) -> &'static str {
        "env"
    }

    fn revocable(&self) -> bool {
        false
    }

    fn needs_secret(&self) -> bool {
        false
    }

    fn issuer(&self) -> Option<String> {
        None
    }

    fn control(&self, _deadline: Option<std::time::Instant>) -> Result<(), String> {
        Err("a static secret has no server to ask".to_owned())
    }

    fn mint(&self, scope: &Scope<'_>, _now_ms: u64) -> Result<Minted, String> {
        let variable = scope
            .credential
            .variable
            .as_deref()
            .ok_or_else(|| "no variable configured".to_owned())?;
        let secret = std::env::var(variable)
            .map_err(|_| format!("{variable} is not set in the broker's environment"))?;
        Ok(Minted {
            secret: Zeroizing::new(secret),
            handle: json!({ "variable": variable }),
            expires_ms: u64::MAX,
        })
    }

    fn revoke(&self, held: Held<'_>) -> Result<String, String> {
        Err(format!(
            "{} is a static secret: it cannot be revoked, so rotate it at its issuer",
            held.handle["variable"].as_str().unwrap_or("the variable")
        ))
    }

    fn check(&self) -> Result<String, String> {
        Ok("development only: static secrets cannot be revoked or probed".to_owned())
    }

    fn probe(&self, _held: Held<'_>) -> Probe {
        Probe {
            sight: Sight::Unclear,
            probe: "none".to_owned(),
            observed: "a static secret cannot be probed".to_owned(),
        }
    }
}
