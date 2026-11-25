//! OAuth 2.0 Token Exchange (RFC 8693): trade a delegation token for a credential its current
//! actor may hold.
//!
//! The subject token is a Sanitaire delegation token (§5.5 of the semantics). Its current actor
//! holds the credential, and both the token's grants and the holder's gate must allow it. The
//! actor is the one the token's last hop names, co-signed by the kernel that saw the hop, so an
//! actor token adds nothing and is refused. The issued credential records the chain as an RFC 8693
//! `act` claim in its grant, and in the backend's own metadata where the backend has any.
//!
//! The request is the form RFC 8693 §2.1 defines; the response is §2.2.1's, or §2.2.2's error.
//! `sanitaire broker exchange` reads one from standard input for a Claude Code session; the
//! gateway serves it over HTTP to callers that prove a SPIFFE identity ([`Broker::exchange_in`]).

use std::collections::BTreeMap;

use serde::Serialize;

use crate::{
    Broker, CredentialRequest,
    ledger::{GuardSession, Ledger},
};

/// RFC 8693's grant type.
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// The token type of a Sanitaire delegation token.
pub const DELEGATION_TOKEN_TYPE: &str = "urn:sanitaire:params:oauth:token-type:delegation";

/// RFC 8693's token type for an access token, which every issued credential is.
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

/// Most bytes a request may have: a delegation token is a few kilobytes at most.
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;

/// Parameters a request may repeat (RFC 8693 §2.1).
const REPEATABLE: [&str; 2] = ["resource", "audience"];

/// A token exchange request (RFC 8693 §2.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExchangeRequest {
    params: BTreeMap<String, Vec<String>>,
}

/// An error response (RFC 8693 §2.2.2, RFC 6749 §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExchangeError {
    /// The error code, e.g. `invalid_request` or `invalid_target`.
    pub error: &'static str,
    /// What went wrong.
    pub error_description: String,
}

impl ExchangeError {
    fn new(error: &'static str, description: impl Into<String>) -> Self {
        Self {
            error,
            error_description: description.into(),
        }
    }

    /// The HTTP status RFC 6749 §5.2 gives the error.
    #[must_use]
    pub fn status(&self) -> u16 {
        if self.error == "server_error" {
            500
        } else {
            400
        }
    }
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.error, self.error_description)
    }
}

/// A successful response (RFC 8693 §2.2.1).
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct ExchangeResponse {
    /// The credential.
    pub access_token: String,
    /// Always [`ACCESS_TOKEN_TYPE`].
    pub issued_token_type: &'static str,
    /// `Bearer`: whoever holds it can use it.
    pub token_type: &'static str,
    /// Seconds until it expires; absent for a static secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    /// The grant the broker recorded, for revocation and receipts. Not part of RFC 8693.
    pub sanitaire_grant: String,
}

impl std::fmt::Debug for ExchangeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeResponse")
            .field("access_token", &"<redacted>")
            .field("expires_in", &self.expires_in)
            .field("sanitaire_grant", &self.sanitaire_grant)
            .finish_non_exhaustive()
    }
}

fn decode(component: &str) -> Result<String, ExchangeError> {
    let bytes = component.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes
                    .get(index + 1..index + 3)
                    .and_then(|hex| std::str::from_utf8(hex).ok())
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                    .ok_or_else(|| {
                        ExchangeError::new(
                            "invalid_request",
                            "the request has a malformed % escape",
                        )
                    })?;
                out.push(hex);
                index += 2;
            }
            byte => out.push(byte),
        }
        index += 1;
    }
    String::from_utf8(out)
        .map_err(|_| ExchangeError::new("invalid_request", "the request is not UTF-8"))
}

impl ExchangeRequest {
    /// Parses an `application/x-www-form-urlencoded` body.
    ///
    /// # Errors
    /// Fails with `invalid_request` if the body is too large, malformed, or repeats a parameter
    /// other than `resource` and `audience`.
    pub fn from_form(body: &str) -> Result<Self, ExchangeError> {
        if body.len() > MAX_REQUEST_BYTES {
            return Err(ExchangeError::new(
                "invalid_request",
                format!("the request is larger than {MAX_REQUEST_BYTES} bytes"),
            ));
        }
        let mut params: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for pair in body.trim_end_matches(['\r', '\n']).split('&') {
            if pair.is_empty() {
                continue;
            }
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let (name, value) = (decode(name)?, decode(value)?);
            let values = params.entry(name.clone()).or_default();
            if !values.is_empty() && !REPEATABLE.contains(&name.as_str()) {
                return Err(ExchangeError::new(
                    "invalid_request",
                    format!("{name} appears more than once"),
                ));
            }
            values.push(value);
        }
        Ok(Self { params })
    }

    fn one(&self, name: &str) -> Option<&str> {
        self.params
            .get(name)
            .and_then(|values| values.first())
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    }

    fn all(&self, name: &str) -> &[String] {
        self.params.get(name).map_or(&[], Vec::as_slice)
    }

    /// The configured credential the request is for, once the request checks out.
    ///
    /// # Errors
    /// Fails with the RFC 8693 error for a malformed request.
    pub fn target(&self) -> Result<String, ExchangeError> {
        self.check().map(|(credential, _)| credential)
    }

    /// The configured credential the request is for, and the delegation token to exchange.
    fn check(&self) -> Result<(String, &str), ExchangeError> {
        if self.one("grant_type") != Some(GRANT_TYPE) {
            return Err(ExchangeError::new(
                "unsupported_grant_type",
                format!("grant_type must be {GRANT_TYPE}"),
            ));
        }
        let subject = self
            .one("subject_token")
            .ok_or_else(|| ExchangeError::new("invalid_request", "subject_token is required"))?;
        if self.one("subject_token_type") != Some(DELEGATION_TOKEN_TYPE) {
            return Err(ExchangeError::new(
                "invalid_request",
                format!("subject_token_type must be {DELEGATION_TOKEN_TYPE}"),
            ));
        }
        if self.one("actor_token").is_some() || self.one("actor_token_type").is_some() {
            return Err(ExchangeError::new(
                "invalid_request",
                "actor tokens are not accepted: the actor is the delegation's current actor, which a kernel co-signed",
            ));
        }
        if let Some(requested) = self.one("requested_token_type")
            && requested != ACCESS_TOKEN_TYPE
        {
            return Err(ExchangeError::new(
                "invalid_request",
                format!("only {ACCESS_TOKEN_TYPE} can be issued"),
            ));
        }
        if self.one("scope").is_some() {
            return Err(ExchangeError::new(
                "invalid_scope",
                "a credential's scope is configured with the credential, not requested",
            ));
        }
        let mut targets = self
            .all("resource")
            .iter()
            .map(|resource| {
                resource
                    .strip_prefix(sanitaire_guard::engine::BROKER_CREDENTIALS)
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        ExchangeError::new(
                            "invalid_target",
                            format!(
                                "{resource} is not a broker credential (credential://broker/<name>)"
                            ),
                        )
                    })
            })
            .chain(self.all("audience").iter().cloned().map(Ok))
            .collect::<Result<Vec<_>, _>>()?;
        targets.sort();
        targets.dedup();
        match targets.as_slice() {
            [credential] if !credential.is_empty() => Ok((credential.clone(), subject)),
            [] => Err(ExchangeError::new(
                "invalid_target",
                "name the credential as resource (credential://broker/<name>) or audience (<name>)",
            )),
            _ => Err(ExchangeError::new(
                "invalid_target",
                "a request is for exactly one credential",
            )),
        }
    }
}

impl Broker {
    /// Exchanges a delegation token for a credential, in the holder's Claude Code session.
    ///
    /// # Errors
    /// Fails with the RFC 8693 error: `unsupported_grant_type`, `invalid_scope`, `invalid_target`
    /// for a credential that is not configured, `invalid_request` for a malformed request, a token
    /// that does not verify, or a credential the token or the gate does not allow, and
    /// `server_error` when the backend fails.
    pub fn exchange(
        &self,
        session: &str,
        request: &ExchangeRequest,
    ) -> Result<ExchangeResponse, ExchangeError> {
        self.exchange_in(&GuardSession::new(&self.env, session), request, None)
    }

    /// Exchanges a delegation token for a credential in any ledger, such as a gateway's. When
    /// `holder` is given (the authenticated caller), the token's current actor must be it.
    ///
    /// # Errors
    /// As [`Broker::exchange`].
    pub fn exchange_in(
        &self,
        ledger: &dyn Ledger,
        request: &ExchangeRequest,
        holder: Option<String>,
    ) -> Result<ExchangeResponse, ExchangeError> {
        let (credential, subject) = request.check()?;
        if self.credential(&credential).is_err() {
            return Err(ExchangeError::new(
                "invalid_target",
                format!("no credential named {credential} is configured"),
            ));
        }
        let issued = self
            .issue_in(
                ledger,
                &CredentialRequest {
                    credential,
                    holder,
                    parent: None,
                    delegation: Some(subject.to_owned()),
                },
            )
            .map_err(|error| {
                // Refusals come from the token or the gate; anything else is the backend's.
                let refused = [
                    "delegation",
                    "gate refuses",
                    "is not an agent",
                    "no session",
                ]
                .iter()
                .any(|marker| error.contains(marker));
                ExchangeError::new(
                    if refused {
                        "invalid_request"
                    } else {
                        "server_error"
                    },
                    error,
                )
            })?;
        let now = sanitaire_guard::engine::now_ms();
        Ok(ExchangeResponse {
            access_token: issued.secret.as_str().to_owned(),
            issued_token_type: ACCESS_TOKEN_TYPE,
            token_type: "Bearer",
            expires_in: (issued.grant.expires_ms != u64::MAX)
                .then(|| issued.grant.expires_ms.saturating_sub(now) / 1000),
            sanitaire_grant: issued.grant.id,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn form(pairs: &[(&str, &str)]) -> String {
        let encode = |text: &str| {
            text.bytes()
                .map(|byte| match byte {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                        (byte as char).to_string()
                    }
                    b' ' => "+".to_owned(),
                    _ => format!("%{byte:02X}"),
                })
                .collect::<String>()
        };
        pairs
            .iter()
            .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
            .collect::<Vec<_>>()
            .join("&")
    }

    fn valid() -> Vec<(&'static str, &'static str)> {
        vec![
            ("grant_type", GRANT_TYPE),
            ("subject_token", "En0KEwoE+token/"),
            ("subject_token_type", DELEGATION_TOKEN_TYPE),
            ("resource", "credential://broker/shop-push"),
        ]
    }

    #[test]
    fn a_valid_request_names_one_credential_and_a_token() {
        let request = ExchangeRequest::from_form(&form(&valid())).unwrap();
        assert_eq!(
            request.check().unwrap(),
            ("shop-push".to_owned(), "En0KEwoE+token/")
        );
        // The same credential named both ways is one target.
        let mut both = valid();
        both.push(("audience", "shop-push"));
        let request = ExchangeRequest::from_form(&form(&both)).unwrap();
        assert_eq!(request.check().unwrap().0, "shop-push");
    }

    #[test]
    fn malformed_requests_get_the_rfc_error_codes() {
        let code = |pairs: Vec<(&str, &str)>| {
            ExchangeRequest::from_form(&form(&pairs))
                .and_then(|request| request.check().map(|_| ()))
                .unwrap_err()
                .error
        };
        let mut wrong_grant = valid();
        wrong_grant[0] = ("grant_type", "client_credentials");
        assert_eq!(code(wrong_grant), "unsupported_grant_type");
        let mut no_subject = valid();
        no_subject.remove(1);
        assert_eq!(code(no_subject), "invalid_request");
        let mut jwt = valid();
        jwt[2] = ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt");
        assert_eq!(code(jwt), "invalid_request");
        let mut actor = valid();
        actor.push(("actor_token", "x"));
        actor.push(("actor_token_type", "urn:ietf:params:oauth:token-type:jwt"));
        assert_eq!(code(actor), "invalid_request");
        let mut refresh = valid();
        refresh.push((
            "requested_token_type",
            "urn:ietf:params:oauth:token-type:refresh_token",
        ));
        assert_eq!(code(refresh), "invalid_request");
        let mut scoped = valid();
        scoped.push(("scope", "repo"));
        assert_eq!(code(scoped), "invalid_scope");
        let mut untargeted = valid();
        untargeted.pop();
        assert_eq!(code(untargeted), "invalid_target");
        let mut two = valid();
        two.push(("audience", "other"));
        assert_eq!(code(two), "invalid_target");
        let mut foreign = valid();
        foreign[3] = ("resource", "https://api.github.com");
        assert_eq!(code(foreign), "invalid_target");
        let repeated = format!("{}&grant_type=x", form(&valid()));
        assert_eq!(
            ExchangeRequest::from_form(&repeated).unwrap_err().error,
            "invalid_request"
        );
        assert_eq!(
            ExchangeRequest::from_form("subject_token=%zz")
                .unwrap_err()
                .error,
            "invalid_request"
        );
    }

    #[test]
    fn the_response_never_prints_the_credential() {
        let response = ExchangeResponse {
            access_token: "ghs_secret".to_owned(),
            issued_token_type: ACCESS_TOKEN_TYPE,
            token_type: "Bearer",
            expires_in: Some(3600),
            sanitaire_grant: "g-0123456789abcdef".to_owned(),
        };
        assert!(!format!("{response:?}").contains("ghs_secret"));
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["issued_token_type"], ACCESS_TOKEN_TYPE);
        assert_eq!(json["expires_in"], 3600);
    }
}
