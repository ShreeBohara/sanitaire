//! OpenBao (and Vault) token auth.
//!
//! Each credential is a token minted through a token role (`auth/token/create/<role>`) with the
//! configured policies, a TTL and an explicit maximum TTL of the same length, so neither the holder
//! (which may renew itself) nor anyone else can stretch it. Minting through a role is what lets a
//! least-privilege broker token hand out policies it does not hold itself (OpenBao otherwise
//! requires a child's policies to be a subset of its parent's), and the role's
//! `allowed_policies` bound what a leaked broker token could mint. The `default` policy stays
//! attached so the holder can look itself up. The broker keeps only the token's accessor: it
//! revokes with `revoke-accessor` and probes with `lookup-accessor`, both under its own token,
//! so no copy of the secret is kept.

use std::time::Instant;

use std::path::Path;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Backend, Held, Minted, Probe, Scope, Sight, expiry_ms};
use crate::http::{Http, Response};

/// The OpenBao backend.
pub struct OpenBao {
    address: String,
    token: Zeroizing<String>,
    role: String,
    namespace: Option<String>,
    http: Http,
}

impl std::fmt::Debug for OpenBao {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenBao")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl OpenBao {
    /// A backend at `address` acting with `token`.
    ///
    /// # Errors
    /// Fails if the CA file cannot be read.
    pub fn new(
        address: &str,
        token: &str,
        role: &str,
        ca_file: Option<&Path>,
        namespace: Option<String>,
    ) -> Result<Self, String> {
        if token.is_empty() {
            return Err("the OpenBao token file is empty".to_owned());
        }
        Ok(Self {
            address: address.trim_end_matches('/').to_owned(),
            token: Zeroizing::new(token.to_owned()),
            role: role.to_owned(),
            namespace,
            http: Http::new(ca_file)?,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/v1/{path}", self.address)
    }

    fn headers(&self) -> Vec<(&str, &str)> {
        let mut headers = vec![
            ("X-Vault-Token", self.token.as_str()),
            ("X-Vault-Request", "true"),
        ];
        if let Some(namespace) = &self.namespace {
            headers.push(("X-Vault-Namespace", namespace.as_str()));
        }
        headers
    }

    fn post(
        &self,
        path: &str,
        body: &Value,
        deadline: Option<Instant>,
    ) -> Result<Response, String> {
        self.http.send(
            "POST",
            &self.url(path),
            &self.headers(),
            Some(body),
            deadline,
        )
    }

    /// Looks up the broker's own token.
    fn lookup_self(&self, deadline: Option<Instant>) -> Result<Response, String> {
        self.http.send(
            "GET",
            &self.url("auth/token/lookup-self"),
            &self.headers(),
            None,
            deadline,
        )
    }

    fn accessor<'a>(held: &Held<'a>) -> Result<&'a str, String> {
        held.handle["accessor"]
            .as_str()
            .ok_or_else(|| "the grant records no accessor".to_owned())
    }
}

/// Whether an answer is OpenBao's own for a token that is revoked, expired or unknown.
fn unknown_accessor(response: &Response) -> bool {
    response.status == 400
        && response.json()["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|error| error.contains("invalid accessor"))
}

impl Backend for OpenBao {
    fn kind(&self) -> &'static str {
        "openbao"
    }

    fn needs_secret(&self) -> bool {
        false
    }

    fn issuer(&self) -> Option<String> {
        // An accessor of one namespace is unknown in another.
        Some(match &self.namespace {
            Some(namespace) => format!("{} (namespace {namespace})", self.address),
            None => self.address.clone(),
        })
    }

    fn control(&self, deadline: Option<Instant>) -> Result<(), String> {
        let asked = format!("GET {}", self.url("auth/token/lookup-self"));
        let response = self.lookup_self(deadline).map_err(|error| {
            format!("a lookup of the broker's own token got no answer ({error})")
        })?;
        if response.status == 200 && response.json()["data"].is_object() {
            Ok(())
        } else {
            Err(format!(
                "the broker's own token was not granted a lookup of itself either ({asked} -> {})",
                response.summary()
            ))
        }
    }

    fn mint(&self, scope: &Scope<'_>, now_ms: u64) -> Result<Minted, String> {
        let policies = &scope.credential.policies;
        // OpenBao changes such a name, and grants what the new one stands for.
        if let Some(policy) = policies
            .iter()
            .find(|policy| policy.trim().to_lowercase() != **policy)
        {
            return Err(format!(
                "OpenBao keeps the names of policies in lower case and without spaces around them, so write {:?} instead of {policy:?} in broker.toml",
                policy.trim().to_lowercase()
            ));
        }
        if let Some(parent) = scope.parent {
            let allowed: Vec<&str> = parent["policies"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if policies
                .iter()
                .any(|policy| !allowed.contains(&policy.as_str()))
            {
                return Err("its policies are not all among the parent's".to_owned());
            }
        }
        let ttl = format!("{}s", scope.ttl_secs);
        // OpenBao keeps token metadata with the token and shows it in lookups and audit logs, so
        // its own records say on whose behalf, and through which agents, the token was issued.
        let mut meta = serde_json::Map::new();
        meta.insert("sanitaire_grant".to_owned(), json!(scope.grant));
        if let Some(on_behalf) = scope.on_behalf {
            meta.insert("sanitaire_principal".to_owned(), json!(on_behalf.principal));
            meta.insert(
                "sanitaire_act".to_owned(),
                json!(serde_json::to_string(on_behalf.act).map_err(|error| error.to_string())?),
            );
        }
        let response = self.post(
            &format!("auth/token/create/{}", self.role),
            &json!({
                "policies": policies,
                "ttl": ttl,
                "explicit_max_ttl": ttl,
                "renewable": true,
                "display_name": format!("sanitaire-{}", scope.grant),
                "meta": meta,
            }),
            None,
        )?;
        if response.status != 200 {
            return Err(format!(
                "OpenBao refused to create the token: {}",
                response.summary()
            ));
        }
        let body = response.json();
        let auth = &body["auth"];
        let (Some(token), Some(accessor)) =
            (auth["client_token"].as_str(), auth["accessor"].as_str())
        else {
            return Err("OpenBao's answer has no token".to_owned());
        };
        let granted: Vec<&str> = auth["token_policies"]
            .as_array()
            .or_else(|| auth["policies"].as_array())
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let handle = json!({ "accessor": accessor, "policies": policies });
        if let Some(extra) = granted
            .iter()
            .find(|policy| **policy != "default" && !policies.contains(&(**policy).to_owned()))
        {
            // Never hand out more than was asked for: undo it.
            let _ = self.revoke(Held {
                handle: &handle,
                secret: None,
                deadline: None,
            });
            return Err(format!(
                "OpenBao granted policy {extra}, which was not asked for"
            ));
        }
        let expires_ms = match auth["lease_duration"].as_u64() {
            // OpenBao's way to say that it does not expire.
            Some(0) => u64::MAX,
            Some(lease) => expiry_ms(now_ms, lease),
            None => expiry_ms(now_ms, scope.ttl_secs),
        };
        Ok(Minted {
            secret: Zeroizing::new(token.to_owned()),
            handle,
            expires_ms,
        })
    }

    fn revoke(&self, held: Held<'_>) -> Result<String, String> {
        let accessor = Self::accessor(&held)?;
        let response = self.post(
            "auth/token/revoke-accessor",
            &json!({ "accessor": accessor }),
            held.deadline,
        )?;
        if matches!(response.status, 200 | 204) {
            return Ok("revoked by accessor".to_owned());
        }
        let refused = format!("OpenBao refused to revoke it: {}", response.summary());
        if !unknown_accessor(&response) {
            return Err(refused);
        }
        self.control(held.deadline)
            .map(|()| "already revoked or expired".to_owned())
            .map_err(|error| format!("{refused}, but {error}"))
    }

    fn check(&self) -> Result<String, String> {
        let response = self.lookup_self(None)?;
        if response.status != 200 {
            return Err(format!(
                "the broker's token does not work: {}",
                response.summary()
            ));
        }
        let data = &response.json()["data"];
        let policies: Vec<&str> = data["policies"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if policies.contains(&"root") {
            return Err(
                "the broker's token is a root token: give it a token with only the broker policy (docs/authority.md)"
                    .to_owned(),
            );
        }
        let ttl = data["ttl"].as_u64().unwrap_or(0);
        let lifetime = if ttl == 0 {
            "never expires".to_owned()
        } else {
            format!(
                "expires in {} h{}",
                ttl / 3600,
                if data["renewable"].as_bool() == Some(true) {
                    ", renewable"
                } else {
                    ""
                }
            )
        };
        Ok(format!(
            "broker token works (policies {}; {lifetime}); minting through role {}",
            policies.join(", "),
            self.role
        ))
    }

    fn probe(&self, held: Held<'_>) -> Probe {
        let probe = format!("POST {}", self.url("auth/token/lookup-accessor"));
        let Ok(accessor) = Self::accessor(&held) else {
            return Probe {
                sight: Sight::Unclear,
                probe,
                observed: "the grant records no accessor".to_owned(),
            };
        };
        match self.post(
            "auth/token/lookup-accessor",
            &json!({ "accessor": accessor }),
            held.deadline,
        ) {
            Ok(response) => Probe {
                sight: match response.status {
                    200 => Sight::Live,
                    _ if unknown_accessor(&response) => Sight::Dead,
                    _ => Sight::Unclear,
                },
                probe,
                observed: response.summary(),
            },
            Err(error) => Probe {
                sight: Sight::Unclear,
                probe,
                observed: error,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_namespace_is_part_of_the_issuer() {
        let issuer = |namespace: Option<&str>| {
            let namespace = namespace.map(str::to_owned);
            OpenBao::new("https://bao:8200/", "s.fake", "role", None, namespace)
                .unwrap()
                .issuer()
                .unwrap()
        };
        assert_eq!(issuer(None), "https://bao:8200");
        assert_ne!(issuer(None), issuer(Some("team-a")));
        assert_ne!(issuer(Some("team-b")), issuer(Some("team-a")));
    }
}
