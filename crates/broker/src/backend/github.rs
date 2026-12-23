//! GitHub App installation access tokens.
//!
//! Each credential is a token for one installation, limited to the configured repositories and
//! permissions; GitHub fixes its lifetime at one hour. GitHub has no token hierarchy, so a token
//! derived from another is minted fresh from the App with a narrower scope, and revoking the
//! parent leaves it working: the broker revokes the derivation closure itself. A token can only
//! be revoked with itself (`DELETE /installation/token`), so the broker keeps it, sealed, until
//! its revocation is verified or it expires.

use std::collections::BTreeMap;
use std::time::Instant;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Backend, Held, Minted, Probe, Scope, Sight, within};
use crate::{
    http::{Http, Response},
    jwt::AppKey,
};

/// The REST API version the broker speaks.
const API_VERSION: &str = "2022-11-28";

/// The GitHub App backend.
pub struct GitHubApp {
    app_id: String,
    installation_id: u64,
    key: AppKey,
    api: String,
    http: Http,
}

impl std::fmt::Debug for GitHubApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubApp")
            .field("app_id", &self.app_id)
            .field("installation_id", &self.installation_id)
            .field("api", &self.api)
            .finish_non_exhaustive()
    }
}

impl GitHubApp {
    /// A backend for one installation of an App.
    ///
    /// # Errors
    /// Fails if the private key is unusable.
    pub fn new(app_id: &str, installation_id: u64, pem: &[u8], api: &str) -> Result<Self, String> {
        Ok(Self {
            app_id: app_id.to_owned(),
            installation_id,
            key: AppKey::from_pem(pem)?,
            api: api.trim_end_matches('/').to_owned(),
            http: Http::new(None)?,
        })
    }

    fn headers(authorization: &str) -> [(&str, &str); 3] {
        [
            ("Authorization", authorization),
            ("Accept", "application/vnd.github+json"),
            ("X-GitHub-Api-Version", API_VERSION),
        ]
    }

    /// Asks for the App's own installation, with the App's JWT.
    fn installation(&self, deadline: Option<Instant>) -> Result<Response, String> {
        let jwt = self
            .key
            .app_jwt(&self.app_id, sanitaire_guard::engine::now_ms() / 1000)?;
        self.http.send(
            "GET",
            &format!("{}/app/installations/{}", self.api, self.installation_id),
            &Self::headers(&format!("Bearer {jwt}")),
            None,
            deadline,
        )
    }

    fn secret<'a>(held: &Held<'a>) -> Result<&'a str, String> {
        held.secret
            .ok_or_else(|| "the token was not kept, so it cannot be revoked or probed".to_owned())
    }
}

/// Whether an answer is GitHub's own refusal of a token that is revoked, expired or unknown, not a
/// `401` from something in front of it.
fn refused_token(response: &Response) -> bool {
    response.status == 401 && response.json()["message"] == "Bad credentials"
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn permissions(value: &Value) -> BTreeMap<String, String> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, level)| Some((name.clone(), level.as_str()?.to_owned())))
        .collect()
}

impl Backend for GitHubApp {
    fn kind(&self) -> &'static str {
        "github-app"
    }

    fn needs_secret(&self) -> bool {
        true
    }

    fn issuer(&self) -> Option<String> {
        Some(self.api.clone())
    }

    fn control(&self, deadline: Option<Instant>) -> Result<(), String> {
        let asked = format!(
            "GET {}/app/installations/{}",
            self.api, self.installation_id
        );
        let response = self
            .installation(deadline)
            .map_err(|error| format!("the App's own request got no answer ({error})"))?;
        if response.status == 200 && response.json()["id"] == self.installation_id {
            Ok(())
        } else {
            Err(format!(
                "the App's own request was not granted either ({asked} -> {})",
                response.summary()
            ))
        }
    }

    fn mint(&self, scope: &Scope<'_>, now_ms: u64) -> Result<Minted, String> {
        let wanted = &scope.credential.permissions;
        let repositories = &scope.credential.repositories;
        if let Some(parent) = scope.parent {
            if let Some(problem) = within(wanted, &permissions(&parent["permissions"])) {
                return Err(problem);
            }
            let allowed = strings(&parent["repositories"]);
            if let Some(extra) = repositories.iter().find(|repo| !allowed.contains(repo)) {
                return Err(format!("repository {extra} is not one of the parent's"));
            }
        }
        let jwt = self.key.app_jwt(&self.app_id, now_ms / 1000)?;
        let authorization = format!("Bearer {jwt}");
        let url = format!(
            "{}/app/installations/{}/access_tokens",
            self.api, self.installation_id
        );
        let response = self.http.send(
            "POST",
            &url,
            &Self::headers(&authorization),
            Some(&json!({ "repositories": repositories, "permissions": wanted })),
            None,
        )?;
        if response.status != 201 {
            return Err(format!(
                "GitHub refused to create the token: {}",
                response.summary()
            ));
        }
        let body = response.json();
        let Some(token) = body["token"].as_str() else {
            return Err("GitHub's answer has no token".to_owned());
        };
        let handle = json!({
            "permissions": wanted,
            "repositories": repositories,
        });
        let granted = permissions(&body["permissions"]);
        if let Some(problem) = within(&granted, wanted) {
            // Never hand out more than was asked for: undo it.
            let _ = self.revoke(Held {
                handle: &handle,
                secret: Some(token),
                deadline: None,
            });
            return Err(format!("GitHub granted more than asked: {problem}"));
        }
        let expires_ms = body["expires_at"]
            .as_str()
            .and_then(parse_rfc3339_ms)
            .unwrap_or(now_ms + 3_600_000);
        Ok(Minted {
            secret: Zeroizing::new(token.to_owned()),
            handle,
            expires_ms,
        })
    }

    fn revoke(&self, held: Held<'_>) -> Result<String, String> {
        let token = Self::secret(&held)?;
        let authorization = format!("Bearer {token}");
        let response = self.http.send(
            "DELETE",
            &format!("{}/installation/token", self.api),
            &Self::headers(&authorization),
            None,
            held.deadline,
        )?;
        if response.status == 204 {
            return Ok("revoked".to_owned());
        }
        let refused = format!("GitHub refused to revoke it: {}", response.summary());
        if !refused_token(&response) {
            return Err(if response.status == 401 {
                format!(
                    "{refused}, but not in GitHub's words: something in front of it may have answered"
                )
            } else {
                refused
            });
        }
        self.control(held.deadline)
            .map(|()| "already revoked or expired".to_owned())
            .map_err(|error| format!("{refused}, but {error}"))
    }

    fn check(&self) -> Result<String, String> {
        let response = self.installation(None)?;
        match response.status {
            200 => {
                let body = response.json();
                let granted = permissions(&body["permissions"]);
                Ok(format!(
                    "App {} can act for installation {} ({}); it may grant {}",
                    self.app_id,
                    self.installation_id,
                    body["account"]["login"]
                        .as_str()
                        .unwrap_or("unknown account"),
                    granted
                        .iter()
                        .map(|(name, level)| format!("{name}:{level}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            }
            401 => Err(format!(
                "GitHub refused the App's JWT ({}): check app_id and the private key",
                response.summary()
            )),
            404 => Err(format!(
                "installation {} was not found for App {}",
                self.installation_id, self.app_id
            )),
            _ => Err(format!("GitHub answered {}", response.summary())),
        }
    }

    fn probe(&self, held: Held<'_>) -> Probe {
        let url = format!("{}/installation/repositories?per_page=1", self.api);
        let probe = format!("GET {}/installation/repositories", self.api);
        let Ok(token) = Self::secret(&held) else {
            return Probe {
                sight: Sight::Unclear,
                probe,
                observed: "the token was not kept".to_owned(),
            };
        };
        let authorization = format!("Bearer {token}");
        match self.http.send(
            "GET",
            &url,
            &Self::headers(&authorization),
            None,
            held.deadline,
        ) {
            Ok(response) => Probe {
                sight: match response.status {
                    200 => Sight::Live,
                    _ if refused_token(&response) => Sight::Dead,
                    // 403 can mean a rate limit, an IP allow list or SSO, and a 401 in other words
                    // is not GitHub's: neither shows anything about the token itself.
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

/// Parses `2026-11-20T04:00:00Z` (GitHub always writes UTC) into milliseconds.
#[must_use]
pub fn parse_rfc3339_ms(text: &str) -> Option<u64> {
    let text = text.strip_suffix('Z')?;
    let (date, time) = text.split_once('T')?;
    let mut date = date.splitn(3, '-').map(str::parse::<i64>);
    let (year, month, day) = (date.next()?.ok()?, date.next()?.ok()?, date.next()?.ok()?);
    let time = time.split('.').next()?;
    let mut time = time.splitn(3, ':').map(str::parse::<i64>);
    let (hour, minute, second) = (time.next()?.ok()?, time.next()?.ok()?, time.next()?.ok()?);
    if !(0..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    u64::try_from(seconds).ok().map(|seconds| seconds * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_timestamps_parse() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_ms("2026-11-20T04:00:00Z"),
            Some(1_795_147_200_000)
        );
        assert_eq!(
            parse_rfc3339_ms("2024-02-29T12:30:15Z"),
            Some(1_709_209_815_000)
        );
        assert_eq!(parse_rfc3339_ms("2026-11-20T04:00:00+01:00"), None);
        assert_eq!(parse_rfc3339_ms("2026-13-01T00:00:00Z"), None);
        for absurd in [
            "9223372036854775807-01-01T00:00:00Z",
            "2026-01-01T-9223372036854775807:00:00Z",
        ] {
            assert_eq!(parse_rfc3339_ms(absurd), None);
        }
    }
}
