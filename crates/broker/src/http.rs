//! A small HTTP client for backends: short timeouts, no redirects, and statuses returned rather
//! than raised.
//!
//! Redirects are never followed: a request carries the broker's authority (a token, a signed
//! JWT), and a redirect could carry it to another host.

use std::{
    path::Path,
    time::{Duration, Instant},
};

use serde_json::Value;
use ureq::{
    Agent,
    tls::{Certificate, RootCerts, TlsConfig},
};

/// How long establishing a connection may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// How long a whole request may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(4);

/// What came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The body, as text.
    pub body: String,
}

impl Response {
    /// The body as JSON, or `null`.
    #[must_use]
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }

    /// A short description for messages and probes: the status and the first error message the
    /// body carries, if any. Never the body itself, which may hold a secret.
    #[must_use]
    pub fn summary(&self) -> String {
        let body = self.json();
        let message = body["message"].as_str().map(str::to_owned).or_else(|| {
            body["errors"].as_array().and_then(|errors| {
                errors
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|error| {
                        error
                            .lines()
                            .map(|line| line.trim_start_matches(['\t', '*', ' ']))
                            .filter(|line| !line.is_empty() && !line.ends_with("occurred:"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .next()
            })
        });
        match message {
            Some(message) if !message.is_empty() => {
                format!("{} {}", self.status, clip(&message, 120))
            }
            _ => self.status.to_string(),
        }
    }
}

fn clip(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_owned();
    }
    let mut clipped: String = text.chars().take(limit).collect();
    clipped.push('…');
    clipped
}

/// The client.
#[derive(Debug, Clone)]
pub struct Http {
    agent: Agent,
}

impl Http {
    /// A client that trusts the public web PKI, or only the CA in `ca_file`.
    ///
    /// # Errors
    /// Fails if the CA file cannot be read or holds no certificate.
    pub fn new(ca_file: Option<&Path>) -> Result<Self, String> {
        let mut config = Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(REQUEST_TIMEOUT))
            .user_agent("sanitaire-broker");
        if let Some(path) = ca_file {
            let pem =
                std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
            let certificate = Certificate::from_pem(&pem)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            config = config.tls_config(
                TlsConfig::builder()
                    .root_certs(RootCerts::new_with_certs(&[certificate]))
                    .build(),
            );
        }
        Ok(Self {
            agent: config.build().new_agent(),
        })
    }

    /// Sends a request, taking no longer than until `deadline`. A response with any status is `Ok`;
    /// only failing to get one is `Err`.
    ///
    /// # Errors
    /// Fails if the request cannot be sent or no response arrives in time.
    pub fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&Value>,
        deadline: Option<Instant>,
    ) -> Result<Response, String> {
        let timeout = deadline.map_or(REQUEST_TIMEOUT, |deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .clamp(Duration::from_millis(1), REQUEST_TIMEOUT)
        });
        let describe = |error: ureq::Error| format!("{method} {}: {error}", without_query(url));
        let mut response = match method {
            "GET" | "DELETE" => {
                let mut request = if method == "GET" {
                    self.agent.get(url)
                } else {
                    self.agent.delete(url)
                };
                for (name, value) in headers {
                    request = request.header(*name, *value);
                }
                request
                    .config()
                    .timeout_global(Some(timeout))
                    .build()
                    .call()
                    .map_err(describe)?
            }
            "POST" | "PUT" => {
                let mut request = if method == "POST" {
                    self.agent.post(url)
                } else {
                    self.agent.put(url)
                };
                for (name, value) in headers {
                    request = request.header(*name, *value);
                }
                let text = body.map_or_else(String::new, Value::to_string);
                request
                    .header("Content-Type", "application/json")
                    .config()
                    .timeout_global(Some(timeout))
                    .build()
                    .send(text.as_bytes())
                    .map_err(describe)?
            }
            other => return Err(format!("unsupported method {other}")),
        };
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .read_to_string()
            .map_err(|error| format!("{method} {}: {error}", without_query(url)))?;
        Ok(Response { status, body })
    }
}

fn without_query(url: &str) -> &str {
    url.split('?').next().unwrap_or(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summaries_carry_the_error_never_the_body() {
        let github = Response {
            status: 401,
            body: r#"{"message":"Bad credentials","documentation_url":"https://docs.github.com/rest"}"#.to_owned(),
        };
        assert_eq!(github.summary(), "401 Bad credentials");
        let bao = Response {
            status: 400,
            body: "{\"errors\":[\"1 error occurred:\\n\\t* invalid accessor\\n\\n\"]}".to_owned(),
        };
        assert_eq!(bao.summary(), "400 invalid accessor");
        let token = Response {
            status: 201,
            body: r#"{"token":"ghs_secret","expires_at":"2026-11-20T04:00:00Z"}"#.to_owned(),
        };
        assert_eq!(token.summary(), "201");
    }
}
