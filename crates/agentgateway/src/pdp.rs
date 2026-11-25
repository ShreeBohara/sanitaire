//! A client for a Sanitaire gateway's decision API, as an enforcement point uses it: AuthZEN 1.0
//! evaluations (`POST /access/v1/evaluation`) before an action, and reports of what reached a
//! caller (`POST /sanitaire/v1/flows`) after it.
//!
//! The adapter authenticates as its own SPIFFE identity: a JWT-SVID read from a file whenever the
//! file changes (SPIRE's helper rewrites it as it rotates), or an X.509-SVID over mutual TLS, whose
//! files are read again when they change. Every failure is an `Err`, which callers treat as a
//! refusal.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, SystemTime},
};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::config::SanitaireConfig;

/// How much of an error answer is quoted back.
const MAX_QUOTED: usize = 300;

/// What the gateway decided about an action.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    /// Whether it may happen.
    pub allowed: bool,
    /// Why not, for the person behind the caller.
    pub reason: String,
    /// Why not, for operators and the caller's model: the gate's explanation.
    pub detail: String,
    /// The gate's verdict, reasons, policy and the subject's compartment.
    pub sanitaire: Value,
}

/// An AuthZEN entity naming `node`; a node id that is a URI names itself.
#[must_use]
pub fn entity(kind: &str, node: &str) -> Value {
    json!({ "type": kind, "id": node })
}

/// Files whose change is noticed by their modification time and length.
#[derive(Debug, Default, PartialEq, Eq)]
struct Fingerprint(Vec<(SystemTime, u64)>);

impl Fingerprint {
    fn of(paths: &[&Path]) -> Result<Self, String> {
        paths
            .iter()
            .map(|path| {
                let meta =
                    fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
                Ok((
                    meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    meta.len(),
                ))
            })
            .collect::<Result<_, String>>()
            .map(Self)
    }
}

/// A Sanitaire gateway, as this enforcement point asks it.
#[derive(Debug)]
pub struct Sanitaire {
    url: String,
    token_file: Option<PathBuf>,
    tls: Vec<PathBuf>,
    timeout: Duration,
    config: SanitaireConfig,
    token: Mutex<Option<(Fingerprint, Zeroizing<String>)>>,
    client: Mutex<Option<(Fingerprint, reqwest::Client)>>,
}

impl Sanitaire {
    /// A client for the gateway `config` names.
    ///
    /// # Errors
    /// Fails if the URL is not http(s), or no identity is configured.
    pub fn new(config: &SanitaireConfig) -> Result<Self, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        if !(config.url.starts_with("https://") || config.url.starts_with("http://")) {
            return Err(format!("{} is not an http(s) URL", config.url));
        }
        let tls = [&config.cert, &config.key, &config.ca]
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        Ok(Self {
            url: config.url.trim_end_matches('/').to_owned(),
            token_file: config.token_file.clone(),
            tls,
            timeout: Duration::from_millis(config.timeout_ms),
            config: config.clone(),
            token: Mutex::new(None),
            client: Mutex::new(None),
        })
    }

    fn client(&self) -> Result<reqwest::Client, String> {
        let paths: Vec<&Path> = self.tls.iter().map(PathBuf::as_path).collect();
        let now = Fingerprint::of(&paths)?;
        let mut held = self.client.lock().map_err(|_| "a lock is poisoned")?;
        if let Some((seen, client)) = held.as_ref()
            && *seen == now
        {
            return Ok(client.clone());
        }
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(self.timeout)
            .no_proxy();
        if let Some(ca) = &self.config.ca {
            let pem = fs::read(ca).map_err(|error| format!("{}: {error}", ca.display()))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|error| format!("{}: {error}", ca.display()))?;
            builder = builder.tls_certs_only(certs);
        }
        if let (Some(cert), Some(key)) = (&self.config.cert, &self.config.key) {
            let mut pem =
                Zeroizing::new(fs::read(cert).map_err(|e| format!("{}: {e}", cert.display()))?);
            pem.push(b'\n');
            pem.extend(
                Zeroizing::new(fs::read(key).map_err(|e| format!("{}: {e}", key.display()))?)
                    .iter(),
            );
            let identity = reqwest::Identity::from_pem(&pem)
                .map_err(|error| format!("the adapter's X.509-SVID: {error}"))?;
            builder = builder.identity(identity);
        }
        let client = builder.build().map_err(|error| error.to_string())?;
        *held = Some((now, client.clone()));
        Ok(client)
    }

    fn bearer(&self) -> Result<Option<Zeroizing<String>>, String> {
        let Some(path) = &self.token_file else {
            return Ok(None);
        };
        let now = Fingerprint::of(&[path])?;
        let mut held = self.token.lock().map_err(|_| "a lock is poisoned")?;
        if let Some((seen, token)) = held.as_ref()
            && *seen == now
        {
            return Ok(Some(token.clone()));
        }
        let token = Zeroizing::new(
            fs::read_to_string(path)
                .map_err(|error| format!("{}: {error}", path.display()))?
                .trim()
                .to_owned(),
        );
        if token.is_empty() {
            return Err(format!("{} is empty", path.display()));
        }
        *held = Some((now, token.clone()));
        Ok(Some(token))
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value, String> {
        let mut request = self
            .client()?
            .post(format!("{}{path}", self.url))
            .header("content-type", "application/json")
            .body(body.to_string());
        if let Some(token) = self.bearer()? {
            request = request.header("authorization", format!("Bearer {}", token.as_str()));
        }
        let response = request
            .send()
            .await
            .map_err(|error| format!("Sanitaire could not be reached: {error}"))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|error| format!("Sanitaire's answer broke off: {error}"))?;
        if !status.is_success() {
            let quoted: String = text.chars().take(MAX_QUOTED).collect();
            return Err(format!("Sanitaire answered {}: {quoted}", status.as_u16()));
        }
        serde_json::from_str(&text).map_err(|_| "Sanitaire's answer is not JSON".to_owned())
    }

    /// Asks whether `subject` may take `action` on `resource` with `arguments`, as the action
    /// itself (`enforce`): the decision is recorded, and so is the write a call to a stateful
    /// server makes. With `record_result`, an allowed call's answer is recorded as reaching the
    /// subject too, before it can.
    ///
    /// # Errors
    /// Fails if the gateway cannot be asked or does not answer with a decision.
    pub async fn evaluate(
        &self,
        subject: &str,
        action: &str,
        resource: Value,
        arguments: Value,
        record_result: bool,
    ) -> Result<Decision, String> {
        let mut context = json!({ "sanitaire": { "enforce": true } });
        if record_result {
            context["sanitaire"]["record_result"] = json!(true);
        }
        if arguments
            .as_object()
            .is_some_and(|object| !object.is_empty())
        {
            context["arguments"] = arguments;
        }
        let answer = self
            .post(
                "/access/v1/evaluation",
                &json!({
                    "subject": entity("agent", subject),
                    "action": { "name": action },
                    "resource": resource,
                    "context": context,
                }),
            )
            .await?;
        let allowed = answer["decision"]
            .as_bool()
            .ok_or("Sanitaire's answer has no decision")?;
        let words = |key: &str| {
            answer["context"][key]["403"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        };
        Ok(Decision {
            allowed,
            reason: words("reason_user"),
            detail: words("reason_admin"),
            sanitaire: answer["context"]["sanitaire"].clone(),
        })
    }

    /// Reports that what `resource` returned reached `subject`, and returns its compartment.
    ///
    /// # Errors
    /// Fails if the gateway cannot be told.
    pub async fn report(&self, subject: &str, resource: Value) -> Result<String, String> {
        let answer = self
            .post(
                "/sanitaire/v1/flows",
                &json!({
                    "subject": entity("agent", subject),
                    "resource": resource,
                    "direction": "result",
                }),
            )
            .await?;
        answer["compartment"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "Sanitaire's answer has no compartment".to_owned())
    }
}
