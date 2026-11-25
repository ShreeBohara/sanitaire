//! The adapter's configuration: `agentgateway.toml` in `SANITAIRE_HOME`, or the file `--config`
//! names.
//!
//! ```toml
//! listen = "127.0.0.1:9001"     # where agentgateway's remote processor connects (h2c)
//!
//! [sanitaire]
//! url = "https://sanitaire.example.org"
//! token_file = "/run/spire/agentgateway.jwt"  # its JWT-SVID, or cert and key for mutual TLS
//!
//! [callers]
//! subject = "{id}"              # the node naming a caller; {id} is the `caller` metadata
//!
//! [servers]
//! everything = "web"            # agentgateway target names -> Sanitaire server names
//! ```

use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use serde::Deserialize;

/// The configuration file's name in `SANITAIRE_HOME`.
pub const FILE: &str = "agentgateway.toml";

/// The whole configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where agentgateway's remote processor connects, over cleartext HTTP/2. A loopback address:
    /// whoever can reach it speaks for agentgateway's callers.
    pub listen: SocketAddr,
    /// The Sanitaire gateway it asks.
    pub sanitaire: SanitaireConfig,
    /// How callers are named.
    #[serde(default)]
    pub callers: CallersConfig,
    /// agentgateway's target names, mapped to the Sanitaire gateway's server names; a target not
    /// listed keeps its own name.
    #[serde(default)]
    pub servers: BTreeMap<String, String>,
}

/// The Sanitaire gateway, and the adapter's identity towards it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitaireConfig {
    /// Its base URL.
    pub url: String,
    /// A file holding the adapter's JWT-SVID, whose audience is the gateway.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// The adapter's X.509-SVID chain, PEM, for mutual TLS.
    #[serde(default)]
    pub cert: Option<PathBuf>,
    /// Its private key, PEM.
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// Authorities for the gateway's certificate, PEM, instead of the system's.
    #[serde(default)]
    pub ca: Option<PathBuf>,
    /// How long to wait for an answer, in milliseconds. Under agentgateway's own ten seconds, so a
    /// slow answer is a refusal the caller can read.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    5_000
}

/// How callers are named in the Sanitaire gateway's contact graph.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallersConfig {
    /// The node naming a caller, where `{id}` is the processor's `caller` metadata (such as
    /// `jwt.sub`, or `source.spiffeId` for mutual TLS). `{id}` alone when callers are SPIFFE IDs.
    #[serde(default = "default_subject")]
    pub subject: String,
}

impl Default for CallersConfig {
    fn default() -> Self {
        Self {
            subject: default_subject(),
        }
    }
}

fn default_subject() -> String {
    "{id}".to_owned()
}

impl Config {
    /// Reads and checks a configuration file.
    ///
    /// # Errors
    /// Fails if the file cannot be read, does not parse, or does not check.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text =
            fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        Self::parse(&text).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// Parses and checks a configuration.
    ///
    /// # Errors
    /// Fails if it does not parse or does not check.
    pub fn parse(text: &str) -> Result<Self, String> {
        let config: Self = toml::from_str(text).map_err(|error| error.to_string())?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<(), String> {
        if !self.listen.ip().is_loopback() {
            return Err(format!(
                "the adapter serves agentgateway over cleartext HTTP/2 and trusts whoever reaches it, so it may only listen on a loopback address beside agentgateway, not {}",
                self.listen
            ));
        }
        let sanitaire = &self.sanitaire;
        if !(sanitaire.url.starts_with("https://") || sanitaire.url.starts_with("http://")) {
            return Err(format!(
                "[sanitaire] {} is not an http(s) URL",
                sanitaire.url
            ));
        }
        if sanitaire.cert.is_some() != sanitaire.key.is_some() {
            return Err("[sanitaire] cert and key go together".to_owned());
        }
        if sanitaire.token_file.is_none() && sanitaire.cert.is_none() {
            return Err(
                "[sanitaire] needs the adapter's identity: a token_file, or a cert and key"
                    .to_owned(),
            );
        }
        if sanitaire.timeout_ms == 0 || sanitaire.timeout_ms > 9_000 {
            return Err(
                "[sanitaire] timeout_ms must be between 1 and 9000, under agentgateway's own ten seconds"
                    .to_owned(),
            );
        }
        let subject = &self.callers.subject;
        if subject.matches("{id}").count() != 1 || subject.replace("{id}", "").contains(['{', '}'])
        {
            return Err(
                "[callers] subject must contain {id} once, and no other placeholder".to_owned(),
            );
        }
        for (target, server) in &self.servers {
            if !is_server_name(server) {
                return Err(format!(
                    "[servers] {target}: {server:?} is not a Sanitaire server name"
                ));
            }
        }
        Ok(())
    }

    /// The Sanitaire server a target is.
    #[must_use]
    pub fn server<'a>(&'a self, target: &'a str) -> &'a str {
        self.servers.get(target).map_or(target, String::as_str)
    }
}

/// Sanitaire's server names are path segments: short, and safe in a URL and a file name.
#[must_use]
pub fn is_server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
listen = "127.0.0.1:9001"
[sanitaire]
url = "https://sanitaire.example.org"
token_file = "/run/spire/agentgateway.jwt"
"#;

    #[test]
    fn a_minimal_configuration_names_callers_by_their_ids() {
        let config = Config::parse(MINIMAL).unwrap();
        assert_eq!(config.callers.subject, "{id}");
        assert_eq!(config.sanitaire.timeout_ms, 5_000);
        assert_eq!(config.server("everything"), "everything");
    }

    #[test]
    fn the_adapter_listens_only_beside_agentgateway() {
        let error = Config::parse(&MINIMAL.replace("127.0.0.1", "0.0.0.0")).unwrap_err();
        assert!(error.contains("loopback"), "{error}");
    }

    #[test]
    fn it_needs_an_identity_and_valid_names() {
        let error = Config::parse(&MINIMAL.replace(
            "token_file = \"/run/spire/agentgateway.jwt\"",
            "cert = \"a.pem\"",
        ))
        .unwrap_err();
        assert!(error.contains("together"), "{error}");
        let error =
            Config::parse(&MINIMAL.replace("token_file = \"/run/spire/agentgateway.jwt\"", ""))
                .unwrap_err();
        assert!(error.contains("identity"), "{error}");
        let error = Config::parse(&format!(
            "{MINIMAL}[callers]\nsubject = \"agent://{{id}}/{{x}}\"\n"
        ))
        .unwrap_err();
        assert!(error.contains("placeholder"), "{error}");
        let error =
            Config::parse(&format!("{MINIMAL}[servers]\neverything = \"we/b\"\n")).unwrap_err();
        assert!(error.contains("server name"), "{error}");
    }
}
