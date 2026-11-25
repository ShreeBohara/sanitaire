//! The gateway's configuration: `gateway.toml` in `SANITAIRE_HOME`, or the file `--config` names.
//!
//! ```toml
//! [gateway]
//! id = "spiffe://example.org/sanitaire/gateway"   # its node, and the JWT-SVID audience
//! listen = "127.0.0.1:8443"
//!
//! [gateway.tls]                                    # without it, plain HTTP on loopback only
//! cert = "/etc/sanitaire/gateway.pem"
//! key = "/etc/sanitaire/gateway.key"
//!
//! [trust_domains."example.org"]
//! bundle = "/etc/sanitaire/example.org.bundle.json" # a SPIFFE bundle (JWKS), or:
//! # x509_bundle = "…pem"  and/or  jwt_bundle = "…jwks.json"
//!
//! [servers.notes]
//! url = "https://notes.internal.example/mcp"
//! integrity = "untrusted"                           # how its results are labelled
//! stateful = true                                  # it stores what callers send it
//! [servers.notes.tools.read_note]
//! sensitivity = "low"
//! effect = "read"
//! ```

use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use sanitaire_schema::{Confidentiality, Integrity, Sensitivity, ValueType};
use serde::Deserialize;

/// The configuration file's name in `SANITAIRE_HOME`.
pub const FILE: &str = "gateway.toml";

/// The longest name a gateway or server may have.
const MAX_NAME: usize = 64;

/// The whole configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The gateway itself.
    pub gateway: GatewayConfig,
    /// Trusted SPIFFE trust domains, by name.
    #[serde(default)]
    pub trust_domains: BTreeMap<String, TrustDomainConfig>,
    /// The AuthZEN decision API.
    #[serde(default)]
    pub authzen: AuthzenConfig,
    /// Operators.
    #[serde(default)]
    pub admin: AdminConfig,
    /// What the broker (configured in `SANITAIRE_HOME/broker.toml`) issues through the gateway.
    #[serde(default)]
    pub broker: BrokerConfig,
    /// Upstream MCP servers, by name: each is served at `/mcp/<name>`.
    #[serde(default)]
    pub servers: BTreeMap<String, ServerConfig>,
}

/// What the broker issues through the gateway, besides the per-caller credentials servers name.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerConfig {
    /// Credentials, by their name in `broker.toml`, that a caller may obtain at `/oauth2/token`
    /// by exchanging a delegation token whose current actor it is (RFC 8693).
    #[serde(default)]
    pub exchange: Vec<String>,
}

/// The gateway itself.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// Names its state directory, `SANITAIRE_HOME/gateway/<name>/`.
    #[serde(default = "default_name")]
    pub name: String,
    /// Its own identity: its node in the contact graph, and the audience JWT-SVIDs must name.
    pub id: String,
    /// Where it listens.
    pub listen: SocketAddr,
    /// Further audiences a JWT-SVID may name, such as the gateway's URL.
    #[serde(default)]
    pub audiences: Vec<String>,
    /// Its public base URL, for metadata documents; derived from `listen` when absent.
    #[serde(default)]
    pub url: Option<String>,
    /// Refuse callers until they present a delegation token whose current actor they are.
    #[serde(default)]
    pub require_delegation: bool,
    /// Cedar policies added to the baseline.
    #[serde(default)]
    pub policies: Option<PathBuf>,
    /// Browser origins allowed to call the gateway. Requests with any other `Origin` header are
    /// refused, against DNS rebinding.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// TLS. Without it the gateway serves plain HTTP, and only on a loopback address.
    #[serde(default)]
    pub tls: Option<TlsConfig>,
}

fn default_name() -> String {
    "default".to_owned()
}

/// The gateway's TLS server identity.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Its certificate chain, PEM.
    pub cert: PathBuf,
    /// Its private key, PEM.
    pub key: PathBuf,
    /// Refuse TLS clients without an X.509-SVID, rather than letting them present a JWT-SVID.
    #[serde(default)]
    pub require_client_cert: bool,
}

/// One trust domain's bundles.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustDomainConfig {
    /// A SPIFFE bundle in JWKS form, carrying X.509 authorities and JWT-SVID keys.
    #[serde(default)]
    pub bundle: Option<PathBuf>,
    /// X.509 authorities, PEM.
    #[serde(default)]
    pub x509_bundle: Option<PathBuf>,
    /// JWT-SVID keys, as a JWKS.
    #[serde(default)]
    pub jwt_bundle: Option<PathBuf>,
    /// Token keys, in hex, of the kernels that may mint or co-sign delegations for this trust
    /// domain (§5.5).
    #[serde(default)]
    pub kernels: Vec<String>,
}

/// Who may use the AuthZEN decision API.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzenConfig {
    /// SPIFFE IDs of the policy enforcement points that may ask for decisions and report flows.
    #[serde(default)]
    pub clients: Vec<String>,
    /// The subjects each enforcement point may speak for, by its SPIFFE ID: node ids, exact or a
    /// prefix ending in `*`. An enforcement point without an entry may speak for any subject.
    #[serde(default)]
    pub subjects: BTreeMap<String, Vec<String>>,
}

impl AuthzenConfig {
    /// Whether the enforcement point `client` may ask about, or report flows to, `subject`.
    #[must_use]
    pub fn may_speak_for(&self, client: &str, subject: &str) -> bool {
        self.subjects.get(client).is_none_or(|patterns| {
            patterns.iter().any(|pattern| {
                pattern
                    .strip_suffix('*')
                    .map_or(pattern == subject, |prefix| subject.starts_with(prefix))
            })
        })
    }
}

/// Who may operate the gateway.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// SPIFFE IDs of operators, who may read its state and release agents.
    #[serde(default)]
    pub callers: Vec<String>,
}

/// An MCP server: one the gateway relays to (with a `url`), or one another gateway relays to
/// and asks this one about through AuthZEN (without). Either way its labels and sink profiles
/// come from here.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Its Streamable HTTP endpoint, if the gateway relays to it.
    #[serde(default)]
    pub url: Option<String>,
    /// How its results are labelled. Untrusted unless you vouch for everything it can return.
    #[serde(default = "untrusted")]
    pub integrity: Integrity,
    /// The most confidential data it returns.
    #[serde(default = "internal")]
    pub confidentiality: Confidentiality,
    /// Whether it keeps what callers send it, so one caller can read what another wrote. Its
    /// state is then a `memory` node that its tools write and read.
    #[serde(default)]
    pub stateful: bool,
    /// Sensitivity of its tools that have no entry of their own, and of its other methods.
    #[serde(default = "high")]
    pub sensitivity: Sensitivity,
    /// The most confidential data its tools that have no entry of their own may receive.
    #[serde(default = "internal")]
    pub accepts: Confidentiality,
    /// Server-initiated requests the gateway relays to clients (2025-11-25), or input requests in
    /// an `input_required` result (2026-07-28): `elicitation`, `sampling`, `roots`. Others are
    /// refused on the client's behalf.
    #[serde(default = "default_input")]
    pub input: Vec<String>,
    /// How its tool definitions and instructions are treated: `pinned` (as first seen, and
    /// withheld if they change until an operator resets them) or `untrusted` (whatever a listing
    /// says reaches the caller as a flow from the server).
    #[serde(default)]
    pub definitions: Definitions,
    /// The credential the gateway presents upstream. Callers never supply it.
    #[serde(default)]
    pub credential: Option<CredentialSource>,
    /// Authorities for the server's TLS certificate, PEM, instead of the system's.
    #[serde(default)]
    pub ca: Option<PathBuf>,
    /// Tools, by name.
    #[serde(default)]
    pub tools: BTreeMap<String, ToolConfig>,
}

fn untrusted() -> Integrity {
    Integrity::Untrusted
}

fn internal() -> Confidentiality {
    Confidentiality::Internal
}

fn high() -> Sensitivity {
    Sensitivity::High
}

fn default_input() -> Vec<String> {
    vec!["elicitation".to_owned()]
}

/// How a server's tool definitions and instructions are treated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Definitions {
    /// Vouched for by whoever added the server, as first seen: a definition that later changes is
    /// withheld, and the tool refused, until an operator resets the server's pins.
    #[default]
    Pinned,
    /// Written by someone you do not vouch for: every listing and the instructions reach the
    /// caller as a flow from the server, labelled with its integrity.
    Untrusted,
}

/// Where the upstream credential comes from.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSource {
    /// The header it goes in.
    #[serde(default = "authorization")]
    pub header: String,
    /// Text before the secret, such as `Bearer `.
    #[serde(default = "bearer")]
    pub prefix: String,
    /// An environment variable of the gateway's that holds the secret.
    #[serde(default)]
    pub env: Option<String>,
    /// A file that holds the secret.
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// A credential in `broker.toml` that the broker issues to each caller of its own, the first
    /// time it calls the server; revoked, with probes, when the caller is fenced.
    #[serde(default)]
    pub broker: Option<String>,
}

fn authorization() -> String {
    "authorization".to_owned()
}

fn bearer() -> String {
    "Bearer ".to_owned()
}

/// What a tool does with the server's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// It neither reads nor changes the state.
    None,
    /// It reads the state.
    Read,
    /// It changes the state.
    Write,
    /// Both.
    ReadWrite,
}

/// A tool's sink profile (§6.1) and effect.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolConfig {
    /// Sensitivity; the server's when absent.
    #[serde(default)]
    pub sensitivity: Option<Sensitivity>,
    /// Names of its authority-bearing arguments; all of them when absent.
    #[serde(default)]
    pub authority_args: Option<Vec<String>>,
    /// Refined mode (§6.2).
    #[serde(default)]
    pub refined: bool,
    /// The most confidential data it may receive.
    #[serde(default = "internal")]
    pub accepts: Confidentiality,
    /// Escalate rather than deny a clean caller's untrusted authority-bearing argument.
    #[serde(default)]
    pub escalate: bool,
    /// What it does with a stateful server's state; reading and writing when absent.
    #[serde(default)]
    pub effect: Option<Effect>,
    /// Types under which a value an exposed caller sends for an authority-bearing argument is
    /// accepted, by argument name (§5.3): low-capacity types, any value of which is harmless here.
    /// They matter in refined mode, and for callers whose arguments are otherwise untrusted.
    #[serde(default)]
    pub types: BTreeMap<String, ValueType>,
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
        let gateway = &self.gateway;
        check_name("the gateway", &gateway.name)?;
        sanitaire_kernel::spiffe::parse(&gateway.id)?;
        if gateway.tls.is_none() && !gateway.listen.ip().is_loopback() {
            return Err(format!(
                "without [gateway.tls] the gateway serves plain HTTP, so it may only listen on a loopback address, not {}",
                gateway.listen
            ));
        }
        for (domain, trust) in &self.trust_domains {
            match sanitaire_kernel::spiffe::parse(&format!("spiffe://{domain}")) {
                Ok(Some(parsed)) if parsed.path.is_empty() => {}
                _ => return Err(format!("{domain:?} is not a valid trust domain name")),
            }
            if trust.bundle.is_none() && trust.x509_bundle.is_none() && trust.jwt_bundle.is_none() {
                return Err(format!("trust domain {domain} has no bundle"));
            }
        }
        for id in self.authzen.clients.iter().chain(&self.admin.callers) {
            match sanitaire_kernel::spiffe::parse(id)? {
                Some(parsed) if !parsed.path.is_empty() => {}
                _ => return Err(format!("{id} is not a workload's SPIFFE ID")),
            }
        }
        for (client, patterns) in &self.authzen.subjects {
            if !self.authzen.clients.contains(client) {
                return Err(format!(
                    "[authzen.subjects] names {client}, which is not one of [authzen] clients"
                ));
            }
            for pattern in patterns {
                let literal = pattern.strip_suffix('*').unwrap_or(pattern);
                if literal.is_empty()
                    || literal.contains('*')
                    || literal.chars().any(char::is_control)
                {
                    return Err(format!(
                        "[authzen.subjects] {client}: {pattern:?} is not a node id, or a prefix of one ending in *"
                    ));
                }
            }
        }
        for credential in &self.broker.exchange {
            check_name("a broker credential", credential)?;
        }
        for (name, server) in &self.servers {
            check_name("a server", name)?;
            if let Some(url) = &server.url
                && !(url.starts_with("https://") || url.starts_with("http://"))
            {
                return Err(format!("server {name}: {url} is not an http(s) URL"));
            }
            for kind in &server.input {
                if !matches!(kind.as_str(), "elicitation" | "sampling" | "roots") {
                    return Err(format!(
                        "server {name}: input {kind:?} is not elicitation, sampling or roots"
                    ));
                }
            }
            if let Some(credential) = &server.credential {
                let sources = [
                    credential.env.is_some(),
                    credential.file.is_some(),
                    credential.broker.is_some(),
                ];
                if sources.iter().filter(|&&set| set).count() != 1 {
                    return Err(format!(
                        "server {name}: its credential needs exactly one of env, file and broker"
                    ));
                }
                if let Some(broker) = &credential.broker {
                    check_name("a broker credential", broker)
                        .map_err(|error| format!("server {name}: {error}"))?;
                }
                http_header_name(&credential.header)
                    .map_err(|error| format!("server {name}: {error}"))?;
            }
            for (tool, config) in &server.tools {
                check_tool_name(tool).map_err(|error| format!("server {name}: {error}"))?;
                for (argument, value_type) in &config.types {
                    sanitaire_kernel::value::check(value_type).map_err(|error| {
                        format!("server {name}: tool {tool}: the type of {argument}: {error}")
                    })?;
                }
            }
        }
        Ok(())
    }

    /// Every audience a JWT-SVID may name.
    #[must_use]
    pub fn audiences(&self) -> Vec<String> {
        let mut audiences = vec![self.gateway.id.clone()];
        audiences.extend(self.gateway.audiences.iter().cloned());
        audiences.extend(self.public_url());
        audiences.sort();
        audiences.dedup();
        audiences
    }

    /// The gateway's public base URL, without a trailing slash.
    #[must_use]
    pub fn public_url(&self) -> Option<String> {
        self.gateway
            .url
            .as_ref()
            .map(|url| url.trim_end_matches('/').to_owned())
    }
}

/// Names of gateways and servers are path segments: short, and safe in a URL and a file name.
fn check_name(what: &str, name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > MAX_NAME
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(format!(
            "{what}'s name {name:?} must be 1 to {MAX_NAME} letters, digits, dashes or underscores"
        ));
    }
    Ok(())
}

/// MCP's tool names: 1 to 128 of letters, digits, `_`, `-` and `.`.
///
/// # Errors
/// Fails if `name` is not one.
pub fn check_tool_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte))
    {
        return Err(format!("{name:?} is not a valid MCP tool name"));
    }
    Ok(())
}

fn http_header_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(format!("{name:?} is not an HTTP header name"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const MINIMAL: &str = r#"
        [gateway]
        id = "spiffe://example.org/sanitaire/gateway"
        listen = "127.0.0.1:8443"
    "#;

    #[test]
    fn a_minimal_configuration_has_safe_defaults() {
        let config = Config::parse(MINIMAL).unwrap();
        assert_eq!(config.gateway.name, "default");
        assert!(config.servers.is_empty());
        assert_eq!(
            config.audiences(),
            vec!["spiffe://example.org/sanitaire/gateway"]
        );
        let config = Config::parse(&format!(
            "{MINIMAL}\n[servers.notes]\nurl = \"http://127.0.0.1:9/mcp\"\n"
        ))
        .unwrap();
        let notes = &config.servers["notes"];
        assert_eq!(notes.integrity, Integrity::Untrusted);
        assert_eq!(notes.sensitivity, Sensitivity::High);
        assert_eq!(notes.input, vec!["elicitation"]);
        assert!(!notes.stateful);
    }

    #[test]
    fn plain_http_is_refused_off_loopback() {
        let error = Config::parse(&MINIMAL.replace("127.0.0.1", "0.0.0.0")).unwrap_err();
        assert!(error.contains("loopback"), "{error}");
    }

    #[test]
    fn mistakes_are_refused_with_a_reason() {
        for (extra, expected) in [
            ("[servers.\"no/slash\"]\nurl = \"http://x\"", "name"),
            ("[servers.a]\nurl = \"ftp://x\"", "http(s)"),
            (
                "[servers.a]\nurl = \"http://x\"\ninput = [\"telepathy\"]",
                "elicitation",
            ),
            (
                "[servers.a]\nurl = \"http://x\"\n[servers.a.credential]\nenv = \"A\"\nfile = \"/b\"",
                "exactly one",
            ),
            (
                "[servers.a]\nurl = \"http://x\"\n[servers.a.tools.\"bad name\"]",
                "tool name",
            ),
            (
                "[trust_domains.\"Example.org\"]\nbundle = \"/b\"",
                "trust domain",
            ),
            ("[trust_domains.\"example.org\"]", "no bundle"),
            (
                "[authzen]\nclients = [\"spiffe://example.org\"]",
                "workload",
            ),
            ("[gateway.extra]", "unknown field"),
        ] {
            let error = Config::parse(&format!("{MINIMAL}\n{extra}")).unwrap_err();
            assert!(error.contains(expected), "{extra}: {error}");
        }
    }
}
