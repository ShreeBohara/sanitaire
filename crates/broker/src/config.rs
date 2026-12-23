//! The broker's configuration: `$SANITAIRE_HOME/broker.toml`.
//!
//! ```toml
//! [backends.bao]
//! kind = "openbao"
//! address = "https://bao.internal:8200"
//! token_file = "~/.sanitaire/broker/openbao.token"   # may mint through the role, and revoke
//! role = "sanitaire"                                  # its allowed_policies bound what is minted
//!
//! [backends.github]
//! kind = "github-app"
//! app_id = "123456"
//! installation_id = 7890
//! private_key_file = "~/.sanitaire/broker/github-app.pem"
//!
//! [credentials.shop-push]
//! backend = "github"
//! repositories = ["shop"]
//! permissions = { contents = "write", pull_requests = "write" }
//!
//! [credentials.reports]
//! backend = "bao"
//! policies = ["reports-read"]
//! ttl = "15m"
//! ```
//!
//! The file lives in the guard's state directory, which agents may not read or write: an agent
//! cannot add a credential, widen one, or point the broker at another backend.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use sanitaire_schema::Sensitivity;
use serde::Deserialize;

/// The configuration file's name, in the state directory.
pub const FILE: &str = "broker.toml";

/// How long a revocation run may take inside a hook call, unless configured.
pub const DEFAULT_BUDGET_MS: u64 = 6_000;

/// The whole configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Secret backends, by name.
    #[serde(default)]
    pub backends: BTreeMap<String, BackendConfig>,
    /// Credentials the broker can issue, by name.
    #[serde(default)]
    pub credentials: BTreeMap<String, CredentialConfig>,
    /// How revocations run.
    #[serde(default)]
    pub revocation: RevocationConfig,
}

/// A secret backend.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BackendConfig {
    /// OpenBao (or Vault) token auth: each credential is a token minted through a token role.
    Openbao {
        /// Server address, e.g. `https://bao.internal:8200`.
        address: String,
        /// File holding the broker's own token. It needs `create` and `update` on
        /// `auth/token/create/<role>`, and `update` on `auth/token/revoke-accessor` and
        /// `auth/token/lookup-accessor`; nothing else.
        token_file: PathBuf,
        /// The token role tokens are minted through. Its `allowed_policies` bound what the broker
        /// can hand out, even if the broker's own token leaks.
        #[serde(default = "default_role")]
        role: String,
        /// PEM file of the CA that signed the server's certificate, for a private CA.
        #[serde(default)]
        ca_file: Option<PathBuf>,
        /// Namespace, for servers that use them.
        #[serde(default)]
        namespace: Option<String>,
    },
    /// A GitHub App: each credential is an installation access token.
    GithubApp {
        /// The App's ID or client ID, the JWT's issuer.
        app_id: String,
        /// The installation the tokens act for.
        installation_id: u64,
        /// The App's private key (PEM, PKCS#1 or PKCS#8).
        private_key_file: PathBuf,
        /// REST API root, for GitHub Enterprise Server.
        #[serde(default = "github_api")]
        api: String,
    },
    /// A static secret from the broker's environment. For development only: it cannot be
    /// revoked, so it is never reported as revoked.
    Env {},
}

fn default_role() -> String {
    "sanitaire".to_owned()
}

fn github_api() -> String {
    "https://api.github.com".to_owned()
}

impl BackendConfig {
    /// The kind's name, as written in the file.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Openbao { .. } => "openbao",
            Self::GithubApp { .. } => "github-app",
            Self::Env {} => "env",
        }
    }
}

/// A credential the broker can issue.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialConfig {
    /// Name of the backend that mints it.
    pub backend: String,
    /// Sensitivity: `high` (the default) is gated by the fence and revoked on exposure.
    #[serde(default = "high")]
    pub sensitivity: Sensitivity,
    /// Lifetime, e.g. `15m`. OpenBao only: GitHub installation tokens always last an hour.
    #[serde(default)]
    pub ttl: Option<String>,
    /// OpenBao: policies of the token. Never `root`.
    #[serde(default)]
    pub policies: Vec<String>,
    /// GitHub: repositories the token may act on, by name.
    #[serde(default)]
    pub repositories: Vec<String>,
    /// GitHub: permissions of the token, e.g. `contents = "write"`.
    #[serde(default)]
    pub permissions: BTreeMap<String, String>,
    /// Env: the variable holding the secret.
    #[serde(default)]
    pub variable: Option<String>,
}

fn high() -> Sensitivity {
    Sensitivity::High
}

/// How revocations run.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationConfig {
    /// How long a revocation run may take inside a hook call, e.g. `6s`. Revocations still
    /// unverified when it runs out are retried on later calls.
    #[serde(default)]
    pub budget: Option<String>,
}

/// What is wrong with `text` and in which line, without quoting it: somebody may have pasted a token
/// there, and hooks show this to the agent.
fn wrong(text: &str, error: &toml::de::Error) -> String {
    let message = error.message();
    // Messages quote a value or a key. What was expected instead comes from here, as does the name of
    // a missing field.
    let (found, expected) = match message.rfind(", expected") {
        _ if message.starts_with("missing field") => ("", message),
        Some(at) => message.split_at(at),
        None => (message, ""),
    };
    let quote = |c| matches!(c, '"' | '`');
    let found = match found.find(quote).zip(found.rfind(quote)) {
        Some((first, last)) => format!("{}(not shown){}", &found[..first], &found[last + 1..]),
        None => found.to_owned(),
    };
    let message = format!("{found}{expected}");
    match error.span().and_then(|span| text.get(..span.start)) {
        Some(before) => format!("line {}: {message}", before.matches('\n').count() + 1),
        None => message,
    }
}

impl Config {
    /// Reads the configuration from the state directory, or `None` if there is none.
    ///
    /// # Errors
    /// Fails if the file exists but cannot be read, parsed or validated.
    pub fn load(state: &Path, home: Option<&str>) -> Result<Option<Self>, String> {
        let path = state.join(FILE);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let mut config: Self = toml::from_str(&text)
            .map_err(|error| format!("{}: {}", path.display(), wrong(&text, &error)))?;
        config.expand(home);
        config
            .validate()
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Ok(Some(config))
    }

    /// Parses and validates a configuration, for tests and tools.
    ///
    /// # Errors
    /// Fails if it does not parse or validate.
    pub fn parse(text: &str, home: Option<&str>) -> Result<Self, String> {
        let mut config: Self = toml::from_str(text).map_err(|error| wrong(text, &error))?;
        config.expand(home);
        config.validate()?;
        Ok(config)
    }

    fn expand(&mut self, home: Option<&str>) {
        let expand = |path: &mut PathBuf| {
            if let (Some(home), Ok(rest)) = (home, path.strip_prefix("~")) {
                *path = Path::new(home).join(rest);
            }
        };
        for backend in self.backends.values_mut() {
            match backend {
                BackendConfig::Openbao {
                    token_file,
                    ca_file,
                    ..
                } => {
                    expand(token_file);
                    if let Some(ca_file) = ca_file {
                        expand(ca_file);
                    }
                }
                BackendConfig::GithubApp {
                    private_key_file, ..
                } => expand(private_key_file),
                BackendConfig::Env {} => {}
            }
        }
    }

    /// Checks that every credential names a backend of a fitting kind, with a narrow scope. Like
    /// those of the parser, its messages quote no value: somebody may have pasted a token there.
    ///
    /// # Errors
    /// Fails with the first problem found.
    pub fn validate(&self) -> Result<(), String> {
        for (name, backend) in &self.backends {
            check_name("the name of a backend", name)?;
            let (field, address, files) = match backend {
                BackendConfig::Openbao {
                    address,
                    token_file,
                    role,
                    ca_file,
                    ..
                } => {
                    check_name(&format!("backend {name}: role"), role)?;
                    let files = [
                        ("token_file", Some(token_file)),
                        ("ca_file", ca_file.as_ref()),
                    ];
                    ("address", address, files)
                }
                BackendConfig::GithubApp {
                    private_key_file,
                    api,
                    ..
                } => {
                    let files = [("private_key_file", Some(private_key_file)), ("", None)];
                    ("api", api, files)
                }
                BackendConfig::Env {} => continue,
            };
            check_address(address).map_err(|why| format!("backend {name}: {field} {why}"))?;
            for (field, file) in files {
                // Errors about a file name its path. Nor would a relative one be found from the
                // folder of every hook.
                if file.is_some_and(|file| !(file.has_root() || file.starts_with("~"))) {
                    return Err(format!(
                        "backend {name}: {field} must be a path that starts with / or ~/"
                    ));
                }
            }
        }
        for (name, credential) in &self.credentials {
            check_name("the name of a credential", name)?;
            let backend = self.backends.get(&credential.backend).ok_or_else(|| {
                let known: Vec<&str> = self.backends.keys().map(String::as_str).collect();
                format!(
                    "credential {name}: its backend is not one of those configured ({})",
                    known.join(", ")
                )
            })?;
            let fail = |problem: &str| Err(format!("credential {name}: {problem}"));
            let foreign = |fields: &[(&str, bool)]| {
                fields
                    .iter()
                    .find(|(_, set)| *set)
                    .map(|(field, _)| (*field).to_owned())
            };
            match backend {
                BackendConfig::Openbao { .. } => {
                    if credential.policies.is_empty() {
                        return fail("list the token's policies");
                    }
                    if credential.policies.iter().any(|policy| policy == "root") {
                        return fail("the broker never issues root tokens");
                    }
                    if let Some(field) = foreign(&[
                        ("repositories", !credential.repositories.is_empty()),
                        ("permissions", !credential.permissions.is_empty()),
                        ("variable", credential.variable.is_some()),
                    ]) {
                        return fail(&format!("{field} does not apply to openbao"));
                    }
                    if let Some(ttl) = &credential.ttl {
                        let seconds = parse_duration(ttl)
                            .map_err(|why| format!("credential {name}: ttl {why}"))?;
                        if !(60..=86_400).contains(&seconds) {
                            return fail("ttl must be between 1m and 24h");
                        }
                    }
                }
                BackendConfig::GithubApp { .. } => {
                    if credential.repositories.is_empty() {
                        return fail("list the repositories the token may act on");
                    }
                    if credential.permissions.is_empty() {
                        return fail(
                            "list the token's permissions; without them it would get every permission the App has",
                        );
                    }
                    for (permission, level) in &credential.permissions {
                        if !permission
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c == '_')
                        {
                            return fail(
                                "the name of a permission has only lowercase letters and _",
                            );
                        }
                        if !matches!(level.as_str(), "read" | "write" | "admin") {
                            return fail(&format!(
                                "permission {permission}: use read, write or admin"
                            ));
                        }
                    }
                    if credential.ttl.is_some() {
                        return fail("GitHub installation tokens always last an hour; remove ttl");
                    }
                    if let Some(field) = foreign(&[
                        ("policies", !credential.policies.is_empty()),
                        ("variable", credential.variable.is_some()),
                    ]) {
                        return fail(&format!("{field} does not apply to github-app"));
                    }
                }
                BackendConfig::Env {} => {
                    if credential.variable.is_none() {
                        return fail("name the variable holding the secret");
                    }
                    if let Some(field) = foreign(&[
                        ("policies", !credential.policies.is_empty()),
                        ("repositories", !credential.repositories.is_empty()),
                        ("permissions", !credential.permissions.is_empty()),
                        ("ttl", credential.ttl.is_some()),
                    ]) {
                        return fail(&format!("{field} does not apply to env"));
                    }
                }
            }
        }
        if let Some(budget) = &self.revocation.budget {
            let seconds =
                parse_duration(budget).map_err(|why| format!("revocation budget {why}"))?;
            if !(1..=12).contains(&seconds) {
                return Err(
                    "revocation budget must be between 1s and 12s: it runs inside hook calls"
                        .to_owned(),
                );
            }
        }
        Ok(())
    }

    /// The revocation budget, in milliseconds.
    #[must_use]
    pub fn budget_ms(&self) -> u64 {
        self.revocation
            .budget
            .as_deref()
            .and_then(|budget| parse_duration(budget).ok())
            .map_or(DEFAULT_BUDGET_MS, |seconds| seconds * 1000)
    }
}

const NOT_A_DURATION: &str = "is not a duration such as 90s, 15m or 1h";

/// Names become path segments of credential nodes, so they are restricted.
fn check_name(what: &str, name: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let valid = name.len() <= 64
        && chars
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if valid {
        Ok(())
    } else {
        Err(format!(
            "{what} is not valid: use lowercase letters, digits, - and _"
        ))
    }
}

/// Refuses an address the broker must not talk to, or that holds more than a server and a path: it is
/// shown wherever a request to it is.
fn check_address(address: &str) -> Result<(), &'static str> {
    if !(address.starts_with("https://") || is_loopback_http(address)) {
        return Err("must use https (plain http only on this machine)");
    }
    let rest = address.split_once("://").map_or("", |(_, rest)| rest);
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let named = |c: char| c.is_ascii_alphanumeric() || ".-_:[]".contains(c);
    if host.is_empty()
        || !host.chars().all(named)
        || !path.chars().all(|c| named(c) || "/~".contains(c))
    {
        return Err(
            "must be a server and a path at most, written with letters a to z, digits and . - _ : [ ] / ~",
        );
    }
    Ok(())
}

fn is_loopback_http(address: &str) -> bool {
    let Some(rest) = address.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    let host = host
        .rsplit_once(':')
        .filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
        .map_or(host, |(host, _)| host);
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// Parses `90s`, `15m`, `1h` or a bare number of seconds. An error does not quote the text, and reads
/// on from what it is about.
///
/// # Errors
/// Fails if the text is not one of those.
pub fn parse_duration(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let (number, unit) = text
        .find(|c: char| !c.is_ascii_digit())
        .map_or((text, ""), |at| text.split_at(at));
    let number: u64 = number.parse().map_err(|_| NOT_A_DURATION.to_owned())?;
    let scale = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return Err(NOT_A_DURATION.to_owned()),
    };
    number
        .checked_mul(scale)
        .ok_or_else(|| "is too long".to_owned())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const GOOD: &str = r#"
[backends.bao]
kind = "openbao"
address = "http://127.0.0.1:8200"
token_file = "~/.sanitaire/broker/openbao.token"

[backends.github]
kind = "github-app"
app_id = "123"
installation_id = 7
private_key_file = "~/.sanitaire/broker/app.pem"

[credentials.shop-push]
backend = "github"
repositories = ["shop"]
permissions = { contents = "write" }

[credentials.reports]
backend = "bao"
policies = ["reports-read"]
ttl = "15m"
"#;

    #[test]
    fn an_error_does_not_show_what_was_pasted_into_a_line() {
        const TOKEN: &str = "ghs_FAKE0000000000pasted";
        for line in [
            format!("token_file = \"{TOKEN}"),
            format!("token_file = {TOKEN}"),
            TOKEN.to_owned(),
            format!("token = \"{TOKEN}\""),
            format!("installation_id = \"{TOKEN}\""),
            format!("installation_id = \"\\\"{TOKEN}\\\"\""),
            format!("kind = \"{TOKEN}\""),
            format!("kind = \"{TOKEN}, expected `x`\""),
            format!("{TOKEN} = 1"),
            format!("{TOKEN} = 1\n{TOKEN} = 2"),
        ] {
            let text = format!("[backends.github]\n{line}\n");
            let error = Config::parse(&text, None).unwrap_err();
            assert!(!error.contains("pasted"), "{line}: {error}");
            assert!(error.starts_with("line "), "{line}: {error}");
        }
    }

    /// It parses there, so the checks after the parser have to keep it to themselves too.
    #[test]
    fn a_check_does_not_show_what_was_pasted_into_a_value() {
        const HERE: &str = "http://127.0.0.1:8200";
        for token in ["ghs_FAKE0000000000pasted", "hvs.FAKE0000000000pasted"] {
            let to = |old: &str, new: &str| {
                assert!(GOOD.contains(old), "{old}");
                GOOD.replacen(old, &new.replace("TOKEN", token), 1)
            };
            let github = "[credentials.shop-push]";
            for (text, field) in [
                (to("15m", "TOKEN"), "ttl"),
                (to("15m", "99999999999999999999h TOKEN"), "ttl"),
                (
                    format!("{GOOD}[revocation]\nbudget = \"{token}\"\n"),
                    "budget",
                ),
                (to("backend = \"bao\"", "backend = \"TOKEN\""), "backend"),
                (to("write", "TOKEN"), "permission"),
                (to("contents", "\"TOKEN\""), "permission"),
                (to(HERE, "TOKEN"), "address"),
                (to(HERE, "http://TOKEN"), "address"),
                (to(HERE, "https://me:TOKEN@bao.internal"), "address"),
                (to(HERE, "https://bao.internal/?token=TOKEN"), "address"),
                (to(HERE, "https://bao.internal/#TOKEN"), "address"),
                (
                    to(github, "api = \"TOKEN\"\n[credentials.shop-push]"),
                    "api",
                ),
                (
                    to("[backends.github]", "role = \"TOKEN\"\n[backends.github]"),
                    "role",
                ),
                (
                    to("[credentials.reports]", "[credentials.\"TOKEN\"]"),
                    "credential",
                ),
                (to("[backends.bao]", "[backends.\"TOKEN\"]"), "backend"),
                (
                    to("~/.sanitaire/broker/openbao.token", "TOKEN"),
                    "token_file",
                ),
                (
                    to("~/.sanitaire/broker/app.pem", "TOKEN"),
                    "private_key_file",
                ),
                (
                    to(
                        "[backends.github]",
                        "ca_file = \"TOKEN\"\n[backends.github]",
                    ),
                    "ca_file",
                ),
            ] {
                let error = Config::parse(&text, Some("/home/dev")).unwrap_err();
                assert!(!error.contains("pasted"), "{field}: {error}");
                assert!(error.contains(field), "{field}: {error}");
            }
        }
    }

    #[test]
    fn addresses_may_have_a_port_and_a_path() {
        for address in [
            "https://bao.internal:8200",
            "https://ghe.example.com/api/v3",
            "https://[2001:db8::1]:8200/",
            "http://localhost:8200",
            "http://[::1]:8200",
            "https://bao_dev:8200",
        ] {
            let text = GOOD.replace("http://127.0.0.1:8200", address);
            assert!(Config::parse(&text, None).is_ok(), "{address}");
        }
    }

    #[test]
    fn a_narrow_configuration_parses_and_expands_home() {
        let config = Config::parse(GOOD, Some("/home/dev")).unwrap();
        let BackendConfig::Openbao { token_file, .. } = &config.backends["bao"] else {
            panic!("not openbao");
        };
        assert_eq!(
            token_file,
            Path::new("/home/dev/.sanitaire/broker/openbao.token")
        );
        assert_eq!(
            config.credentials["shop-push"].sensitivity,
            Sensitivity::High
        );
        assert_eq!(config.budget_ms(), DEFAULT_BUDGET_MS);
    }

    #[test]
    fn broad_or_mismatched_credentials_are_refused() {
        let cases = [
            (
                GOOD.replace("permissions = { contents = \"write\" }", ""),
                "every permission",
            ),
            (
                GOOD.replace("repositories = [\"shop\"]", ""),
                "repositories",
            ),
            (
                GOOD.replace("policies = [\"reports-read\"]", "policies = [\"root\"]"),
                "root",
            ),
            (
                GOOD.replace("contents = \"write\"", "contents = \"owner\""),
                "read, write or admin",
            ),
            (GOOD.replace("ttl = \"15m\"", "ttl = \"10s\""), "between 1m"),
            (
                GOOD.replace("http://127.0.0.1:8200", "http://bao.example.com"),
                "must use https",
            ),
            (
                GOOD.replace("[credentials.reports]", "[credentials.Reports]"),
                "lowercase",
            ),
            (
                GOOD.replace("backend = \"bao\"", "backend = \"vault\""),
                "not one of those configured (bao, github)",
            ),
            (
                format!("{GOOD}\n[revocation]\nbudget = \"30s\"\n"),
                "between 1s and 12s",
            ),
        ];
        for (text, expected) in cases {
            let error = Config::parse(&text, None).unwrap_err();
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
        }
    }

    #[test]
    fn durations_parse() {
        assert_eq!(parse_duration("90s").unwrap(), 90);
        assert_eq!(parse_duration("15m").unwrap(), 900);
        assert_eq!(parse_duration("1h").unwrap(), 3600);
        assert_eq!(parse_duration("45").unwrap(), 45);
        assert!(parse_duration("1d").is_err());
        assert!(parse_duration("m").is_err());
    }
}
