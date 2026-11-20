//! The environment a server starts with: an allowlist, what `--env` asks for, and the credentials
//! the broker issued. Everything else the launcher was given is withheld.
//!
//! Claude Code hands every MCP server its whole environment: in our probe, 81 variables, tokens
//! belonging to the process that started Claude Code among them. A server needs a handful.

/// Variables any server may see: where programs and files are, who the user is, locale, terminal,
/// temporary directories, what Windows needs to start a process, and where CA bundles are. None
/// holds a secret.
const ALLOWED: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LANGUAGE",
    "TERM",
    "COLORTERM",
    "TZ",
    "TMPDIR",
    "TMP",
    "TEMP",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES",
    "SYSTEMDRIVE",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
];

/// Prefixes of allowed variables: the locale categories.
const ALLOWED_PREFIXES: &[&str] = &["LC_"];

/// A variable `--env` asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Extra {
    /// Pass this variable through, if the launcher has it.
    Pass(String),
    /// Set this variable to this value.
    Set(String, String),
}

impl Extra {
    /// Parses `VAR` or `VAR=VALUE`.
    ///
    /// # Errors
    /// Fails on an empty or malformed name.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (name, value) = match text.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (text, None),
        };
        check_name(name)?;
        Ok(match value {
            Some(value) => Self::Set(name.to_owned(), value.to_owned()),
            None => Self::Pass(name.to_owned()),
        })
    }

    fn name(&self) -> &str {
        match self {
            Self::Pass(name) | Self::Set(name, _) => name,
        }
    }
}

/// Checks an environment variable name.
///
/// # Errors
/// Fails on an empty name, or one with `=` or a NUL byte.
pub fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.contains(['=', '\0']) {
        return Err(format!("{name:?} is not an environment variable name"));
    }
    Ok(())
}

/// The environment for a server, and what was left out of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// The variables the server gets.
    pub vars: Vec<(String, String)>,
    /// Names of the variables withheld from it, sorted.
    pub withheld: Vec<String>,
}

fn allowed(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ALLOWED.contains(&upper.as_str())
        || ALLOWED_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
}

/// Builds a server's environment from the launcher's: the allowlist and what `extra` asks for.
/// Names are compared without regard to case, as Windows does.
#[must_use]
pub fn build(parent: impl IntoIterator<Item = (String, String)>, extra: &[Extra]) -> Built {
    let passes = |name: &str| {
        extra
            .iter()
            .any(|extra| matches!(extra, Extra::Pass(wanted) if wanted.eq_ignore_ascii_case(name)))
    };
    let set = |name: &str| {
        extra.iter().any(
            |extra| matches!(extra, Extra::Set(wanted, _) if wanted.eq_ignore_ascii_case(name)),
        )
    };
    let mut vars = Vec::new();
    let mut withheld = Vec::new();
    for (name, value) in parent {
        if set(&name) {
            continue;
        }
        if allowed(&name) || passes(&name) {
            vars.push((name, value));
        } else {
            withheld.push(name);
        }
    }
    for extra in extra {
        if let Extra::Set(name, value) = extra {
            vars.push((name.clone(), value.clone()));
        }
    }
    vars.sort();
    withheld.sort();
    Built { vars, withheld }
}

/// `vars` with `name` set to `value`, replacing any variable of that name.
#[must_use]
pub fn with(mut vars: Vec<(String, String)>, name: &str, value: &str) -> Vec<(String, String)> {
    vars.retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
    vars.push((name.to_owned(), value.to_owned()));
    vars
}

/// The names of `extra`, for messages.
#[must_use]
pub fn names(extra: &[Extra]) -> Vec<&str> {
    extra.iter().map(Extra::name).collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn parent() -> Vec<(String, String)> {
        [
            ("PATH", "/usr/bin"),
            ("HOME", "/home/dev"),
            ("LC_ALL", "C"),
            ("GITHUB_TOKEN", "ghp_example"),
            ("AWS_SECRET_ACCESS_KEY", "example"),
            ("CLAUDE_CODE_SESSION_ID", "5f0c"),
            ("HTTPS_PROXY", "http://user:pass@proxy:3128"),
            ("SystemRoot", "C:\\Windows"),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
    }

    #[test]
    fn only_the_allowlist_and_what_is_asked_for_get_through() {
        let built = build(
            parent(),
            &[
                Extra::parse("HTTPS_PROXY").unwrap(),
                Extra::parse("LOG_LEVEL=debug").unwrap(),
            ],
        );
        let names: Vec<&str> = built.vars.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "HOME",
                "HTTPS_PROXY",
                "LC_ALL",
                "LOG_LEVEL",
                "PATH",
                "SystemRoot"
            ]
        );
        assert_eq!(
            built.withheld,
            [
                "AWS_SECRET_ACCESS_KEY",
                "CLAUDE_CODE_SESSION_ID",
                "GITHUB_TOKEN"
            ]
        );
    }

    #[test]
    fn setting_a_variable_replaces_the_inherited_one() {
        let built = build(parent(), &[Extra::parse("PATH=/opt/bin").unwrap()]);
        assert!(
            built
                .vars
                .contains(&("PATH".to_owned(), "/opt/bin".to_owned()))
        );
        assert_eq!(
            built.vars.iter().filter(|(name, _)| name == "PATH").count(),
            1
        );
        let vars = with(built.vars, "path", "/x");
        assert_eq!(
            vars.iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("path"))
                .count(),
            1
        );
    }

    #[test]
    fn malformed_names_are_refused() {
        assert!(Extra::parse("").is_err());
        assert!(Extra::parse("=x").is_err());
        assert_eq!(
            Extra::parse("A=b=c").unwrap(),
            Extra::Set("A".to_owned(), "b=c".to_owned())
        );
    }
}
