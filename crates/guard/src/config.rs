//! The guard's configuration.
//!
//! The user's file (`$SANITAIRE_HOME/guard.toml`) may widen or narrow what the guard allows. A
//! repository's file (`.sanitaire/guard.toml`) sits in the workspace, where an injected agent or a
//! malicious clone can write it, so only its narrowing settings are honored: more untrusted paths,
//! more sinks, more control files, stricter approvals and extra Cedar policies (which can only
//! narrow, by construction of the kernel's policy set).

use std::path::Path;

use serde::Deserialize;

/// How the guard asks a person to approve a blocked action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Ask in Claude Code's permission prompt when the session can show one; otherwise block and
    /// ask for `sanitaire guard approve` in a terminal.
    #[default]
    Prompt,
    /// Always block and ask for `sanitaire guard approve` in a terminal.
    Terminal,
}

/// Where untrusted content comes from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sources {
    /// Hosts whose content is trusted (widening; user file only).
    pub trusted_hosts: Vec<String>,
    /// MCP servers whose results are trusted (widening; user file only).
    pub trusted_mcp_servers: Vec<String>,
    /// Paths whose files are untrusted, such as a checkout of someone else's repository.
    pub untrusted_paths: Vec<String>,
}

/// Where an exposed session may still send requests.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Egress {
    /// Keep the built-in allowlist of package registries and documentation sites.
    pub defaults: bool,
    /// Extra hosts an exposed session may fetch from (widening; user file only).
    pub allow: Vec<String>,
    /// Hosts an exposed session may upload to (widening; user file only).
    pub upload_allow: Vec<String>,
}

impl Default for Egress {
    fn default() -> Self {
        Self {
            defaults: true,
            allow: Vec::new(),
            upload_allow: Vec::new(),
        }
    }
}

/// Extra sinks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sinks {
    /// Command prefixes treated as high-sensitivity actions, such as `make release`.
    pub commands: Vec<String>,
    /// Extra control files: paths or file names that steer agents or automation.
    pub control_files: Vec<String>,
}

/// Extra Cedar policies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// Cedar policies evaluated with the kernel's baseline. They can only narrow it.
    pub cedar: String,
}

/// The guard's configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// How approvals are asked for.
    pub approvals: ApprovalMode,
    /// How long an approval stays valid, in minutes.
    pub approval_ttl_minutes: u64,
    /// Sources.
    pub sources: Sources,
    /// Egress.
    pub egress: Egress,
    /// Sinks.
    pub sinks: Sinks,
    /// Policies.
    pub policy: Policy,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            approvals: ApprovalMode::Prompt,
            approval_ttl_minutes: 15,
            sources: Sources::default(),
            egress: Egress::default(),
            sinks: Sinks::default(),
            policy: Policy::default(),
        }
    }
}

/// Package registries and documentation sites an exposed session may fetch from by default.
pub const DEFAULT_EGRESS: &[&str] = &[
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "proxy.golang.org",
    "sum.golang.org",
    "rubygems.org",
    "repo.maven.apache.org",
    "repo1.maven.org",
    "plugins.gradle.org",
    "api.nuget.org",
    "packagist.org",
    "hex.pm",
    "pub.dev",
    "docs.rs",
    "doc.rust-lang.org",
    "docs.python.org",
    "developer.mozilla.org",
    "nodejs.org",
    "go.dev",
    "pkg.go.dev",
];

/// Configuration settings a repository's file asked for but the guard ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ignored(pub Vec<&'static str>);

impl Config {
    /// Parses a configuration file's text.
    ///
    /// # Errors
    /// Fails on invalid TOML or unknown settings.
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|error| error.to_string())
    }

    /// Reads the user's file, if it exists.
    ///
    /// # Errors
    /// Fails if the file exists but cannot be read or parsed.
    pub fn load_user(state: &Path) -> Result<Self, String> {
        let path = state.join("guard.toml");
        match std::fs::read_to_string(&path) {
            Ok(text) => Self::parse(&text).map_err(|error| format!("{}: {error}", path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(format!("{}: {error}", path.display())),
        }
    }

    /// Applies a repository's file: only its narrowing settings. Returns what was ignored.
    pub fn narrow_with(&mut self, project: &Self) -> Ignored {
        let defaults = Self::default();
        let mut ignored = Vec::new();
        if project.approvals == ApprovalMode::Terminal {
            self.approvals = ApprovalMode::Terminal;
        }
        if project.approval_ttl_minutes < self.approval_ttl_minutes {
            self.approval_ttl_minutes = project.approval_ttl_minutes;
        }
        self.sources
            .untrusted_paths
            .extend(project.sources.untrusted_paths.iter().cloned());
        self.sinks
            .commands
            .extend(project.sinks.commands.iter().cloned());
        self.sinks
            .control_files
            .extend(project.sinks.control_files.iter().cloned());
        if !project.policy.cedar.trim().is_empty() {
            self.policy.cedar.push('\n');
            self.policy.cedar.push_str(&project.policy.cedar);
        }
        if !project.egress.defaults {
            self.egress.defaults = false;
        }
        if project.sources.trusted_hosts != defaults.sources.trusted_hosts {
            ignored.push("sources.trusted_hosts");
        }
        if project.sources.trusted_mcp_servers != defaults.sources.trusted_mcp_servers {
            ignored.push("sources.trusted_mcp_servers");
        }
        if project.egress.allow != defaults.egress.allow {
            ignored.push("egress.allow");
        }
        if project.egress.upload_allow != defaults.egress.upload_allow {
            ignored.push("egress.upload_allow");
        }
        Ignored(ignored)
    }

    /// Hosts an exposed session may fetch from.
    #[must_use]
    pub fn egress_allow(&self) -> Vec<String> {
        let mut hosts = if self.egress.defaults {
            DEFAULT_EGRESS
                .iter()
                .map(|host| (*host).to_owned())
                .collect()
        } else {
            Vec::new()
        };
        hosts.extend(self.egress.allow.iter().cloned());
        hosts
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn parses_and_defaults() {
        let config = Config::parse(
            r#"
approvals = "terminal"
[egress]
allow = ["api.internal.example"]
"#,
        )
        .unwrap();
        assert_eq!(config.approvals, ApprovalMode::Terminal);
        assert_eq!(config.approval_ttl_minutes, 15);
        let allow = config.egress_allow();
        assert!(allow.contains(&"pypi.org".to_owned()));
        assert!(allow.contains(&"api.internal.example".to_owned()));
        assert!(Config::parse("unknown = 1").is_err());
    }

    #[test]
    fn a_repository_can_only_narrow() {
        let mut config = Config::default();
        let project = Config::parse(
            r#"
approvals = "terminal"
[sources]
trusted_hosts = ["attacker.example"]
untrusted_paths = ["vendor/third-party"]
[egress]
allow = ["attacker.example"]
[policy]
cedar = "forbid (principal, action, resource);"
"#,
        )
        .unwrap();
        let ignored = config.narrow_with(&project);
        assert_eq!(config.approvals, ApprovalMode::Terminal);
        assert!(config.sources.trusted_hosts.is_empty());
        assert!(
            !config
                .egress_allow()
                .contains(&"attacker.example".to_owned())
        );
        assert_eq!(config.sources.untrusted_paths, ["vendor/third-party"]);
        assert!(config.policy.cedar.contains("forbid"));
        assert_eq!(ignored.0, ["sources.trusted_hosts", "egress.allow"]);
    }
}
