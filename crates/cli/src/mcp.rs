//! `sanitaire mcp`: run MCP servers with a withheld environment and credentials bound to the
//! session's cleanliness.

use std::ffi::OsString;

use anyhow::{Result, bail};
use clap::Subcommand;
use sanitaire_mcp::{CredentialArg, Options, env::Extra};

#[derive(Debug, Subcommand)]
pub(crate) enum McpCommand {
    /// Run an MCP server behind the launcher: put this, not the server, in the MCP configuration.
    /// The server gets only an allowlisted environment, plus credentials the broker issues for the
    /// session; its calls are refused, and its credentials revoked, once the session reads
    /// untrusted content.
    Run {
        /// The server's name, for messages; the command's file name by default.
        #[arg(long)]
        name: Option<String>,
        /// A broker credential to start the server with, and the variable it reads it from
        /// (repeatable), e.g. `shop-push=GITHUB_PERSONAL_ACCESS_TOKEN`.
        #[arg(long = "credential", value_name = "NAME=VAR")]
        credentials: Vec<String>,
        /// Pass a variable through, or set one (repeatable): `VAR` or `VAR=VALUE`.
        #[arg(long = "env", value_name = "VAR[=VALUE]")]
        env: Vec<String>,
        /// Pass the whole environment through instead of the allowlist.
        #[arg(long)]
        keep_env: bool,
        /// Do not restart the server with fresh credentials before its own expire: for a server
        /// that keeps state a restart would lose. Its calls are refused once they have expired.
        #[arg(long)]
        no_renew: bool,
        /// The server's command and arguments.
        #[arg(required = true, last = true, value_name = "COMMAND")]
        command: Vec<OsString>,
    },
}

pub(crate) fn run(command: McpCommand) -> Result<()> {
    match command {
        McpCommand::Run {
            name,
            credentials,
            env,
            keep_env,
            no_renew,
            command,
        } => {
            let credentials = credentials
                .iter()
                .map(|text| CredentialArg::parse(text))
                .collect::<Result<Vec<_>, _>>()
                .map_err(anyhow::Error::msg)?;
            let env = env
                .iter()
                .map(|text| Extra::parse(text))
                .collect::<Result<Vec<_>, _>>()
                .map_err(anyhow::Error::msg)?;
            if keep_env && !credentials.is_empty() {
                bail!(
                    "--keep-env would hand the server every secret in the environment; it cannot be combined with --credential"
                );
            }
            let name = name.unwrap_or_else(|| {
                command
                    .first()
                    .map(std::path::Path::new)
                    .and_then(std::path::Path::file_name)
                    .map_or_else(
                        || "server".to_owned(),
                        |name| name.to_string_lossy().into_owned(),
                    )
            });
            let code = sanitaire_mcp::run(Options {
                name,
                credentials,
                env,
                keep_env,
                renew: !no_renew,
                command,
            })?;
            std::process::exit(code);
        }
    }
}
