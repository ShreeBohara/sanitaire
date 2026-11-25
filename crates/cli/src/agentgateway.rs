//! `sanitaire agentgateway`: an ExtMcp policy server, run beside agentgateway, that makes it an
//! enforcement point of a Sanitaire gateway.

use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;
use sanitaire_agentgateway::config::{Config, FILE};
use sanitaire_guard::Env;

#[derive(Debug, Subcommand)]
pub(crate) enum AgentgatewayCommand {
    /// Serve agentgateway's remote guardrail processor: every call it sends is a decision of the
    /// Sanitaire gateway, and every result is reported to it before agentgateway returns it.
    Run {
        /// The configuration; `agentgateway.toml` in SANITAIRE_HOME by default.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Check a configuration and print what it would do. Shows no secret.
    Check {
        /// The configuration; `agentgateway.toml` in SANITAIRE_HOME by default.
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

fn load(config: Option<PathBuf>) -> Result<Config> {
    let path = config.unwrap_or_else(|| Env::from_process().state.join(FILE));
    Config::load(&path).map_err(anyhow::Error::msg)
}

pub(crate) fn run(command: AgentgatewayCommand) -> Result<()> {
    match command {
        AgentgatewayCommand::Run { config } => {
            sanitaire_agentgateway::run(load(config)?).map_err(anyhow::Error::msg)
        }
        AgentgatewayCommand::Check { config } => {
            print!("{}", sanitaire_agentgateway::describe(&load(config)?));
            Ok(())
        }
    }
}
