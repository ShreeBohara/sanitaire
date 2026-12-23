//! `sanitaire gateway`: an MCP gateway and AuthZEN decision point that gates every call on
//! provenance, for callers that prove a SPIFFE identity.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use sanitaire_gateway::{config::Config, dev::DevIssuer};
use sanitaire_guard::Env;

#[derive(Debug, Subcommand)]
pub(crate) enum GatewayCommand {
    /// Serve the gateway: each configured MCP server at /mcp/<name>, every call gated for callers
    /// that prove a SPIFFE identity, and the same decisions through the AuthZEN API.
    Run {
        /// The configuration; `gateway.toml` in SANITAIRE_HOME by default.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Check a configuration and print what it would serve, and the gateway's token key for other
    /// kernels' trust settings. Reads every file it names; shows no secret.
    Check {
        /// The configuration; `gateway.toml` in SANITAIRE_HOME by default.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Print a JWT-SVID from a development trust domain, for trying the gateway without SPIRE.
    /// Only a person may run it: it names whatever identity it is asked to.
    Token {
        /// The SPIFFE ID to name, e.g. spiffe://dev.local/agent/claude. Its trust domain's key is
        /// created on first use, with a bundle to configure.
        #[arg(long)]
        id: String,
        /// The audience: the gateway's id from its configuration when absent.
        #[arg(long)]
        audience: Option<String>,
        /// How long it lasts, such as 30m, 8h or 7d.
        #[arg(long, default_value = "8h")]
        ttl: String,
        /// The gateway's configuration, for its id.
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

fn load(env: &Env, config: Option<PathBuf>) -> Result<Config> {
    let path = config.unwrap_or_else(|| env.state.join(sanitaire_gateway::config::FILE));
    Config::load(&path).map_err(anyhow::Error::msg)
}

pub(crate) fn run(command: GatewayCommand) -> Result<()> {
    let env = Env::from_process();
    match command {
        GatewayCommand::Run { config } => {
            let config = load(&env, config)?;
            sanitaire_gateway::server::serve(config, &env.state).map_err(anyhow::Error::msg)
        }
        GatewayCommand::Check { config } => {
            let config = load(&env, config)?;
            print!(
                "{}",
                sanitaire_gateway::server::describe(&config, &env.state)
                    .map_err(anyhow::Error::msg)?
            );
            Ok(())
        }
        GatewayCommand::Token {
            id,
            audience,
            ttl,
            config,
        } => {
            if let Some(why) = sanitaire_guard::person::absent_reason() {
                bail!(
                    "a development identity must be minted by a person at a terminal they opened themselves, outside Claude: {why}"
                );
            }
            let parsed = sanitaire_kernel::spiffe::parse(&id)
                .map_err(anyhow::Error::msg)?
                .with_context(|| format!("{id} is not a SPIFFE ID"))?;
            let audience = match audience {
                Some(audience) => audience,
                None => {
                    load(&env, config)
                        .context("pass --audience, or a configuration whose gateway id to use")?
                        .gateway
                        .id
                }
            };
            let ttl = sanitaire_broker::config::parse_duration(&ttl)
                .map_err(|why| anyhow::anyhow!("--ttl {why}"))?;
            let issuer =
                DevIssuer::open(&env.state, parsed.trust_domain).map_err(anyhow::Error::msg)?;
            let now = env.now_ms / 1000;
            println!(
                "{}",
                issuer
                    .token(&id, &audience, ttl, now)
                    .map_err(anyhow::Error::msg)?
            );
            eprintln!(
                "sanitaire gateway: trust it with\n  [trust_domains.\"{}\"]\n  jwt_bundle = '{}'",
                parsed.trust_domain,
                issuer.bundle().display()
            );
            Ok(())
        }
    }
}
