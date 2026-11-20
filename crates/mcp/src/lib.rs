//! `sanitaire mcp run`: MCP servers started with a withheld environment and credentials bound to
//! the session's cleanliness (ADR-0016).
//!
//! Claude Code starts the launcher as the MCP server; the launcher starts the real server as its
//! child and relays the stdio transport between them. The child gets only an allowlisted
//! environment, plus credentials the broker issues for the session once two sources agree on which
//! session that is. Every `tools/call` is gated: once any agent in the session is exposed,
//! infected or quarantined, calls are refused and the server's credentials are revoked with proof;
//! once the session is clean again, the server is restarted with fresh ones. See
//! `docs/authority.md`.

pub mod env;
pub mod launcher;
pub mod proxy;

use std::{ffi::OsString, io};

use sanitaire_broker::Broker;
use sanitaire_guard::Env;

pub use launcher::{Attribution, CredentialArg, Launcher};

/// How to run a server.
#[derive(Debug, Clone)]
pub struct Options {
    /// The server's name, for messages.
    pub name: String,
    /// Credentials to start it with.
    pub credentials: Vec<CredentialArg>,
    /// Variables to pass through or set.
    pub env: Vec<env::Extra>,
    /// Pass the whole environment through instead of the allowlist.
    pub keep_env: bool,
    /// The server's command and its arguments.
    pub command: Vec<OsString>,
}

/// Runs a server behind the launcher on this process's standard input and output, until the
/// client goes away or the server exits. Returns the exit code to leave with.
///
/// # Errors
/// Fails if the server cannot be started, or the broker's configuration does not load.
pub fn run(options: Options) -> io::Result<i32> {
    let guard = Env::from_process();
    let broker = if options.credentials.is_empty() {
        None
    } else {
        Broker::open(&guard).map_err(io::Error::other)?
    };
    let parent: Vec<(String, String)> = std::env::vars().collect();
    let base = if options.keep_env {
        eprintln!(
            "sanitaire mcp: {} gets the whole environment (--keep-env)",
            options.name
        );
        parent
    } else {
        let built = env::build(parent, &options.env);
        if !built.withheld.is_empty() {
            eprintln!(
                "sanitaire mcp: withheld {} environment variables from {}: {}",
                built.withheld.len(),
                options.name,
                built.withheld.join(", ")
            );
        }
        built.vars
    };
    let mut spawner = proxy::CommandSpawner::new(&options.command).map_err(io::Error::other)?;
    let mut launcher = Launcher::new(
        guard,
        broker,
        options.name,
        options.credentials,
        base,
        Attribution::from_process(),
    );
    let stdout = io::stdout();
    let mut out = stdout.lock();
    proxy::relay(Box::new(io::stdin()), &mut out, &mut spawner, &mut launcher)
}
