//! `sanitaire mcp run`: MCP servers started with a withheld environment and credentials bound to
//! the session's cleanliness (ADR-0016).
//!
//! Claude Code starts the launcher as the MCP server; the launcher starts the real server as its
//! child and relays the stdio transport between them. The child gets only an allowlisted
//! environment, plus credentials the broker issues for the session once two sources agree on which
//! session that is. Every `tools/call` is gated: once any agent in the session is exposed,
//! infected or quarantined, calls are refused and the server's credentials are revoked and probed;
//! once the session is clean again, or before they expire, the server is restarted with fresh ones.
//! See `docs/authority.md`.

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
    /// Restart the server with fresh credentials before its own expire. If not, its calls are
    /// refused once they have.
    pub renew: bool,
    /// The server's command and its arguments.
    pub command: Vec<OsString>,
}

/// Tells the user something on standard error. Once Claude Code has died nobody reads it, and a
/// failed write must not stop the launcher (`eprintln!` panics): it has credentials to revoke.
fn log(message: &str) {
    use io::Write as _;
    let _ = writeln!(io::stderr(), "sanitaire mcp: {message}");
}

/// Runs a server behind the launcher on this process's standard input and output, until the
/// client goes away or the server exits. Returns the exit code to leave with.
///
/// # Errors
/// Fails if the server cannot be started, or the broker's configuration does not load.
pub fn run(options: Options) -> io::Result<i32> {
    let guard = Env::from_process();
    #[cfg(unix)]
    let issues = !options.credentials.is_empty();
    let broker = if options.credentials.is_empty() {
        None
    } else {
        Broker::open(&guard).map_err(io::Error::other)?
    };
    let parent: Vec<(String, String)> = std::env::vars().collect();
    let base = if options.keep_env {
        log(&format!(
            "{} gets the whole environment (--keep-env)",
            options.name
        ));
        parent
    } else {
        let built = env::build(parent, &options.env);
        if !built.withheld.is_empty() {
            log(&format!(
                "withheld {} environment variables from {}: {}",
                built.withheld.len(),
                options.name,
                built.withheld.join(", ")
            ));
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
    )
    .renewing(options.renew);
    #[cfg(unix)]
    if issues {
        revoke_on_signals(launcher.leaving())?;
    }
    let stdout = io::stdout();
    let mut out = stdout.lock();
    proxy::relay(Box::new(io::stdin()), &mut out, &mut spawner, &mut launcher)
}

/// Has the signals that would end this process revoke the server's credentials first. Claude Code
/// sends SIGINT, SIGTERM 100 ms later and SIGKILL 400 ms after that
/// (<https://code.claude.com/docs/en/mcp>): long enough to put the request on record, and often to
/// carry it out. If not, the next hook of any session does.
#[cfg(unix)]
fn revoke_on_signals(leaving: std::sync::Arc<launcher::Leaving>) -> io::Result<()> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

    let mut signals = signal_hook::iterator::Signals::new([SIGHUP, SIGINT, SIGTERM])?;
    std::thread::spawn(move || {
        // Those that follow the first change nothing.
        if let Some(signal) = signals.forever().next() {
            leaving.on_signal();
            std::process::exit(128 + signal);
        }
    });
    Ok(())
}
