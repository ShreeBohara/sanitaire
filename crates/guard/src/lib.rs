//! `sanitaire guard`: a provenance guard for coding agents.
//!
//! Claude Code runs the guard on every hook event. The guard keeps one Sanitaire kernel per
//! session, rebuilt from the session's evidence log on each call, and maps what each tool call
//! does onto the kernel: untrusted reads expose the agent, and an exposed agent's high-impact
//! actions (pushing, publishing, deploying, sending data out, obtaining credentials) are blocked
//! or need a person's approval bound to the exact action. See `docs/guard.md`.

use std::panic::{AssertUnwindSafe, catch_unwind};

pub mod classify;
pub mod config;
pub mod doctor;
pub mod engine;
pub mod eval;
pub mod hook;
pub mod install;
pub mod net;
pub mod ops;
pub mod paths;
pub mod person;
pub mod session;
pub mod shell;
pub mod store;

pub use engine::Env;
pub use hook::Rendered;

/// Handles one hook call: `stdin` is what Claude Code wrote to standard input. Never panics and
/// never fails: every failure, including a panic, is rendered by
/// [`hook::render_failure`], which blocks the tool call when the event could carry one.
#[must_use]
pub fn run_hook(stdin: &str, env: &Env) -> Rendered {
    let event = hook::sniff_event(stdin);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let input = hook::Input::parse(stdin)?;
        engine::handle(env, &input).map(|outcome| (input, outcome))
    }));
    match result {
        Ok(Ok((input, outcome))) => hook::render(&input.event(), &outcome),
        Ok(Err(error)) => {
            mark_degraded(env, stdin, &event, &error);
            hook::render_failure(&event, &error)
        }
        Err(panic) => {
            let message = panic
                .downcast_ref::<&str>()
                .map(|message| (*message).to_owned())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_owned());
            let error = format!("internal error: {message}");
            mark_degraded(env, stdin, &event, &error);
            hook::render_failure(&event, &error)
        }
    }
}

/// After a failure on an event that could not block (a result already arrived, a subagent
/// already started), the session may be missing an exposure. Mark it so later sinks are denied.
fn mark_degraded(env: &Env, stdin: &str, event: &hook::Event, error: &str) {
    if matches!(
        event,
        hook::Event::PreToolUse
            | hook::Event::Other(_)
            | hook::Event::Stop
            | hook::Event::SessionEnd
    ) {
        return;
    }
    let Ok(input) = hook::Input::parse(stdin) else {
        return;
    };
    let store = env.store();
    let Ok(locked) = store.lock(&input.session_id) else {
        return;
    };
    if let Ok(Some(mut state)) = locked.read_state::<session::State>() {
        state.degraded = Some(format!("{} failed: {error}", event.name()));
        let _ = locked.write_state(&state);
    }
}
