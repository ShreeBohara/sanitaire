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

/// Carries out revocations the guard cannot: the broker (`sanitaire-broker`) implements it for
/// the credentials it issued. The fence queues their revocation in the session's store
/// ([`store::Locked::queue_revocations`]); a revoker revokes them, records its probes in the
/// session's evidence log, and dequeues them once each is verified.
pub trait Revoker {
    /// Called after each hook call has committed, outside the session's lock. Usually there is
    /// nothing to do, and an implementation must find that out cheaply. Returns a notice for the
    /// user, if any.
    fn revoke(&self, env: &Env, session: &str) -> Option<String>;
}

/// A [`Revoker`] that revokes nothing, for builds without the broker.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRevoker;

impl Revoker for NoRevoker {
    fn revoke(&self, _env: &Env, _session: &str) -> Option<String> {
        None
    }
}

/// Handles one hook call: `stdin` is what Claude Code wrote to standard input. Never panics and
/// never fails: every failure, including a panic, is rendered by
/// [`hook::render_failure`], which blocks the tool call when the event could carry one.
#[must_use]
pub fn run_hook(stdin: &str, env: &Env) -> Rendered {
    run_hook_with(stdin, env, &NoRevoker)
}

/// [`run_hook`], then lets `revoker` carry out any revocations the session has queued. A revoker
/// that fails or panics changes nothing about the call's answer.
#[must_use]
pub fn run_hook_with(stdin: &str, env: &Env, revoker: &dyn Revoker) -> Rendered {
    let event = hook::sniff_event(stdin);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let input = hook::Input::parse(stdin)?;
        engine::handle(env, &input).map(|outcome| (input, outcome))
    }));
    match result {
        Ok(Ok((input, mut outcome))) => {
            let notice = catch_unwind(AssertUnwindSafe(|| revoker.revoke(env, &input.session_id)))
                .ok()
                .flatten();
            if let Some(notice) = notice {
                outcome.notice = Some(match outcome.notice {
                    Some(earlier) => format!("{earlier} {notice}"),
                    None => notice,
                });
            }
            hook::render(&input.event(), &outcome)
        }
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
