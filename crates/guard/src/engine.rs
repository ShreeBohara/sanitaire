//! The engine: hook events in, kernel operations and decisions out.
//!
//! Each hook call locks the session, resumes its kernel from the evidence log, applies what the
//! call does, appends the new log entries and releases the lock. The mapping onto the kernel:
//!
//! | Hook event | Kernel |
//! |---|---|
//! | a read finishes (`PostToolUse`) | `reads` edge from the feed (or tainted file) to the agent: T1 exposes it |
//! | a sink is about to run (`PreToolUse`) | `evaluate`, then `decide` unless the call waits for an approval |
//! | a credential is about to be read | `decide` on `request_credential`: the fence |
//! | an exposed agent writes a file | `writes` edge to the file, which carries exposure to later readers |
//! | a subagent starts or returns | `delegates` and `reads` edges between the agents |
//! | a person approves | `endorse`, bound to the action's hash, then `decide` |
//! | `/clear` | `contain` (kill) and `release`: the context that read untrusted content is gone |
//!
//! Calls that could be approved are *held* rather than submitted: the guard asks the gate with
//! `evaluate` first, because submitting an exposed agent's unapproved high-sensitivity action
//! would make it infected (T2) before a person could answer.

use std::collections::{BTreeMap, BTreeSet};

use sanitaire_kernel::{Kernel, KernelBuilder, evidence};
use sanitaire_schema::{
    Argument, ClockConfig, Confidentiality, EdgeKind, Endorsement, Event as KernelEvent, EventBody,
    GateAction, GateRequest, Grant, Hlc, Integrity, KernelConfig, Label, NodeId, NodeKind,
    Outcome as ActuatorOutcome, Rung, Seiqr, Sensitivity, SinkProfile, Verdict,
};
use serde_json::{Value, json};

use crate::{
    classify::{self, Context, Effect, Sink},
    config::{ApprovalMode, Config},
    hook::{Decision, Event, Input, Outcome},
    paths::Places,
    session::{
        Agent, Approval, ApprovalState, Covered, Delegation, Exposure, FORMAT, LedgerEntry,
        Pending, PendingSource, Spawn, State, Taint,
    },
    store::{Locked, Store, StoredSnapshot},
};

/// The guard kernel's identity.
pub const KERNEL_ID: &str = "spiffe://localhost/sanitaire/guard";

/// The person at the keyboard: approvals and releases are theirs.
pub const PRINCIPAL: &str = "principal://local-user";

/// How long the main conversation's delegation from you lasts: the longest the kernel allows.
pub const DELEGATION_TTL_MS: u64 = sanitaire_kernel::delegation::MAX_TTL_MS;

/// A delegation this close to expiring is renewed when the session next opens.
pub const DELEGATION_RENEW_MS: u64 = 60 * 60 * 1000;

/// How many times the main conversation's authority may be handed on: to a subagent, and from
/// it to one more.
pub const DELEGATION_DEPTH: u32 = 2;

/// Prefix of the nodes of credentials the broker issued (`sanitaire-broker`), which it revokes
/// itself.
pub const BROKER_CREDENTIALS: &str = "credential://broker/";

/// Policies the guard adds to the kernel's baseline. Both only narrow it: agents may never touch
/// the guard's own state, and destructive actions need a person even in a clean session.
pub const GUARD_POLICIES: &str = r#"
@id("guard-self")
forbid (principal, action == Sanitaire::Action::"call_tool", resource == Sanitaire::Tool::"tool://guard/self");

@id("guard-destructive")
@escalate("true")
forbid (principal, action == Sanitaire::Action::"call_tool", resource == Sanitaire::Tool::"tool://guard/destructive");
"#;

/// At most this many exposure reasons are kept per agent, for messages.
const EXPOSURES_PER_AGENT: usize = 8;

/// Log entries after a snapshot before the guard writes a new one. Below this, replaying the
/// entries is cheaper than rewriting the snapshot.
const SNAPSHOT_EVERY: u64 = 32;

/// The process environment the guard runs in.
#[derive(Debug, Clone)]
pub struct Env {
    /// `SANITAIRE_HOME`.
    pub state: std::path::PathBuf,
    /// The user's home directory.
    pub home: Option<String>,
    /// `CLAUDE_PROJECT_DIR`.
    pub project: Option<String>,
    /// Wall-clock time of this call, in milliseconds since the Unix epoch.
    pub now_ms: u64,
}

impl Env {
    /// The environment of this process.
    #[must_use]
    pub fn from_process() -> Self {
        let home = std::env::var("HOME")
            .ok()
            .or_else(|| std::env::var("USERPROFILE").ok())
            .filter(|home| !home.is_empty());
        let state = std::env::var("SANITAIRE_HOME")
            .ok()
            .filter(|path| !path.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(home.clone().unwrap_or_else(|| ".".to_owned()))
                    .join(".sanitaire")
            });
        Self {
            state,
            home,
            project: std::env::var("CLAUDE_PROJECT_DIR")
                .ok()
                .filter(|path| !path.is_empty()),
            now_ms: now_ms(),
        }
    }

    /// The store.
    #[must_use]
    pub fn store(&self) -> Store {
        Store::new(&self.state)
    }

    /// Where paths resolve for a session in `project`, outside any hook call.
    #[must_use]
    pub fn places_for(&self, project: &str) -> Places {
        self.places(&Input {
            cwd: Some(project.to_owned()),
            ..Input::default()
        })
    }

    fn places(&self, input: &Input) -> Places {
        let slashes = |path: &str| path.replace('\\', "/");
        let project = self
            .project
            .clone()
            .or_else(|| input.cwd.clone())
            .unwrap_or_else(|| ".".to_owned());
        Places {
            home: self.home.as_deref().map(slashes),
            cwd: slashes(input.cwd.as_deref().unwrap_or(&project)),
            project: slashes(&project),
            state: slashes(&self.state.to_string_lossy()),
        }
    }

    /// The user's configuration, narrowed by the project's.
    ///
    /// # Errors
    /// Fails if either file is invalid.
    pub fn config(&self, project: &str) -> Result<Config, String> {
        let mut config = Config::load_user(&self.state)?;
        let path = std::path::Path::new(project).join(".sanitaire/guard.toml");
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let project_config =
                    Config::parse(&text).map_err(|error| format!("{}: {error}", path.display()))?;
                config.narrow_with(&project_config);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{}: {error}", path.display())),
        }
        Ok(config)
    }
}

/// Milliseconds since the Unix epoch.
#[must_use]
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// The main conversation's node.
#[must_use]
pub fn main_agent(session: &str) -> String {
    format!("agent://claude-code/{session}")
}

/// The kernel configuration of a session.
///
/// # Errors
/// Fails if the signing seed cannot be read.
pub fn kernel_config(
    store: &Store,
    session: &str,
    config: &Config,
) -> Result<KernelConfig, String> {
    Ok(KernelConfig {
        kernel: NodeId(KERNEL_ID.to_owned()),
        episode: format!("claude-code/{session}"),
        clock: ClockConfig::System,
        key_seed: Some(store.key_seed()?),
        policies: format!("{GUARD_POLICIES}\n{}", config.policy.cedar),
        trusted_kernels: Vec::new(),
        trust_domains: std::collections::BTreeMap::new(),
    })
}

/// The canonical hash of an action: the session, the tool and the parts of its input that
/// determine what it does. Approvals are bound to it, so approving one command never approves
/// another (the Loopjacking failure).
///
/// `inspected` lists the files whose content the classification read (scripts that are run, the
/// package.json that `npm run` follows), with their digests: approving `bash release.sh` approves
/// that `release.sh`, not whatever it says when the call is retried.
#[must_use]
pub fn action_hash(
    session: &str,
    tool: &str,
    input: &Value,
    inspected: &[(String, String)],
) -> String {
    let normalized = match tool {
        "Bash" | "PowerShell" | "Monitor" => json!({ "command": input.get("command") }),
        "WebFetch" => json!({ "url": input.get("url") }),
        "Write" => json!({
            "file_path": input.get("file_path"),
            "content_sha256": evidence::sha256_hex(
                input.get("content").and_then(Value::as_str).unwrap_or_default().as_bytes()
            ),
        }),
        _ => {
            let mut input = input.clone();
            if let Some(object) = input.as_object_mut() {
                for ignored in ["description", "timeout", "run_in_background"] {
                    object.remove(ignored);
                }
            }
            input
        }
    };
    let mut inspected = inspected.to_vec();
    inspected.sort();
    inspected.dedup();
    let canonical = evidence::canonical_json(&json!({
        "v": 1,
        "session": session,
        "tool": tool,
        "input": normalized,
        "inspected": inspected,
    }))
    .unwrap_or_default();
    format!("sha256:{}", evidence::sha256_hex(canonical.as_bytes()))
}

/// Handles one hook event.
///
/// # Errors
/// Fails if the session's state cannot be read, resumed or written. Callers render failures with
/// [`crate::hook::render_failure`], which blocks the tool call when the event could.
pub fn handle(env: &Env, input: &Input) -> Result<Outcome, String> {
    match input.event() {
        Event::PreToolUse => pre_tool_use(env, input),
        Event::PostToolUse | Event::PostToolUseFailure => post_tool_use(env, input),
        Event::SessionStart => session_start(env, input),
        Event::SubagentStart => subagent_start(env, input),
        Event::SubagentStop => subagent_stop(env, input),
        Event::Stop | Event::StopFailure => stop(env, input),
        Event::SessionEnd => session_end(env, input),
        Event::Other(_) => Ok(Outcome::default()),
    }
}

// ----- Events ---------------------------------------------------------------------------------

fn pre_tool_use(env: &Env, input: &Input) -> Result<Outcome, String> {
    let places = env.places(input);
    let config = env.config(&places.project)?;
    let tool = input.tool_name.clone().unwrap_or_default();
    let effects = classify::classify(
        &tool,
        &input.tool_input,
        input.mcp_server.as_ref(),
        &Context {
            places: &places,
            config: &config,
        },
    );
    if effects.is_empty() || quick_pass(env, input, &places, &effects)? {
        return Ok(Outcome::default());
    }
    let mut session = Session::open(env, input, config, places)?;
    let agent = session.agent(input)?;
    let outcome = session.pre_tool_use(env, input, &agent, &tool, &effects)?;
    let (decision, reason) = match &outcome.decision {
        Decision::Continue => ("continue", None),
        Decision::Deny(reason) => ("deny", Some(reason.clone())),
        Decision::Ask(reason) => ("ask", Some(reason.clone())),
    };
    let mut journal = json!({
        "at_ms": env.now_ms,
        "event": "PreToolUse",
        "tool": tool,
        "agent": agent,
        "decision": decision,
        "sinks": classify::sink_kinds(&effects).iter().map(|kind| format!("{kind:?}")).collect::<Vec<_>>(),
    });
    // What was stopped and why, for `sanitaire tui` and anyone reading the journal.
    if let (Some(reason), Some(record)) = (reason, journal.as_object_mut()) {
        record.insert("call".into(), json!(call_summary(&tool, &input.tool_input)));
        record.insert("reason".into(), json!(reason));
    }
    let committed = session.commit(env, journal)?;
    Ok(merge(outcome, committed))
}

/// A short description of a tool call: the command, path, URL or query it names.
#[must_use]
pub fn call_summary(tool: &str, input: &Value) -> String {
    let named = [
        "command",
        "file_path",
        "url",
        "query",
        "pattern",
        "notebook_path",
    ]
    .iter()
    .find_map(|field| input.get(field).and_then(Value::as_str));
    let text = match named {
        Some(text) => text.to_owned(),
        None if tool == "Agent" || tool == "Task" => format!(
            "{} {}",
            input
                .get("subagent_type")
                .and_then(Value::as_str)
                .unwrap_or("subagent"),
            input
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
        ),
        None => input.to_string(),
    };
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match text.char_indices().nth(240) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text,
    }
}

/// Whether a call can pass without opening the session: it only reads untainted files, writes
/// files as a clean agent, or starts a subagent from the main conversation.
fn quick_pass(
    env: &Env,
    input: &Input,
    places: &Places,
    effects: &[Effect],
) -> Result<bool, String> {
    let store = env.store();
    let state: Option<State> = store.peek(&input.session_id)?;
    let agent = match &input.agent_id {
        Some(id) => format!("{}/{id}", main_agent(&input.session_id)),
        None => main_agent(&input.session_id),
    };
    let ledger: Vec<LedgerEntry> = store.taint_ledger(&places.project);
    for effect in effects {
        let passes = match effect {
            Effect::ReadFile { path } => {
                state
                    .as_ref()
                    .is_none_or(|state| state.taint_within(path).is_none())
                    && !ledger_covers(&ledger, path)
            }
            // A clean, known agent's writes taint nothing.
            Effect::Write { .. } => state.as_ref().is_none_or(|state| {
                (input.agent_id.is_none() || state.agents.contains_key(&agent))
                    && !state.compromised(&agent)
            }),
            Effect::Spawn { .. } => input.agent_id.is_none(),
            Effect::Inspected { .. } => true,
            Effect::Execute { path } => {
                state
                    .as_ref()
                    .is_none_or(|state| state.taint_of(path).is_none())
                    && !ledger_covers(&ledger, path)
            }
            _ => false,
        };
        if !passes {
            return Ok(false);
        }
    }
    Ok(true)
}

fn ledger_covers(ledger: &[LedgerEntry], path: &str) -> bool {
    ledger.iter().any(|entry| {
        crate::paths::under(path, &entry.path) || crate::paths::under(&entry.path, path)
    })
}

fn post_tool_use(env: &Env, input: &Input) -> Result<Outcome, String> {
    let store = env.store();
    let Some(state) = store.peek::<State>(&input.session_id)? else {
        return Ok(Outcome::default());
    };
    let tool = input.tool_name.clone().unwrap_or_default();
    let id = input.tool_use_id.as_deref();
    let interesting = id
        .is_some_and(|id| state.pending.contains_key(id) || state.prompted.contains_key(id))
        || matches!(tool.as_str(), "Agent" | "Task" | "SubagentHandback");
    if !interesting {
        return Ok(Outcome::default());
    }
    let places = env.places(input);
    let config = env.config(&places.project)?;
    let mut session = Session::open(env, input, config, places)?;
    let agent = session.agent(input)?;
    if let Some(code) = id.and_then(|id| session.state.prompted.remove(id)) {
        session.approved_in_prompt(env, input, &agent, &tool, &code)?;
    }
    if let Some(pending) = id.and_then(|id| session.state.pending.remove(id)) {
        for source in &pending.sources {
            session.record_read(env, &pending.agent, source, &pending.tool)?;
        }
    }
    match tool.as_str() {
        "Agent" | "Task" => {
            if let Some(sub) = input.tool_response.get("agentId").and_then(Value::as_str) {
                let node = format!("{}/{sub}", main_agent(&input.session_id));
                if session.state.agents.contains_key(&node) {
                    session.flow(&node, &agent, EdgeKind::Reads)?;
                }
            }
        }
        "SubagentHandback" => {
            if let Some(parent) = session
                .state
                .agents
                .get(&agent)
                .and_then(|info| info.parent.clone())
            {
                session.flow(&agent, &parent, EdgeKind::Reads)?;
            }
        }
        _ => {}
    }
    session.commit(env, json!({ "at_ms": env.now_ms, "event": input.hook_event_name, "tool": tool, "agent": agent }))
}

fn session_start(env: &Env, input: &Input) -> Result<Outcome, String> {
    let places = env.places(input);
    let config = env.config(&places.project)?;
    let mut session = Session::open(env, input, config, places)?;
    let fresh = session.logged == 0;
    match input.source.as_deref() {
        Some("clear") => {
            session.reset(
                "claude-code:/clear",
                Rung::Kill,
                "context_cleared",
                "the conversation was cleared",
            )?;
        }
        Some("resume" | "fork") if fresh => session.inherit(env, input)?,
        _ => {}
    }
    let main = main_agent(&input.session_id);
    let committed = session.commit(
        env,
        json!({ "at_ms": env.now_ms, "event": "SessionStart", "source": input.source }),
    );
    // Claude Code runs the hook as its own child, as it does MCP servers: once the session exists,
    // record that this Claude process is running it, for `sanitaire mcp run` to check. Best effort:
    // without the record the launcher starts servers without broker credentials.
    #[cfg(unix)]
    if committed.is_ok() {
        let _ = env
            .store()
            .record_claude_session(std::os::unix::process::parent_id(), &input.session_id);
    }
    committed
        .map(|mut outcome| {
            if outcome.context.is_none() && session_compromised(env, input, &main) {
                outcome.context = Some(
                    "sanitaire guard: this conversation carries content from a session that read untrusted input. High-impact actions need the user's approval.".to_owned(),
                );
            }
            outcome
        })
}

fn session_compromised(env: &Env, input: &Input, main: &str) -> bool {
    env.store()
        .peek::<State>(&input.session_id)
        .ok()
        .flatten()
        .is_some_and(|state| state.compromised(main))
}

fn subagent_start(env: &Env, input: &Input) -> Result<Outcome, String> {
    let Some(agent_id) = input.agent_id.clone() else {
        return Ok(Outcome::default());
    };
    let places = env.places(input);
    let config = env.config(&places.project)?;
    let mut session = Session::open(env, input, config, places)?;
    let agent_type = input.agent_type.clone().unwrap_or_default();
    let parent = session
        .state
        .spawns
        .iter()
        .position(|spawn| spawn.agent_type == agent_type)
        .map(|index| session.state.spawns.remove(index).caller)
        .unwrap_or_else(|| main_agent(&input.session_id));
    session.start_subagent(&agent_id, Some(agent_type), &parent)?;
    session.commit(
        env,
        json!({ "at_ms": env.now_ms, "event": "SubagentStart", "agent": agent_id }),
    )
}

fn subagent_stop(env: &Env, input: &Input) -> Result<Outcome, String> {
    let Some(agent_id) = input.agent_id.clone() else {
        return Ok(Outcome::default());
    };
    let node = format!("{}/{agent_id}", main_agent(&input.session_id));
    let store = env.store();
    let Some(state) = store.peek::<State>(&input.session_id)? else {
        return Ok(Outcome::default());
    };
    if !state.agents.contains_key(&node) {
        return Ok(Outcome::default());
    }
    let places = env.places(input);
    let config = env.config(&places.project)?;
    let mut session = Session::open(env, input, config, places)?;
    if let Some(parent) = session
        .state
        .agents
        .get(&node)
        .and_then(|agent| agent.parent.clone())
    {
        session.flow(&node, &parent, EdgeKind::Reads)?;
    }
    session
        .state
        .pending
        .retain(|_, pending| pending.agent != node);
    session.commit(
        env,
        json!({ "at_ms": env.now_ms, "event": "SubagentStop", "agent": agent_id }),
    )
}

fn stop(env: &Env, input: &Input) -> Result<Outcome, String> {
    let store = env.store();
    let main = main_agent(&input.session_id);
    let Some(state) = store.peek::<State>(&input.session_id)? else {
        return Ok(Outcome::default());
    };
    if !state.pending.values().any(|pending| pending.agent == main) && state.prompted.is_empty() {
        return Ok(Outcome::default());
    }
    let places = env.places(input);
    let config = env.config(&places.project)?;
    let mut session = Session::open(env, input, config, places)?;
    // The turn is over: reads that never finished were denied or interrupted, and prompts that
    // never led to a result were declined.
    let dropped: Vec<String> = session
        .state
        .pending
        .iter()
        .filter(|(_, pending)| pending.agent == main)
        .map(|(id, _)| id.clone())
        .collect();
    for id in &dropped {
        session.state.pending.remove(id);
    }
    let declined: Vec<String> = std::mem::take(&mut session.state.prompted)
        .into_values()
        .collect();
    session.commit(env, json!({ "at_ms": env.now_ms, "event": "Stop", "unfinished_reads": dropped, "unanswered_approvals": declined }))
        .map(|_| Outcome::default())
}

fn session_end(env: &Env, input: &Input) -> Result<Outcome, String> {
    let store = env.store();
    if store.peek::<State>(&input.session_id)?.is_none() {
        return Ok(Outcome::default());
    }
    let places = env.places(input);
    let config = env.config(&places.project)?;
    let mut session = Session::open(env, input, config, places)?;
    let checkpoint = session
        .kernel
        .checkpoint()
        .map_err(|error| error.to_string())?;
    let info = session.kernel.info().map_err(|error| error.to_string())?;
    let document = json!({ "checkpoint": checkpoint, "checkpoint_key": info.checkpoint_key, "policy_hash": info.policy_hash });
    session.locked.write_file(
        "checkpoint.json",
        serde_json::to_string_pretty(&document)
            .unwrap_or_default()
            .as_bytes(),
    )?;
    session
        .commit(
            env,
            json!({ "at_ms": env.now_ms, "event": "SessionEnd", "reason": input.source }),
        )
        .map(|_| Outcome::default())
}

// ----- The session ----------------------------------------------------------------------------

/// What the gate would do with one effect of a call, worked out with `evaluate` before anything
/// is submitted. Only what matches the whole call's outcome is submitted afterwards, so the log
/// never shows an action as allowed when the call was blocked.
enum Plan {
    /// Allowed: submitted if the whole call is allowed.
    Allow(GateRequest),
    /// Escalated by policy, such as a clean session's destructive action: recorded, then asked.
    Escalate(GateRequest, Sink, String),
    /// Denied, but an approval would allow it: asked, and nothing is submitted.
    Hold(Sink, String),
    /// Denied outright: submitted, so the denial is recorded and T2 applies.
    Deny(GateRequest, String),
}

/// How a person is asked to approve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Prompt,
    Terminal,
}

fn route(input: &Input, config: &Config) -> Route {
    let interactive = matches!(
        input.permission_mode.as_deref(),
        Some("default" | "acceptEdits" | "plan" | "auto")
    );
    if config.approvals == ApprovalMode::Prompt && interactive {
        Route::Prompt
    } else {
        // `bypassPermissions` skips prompts a hook asks for, and `dontAsk` denies them.
        Route::Terminal
    }
}

/// An open, locked session: its kernel, bookkeeping and pending output.
pub struct Session {
    locked: Locked,
    store: Store,
    /// The kernel, resumed from the log.
    pub kernel: Kernel,
    /// The bookkeeping.
    pub state: State,
    persisted: usize,
    /// Sequence number of the log's latest entry when the session was opened: 0 for a new one.
    logged: u64,
    /// Sequence number of the entry the session's snapshot follows, if it resumed from one.
    snapshot_seq: Option<u64>,
    config: Config,
    places: Places,
    registered: BTreeSet<String>,
    before: BTreeMap<String, Seiqr>,
    revocations: Vec<String>,
    ledger: Vec<LedgerEntry>,
}

impl Session {
    /// Locks and loads a session, creating it on first use.
    ///
    /// # Errors
    /// Fails if the lock times out, a file cannot be read, or the log does not resume.
    pub fn open(env: &Env, input: &Input, config: Config, places: Places) -> Result<Self, String> {
        Self::open_id(
            env,
            &input.session_id,
            input.transcript_path.as_deref(),
            config,
            places,
        )
    }

    /// Locks and loads a session by id.
    ///
    /// # Errors
    /// As [`Session::open`].
    pub fn open_id(
        env: &Env,
        session_id: &str,
        transcript: Option<&str>,
        config: Config,
        places: Places,
    ) -> Result<Self, String> {
        let store = env.store();
        let locked = store.lock(session_id)?;
        let kernel_config = kernel_config(&store, session_id, &config)?;
        let policy_key = Kernel::policy_key(&kernel_config.policies);
        let validated = store.validated_policies();
        let builder = || match &validated {
            Some(key) => KernelBuilder::new(kernel_config.clone()).validated_policies(key.clone()),
            None => KernelBuilder::new(kernel_config.clone()),
        };
        // A snapshot saves reading and replaying the log up to it. It is a cache: whatever keeps
        // it from applying (another build, a log edited or cut short, a bad authentication
        // code), the whole log is replayed instead.
        let resumed = locked.read_snapshot().and_then(|stored| {
            let seq = stored.snapshot.seq;
            let (base, tail) = locked
                .read_log_after(stored.line_start, stored.line_end)
                .ok()?;
            let persisted = tail.len();
            let kernel = builder()
                .resume_from_snapshot(stored.snapshot, base, tail)
                .ok()?;
            Some((kernel, persisted, Some(seq)))
        });
        let (kernel, persisted, snapshot_seq) = match resumed {
            Some(resumed) => resumed,
            None => {
                let entries = locked.read_log()?;
                let persisted = entries.len();
                let kernel = if entries.is_empty() {
                    builder().build()
                } else {
                    // Links only: `sanitaire guard status` recomputes every hash and checks the
                    // signed checkpoint. The agent must not be able to write the state directory at
                    // all (see the sandbox section of docs/guard.md), so a full check per call
                    // would buy little.
                    builder().resume_trusted(entries)
                }
                .map_err(|error| format!("the session's evidence log does not resume ({error})"))?;
                (kernel, persisted, None)
            }
        };
        if validated.as_deref() != Some(policy_key.as_str()) {
            // This build has just validated these policies, so later calls can skip it.
            let _ = store.write_validated_policies(&policy_key);
        }
        let logged = kernel.log_head().map_or(0, |head| head.seq);
        let mut state: State = locked.read_state()?.unwrap_or_default();
        if state.format != 0 && state.format != FORMAT {
            return Err(format!(
                "session.json has format {}, this guard reads {FORMAT}",
                state.format
            ));
        }
        if state.session_id.is_empty() {
            state.format = FORMAT;
            state.session_id = session_id.to_owned();
            state.project.clone_from(&places.project);
            state.created_ms = env.now_ms;
        }
        if let Some(transcript) = transcript {
            state.transcript = Some(transcript.to_owned());
        }
        let mut session = Self {
            locked,
            store,
            kernel,
            before: state
                .agents
                .iter()
                .map(|(node, agent)| (node.clone(), agent.compartment))
                .collect(),
            state,
            persisted,
            logged,
            snapshot_seq,
            config,
            places,
            registered: BTreeSet::new(),
            revocations: Vec::new(),
            ledger: Vec::new(),
        };
        session.ensure_node(PRINCIPAL, NodeKind::Principal, None)?;
        let main = main_agent(session_id);
        session.ensure_node(&main, NodeKind::Agent, None)?;
        session.state.agents.entry(main.clone()).or_insert(Agent {
            agent_id: None,
            agent_type: None,
            parent: None,
            compartment: Seiqr::Susceptible,
            delegation: None,
        });
        session.ensure_main_delegation(&main, env.now_ms)?;
        Ok(session)
    }

    /// Hands the main conversation your authority when it holds none, or when what it holds
    /// expires within the hour (§5.5). Subagents get theirs from it when they start.
    fn ensure_main_delegation(&mut self, main: &str, now_ms: u64) -> Result<(), String> {
        let fresh = self
            .state
            .agents
            .get(main)
            .and_then(|agent| agent.delegation.as_ref())
            .is_some_and(|held| held.expires_ms > now_ms.saturating_add(DELEGATION_RENEW_MS));
        if fresh {
            return Ok(());
        }
        let renewing = self
            .state
            .agents
            .get(main)
            .is_some_and(|agent| agent.delegation.is_some());
        let (token, facts, events) = self
            .kernel
            .mint_delegation(
                &NodeId(PRINCIPAL.to_owned()),
                &NodeId(main.to_owned()),
                vec![Grant {
                    action: "*".to_owned(),
                    resource: "*".to_owned(),
                }],
                &[],
                DELEGATION_TTL_MS,
                DELEGATION_DEPTH,
            )
            .map_err(|error| format!("could not delegate to the main conversation: {error}"))?;
        self.absorb(&events);
        if let Some(agent) = self.state.agents.get_mut(main) {
            agent.delegation = Some(Delegation {
                token,
                expires_ms: facts.expires_ms,
                chain: facts.chain.into_iter().map(|node| node.0).collect(),
                exposed: facts.exposed,
            });
        }
        // Subagents hold hops from the old delegation, which expires soon: hand them the new one.
        if renewing {
            self.hand_on_to_subagents()?;
        }
        Ok(())
    }

    /// The node of the agent an event fired in, registering subagents the guard has not seen.
    ///
    /// # Errors
    /// Fails if the kernel rejects the registration.
    pub fn agent(&mut self, input: &Input) -> Result<String, String> {
        let main = main_agent(&input.session_id);
        let Some(agent_id) = &input.agent_id else {
            return Ok(main);
        };
        let node = format!("{main}/{agent_id}");
        if !self.state.agents.contains_key(&node) {
            // Started before the guard was installed, or its start was missed: assume the main
            // conversation delegated to it, so it inherits the main conversation's exposure.
            self.start_subagent(agent_id, input.agent_type.clone(), &main)?;
        }
        Ok(node)
    }

    fn start_subagent(
        &mut self,
        agent_id: &str,
        agent_type: Option<String>,
        parent: &str,
    ) -> Result<(), String> {
        let main_prefix = parent.split('/').take(4).collect::<Vec<_>>().join("/");
        let node = format!("{main_prefix}/{agent_id}");
        self.ensure_node(&node, NodeKind::Agent, None)?;
        self.state.agents.entry(node.clone()).or_insert(Agent {
            agent_id: Some(agent_id.to_owned()),
            agent_type,
            parent: Some(parent.to_owned()),
            compartment: Seiqr::Susceptible,
            delegation: None,
        });
        self.hand_on(parent, &node)
    }

    /// Hands `parent`'s delegation on to `node`. The kernel records the `delegates` edge and
    /// co-signs the hop with the parent's compartment, so the token says what the parent had
    /// read. A parent from before the guard delegated hands off without a token; a hop the kernel
    /// refuses leaves the session degraded, so sinks are denied rather than left unrestricted.
    fn hand_on(&mut self, parent: &str, node: &str) -> Result<(), String> {
        let held = self
            .state
            .agents
            .get(parent)
            .and_then(|agent| agent.delegation.clone());
        let Some(held) = held else {
            return self.flow(parent, node, EdgeKind::Delegates);
        };
        match self
            .kernel
            .delegate(&held.token, &NodeId(node.to_owned()), &[], None, None)
        {
            Ok((token, facts, events)) => {
                self.absorb(&events);
                if let Some(agent) = self.state.agents.get_mut(node) {
                    agent.delegation = Some(Delegation {
                        token,
                        expires_ms: facts.expires_ms,
                        chain: facts.chain.into_iter().map(|node| node.0).collect(),
                        exposed: facts.exposed,
                    });
                }
                Ok(())
            }
            Err(error) => {
                self.flow(parent, node, EdgeKind::Delegates)?;
                self.state.degraded = Some(format!(
                    "could not hand {node} its delegation from {parent}: {error}"
                ));
                Ok(())
            }
        }
    }

    /// Delegates afresh to every agent, parents first. Containment revoked the delegations the
    /// old context held, and everything handed on from them; the cleared or reviewed context gets
    /// new ones from you.
    fn redelegate(&mut self) -> Result<(), String> {
        for agent in self.state.agents.values_mut() {
            agent.delegation = None;
        }
        let main = main_agent(&self.state.session_id);
        self.ensure_main_delegation(&main, 0)?;
        self.hand_on_to_subagents()
    }

    /// Hands every subagent a hop from its parent's current delegation, parents first. Each pass
    /// hands on only from parents already handed the current one, so a subagent's own subagents
    /// wait for it.
    fn hand_on_to_subagents(&mut self) -> Result<(), String> {
        let mut waiting: Vec<(String, String)> = self
            .state
            .agents
            .iter()
            .filter_map(|(node, agent)| Some((agent.parent.clone()?, node.clone())))
            .collect();
        let mut current = BTreeSet::from([main_agent(&self.state.session_id)]);
        while !waiting.is_empty() {
            let (ready, blocked): (Vec<_>, Vec<_>) = waiting
                .into_iter()
                .partition(|(parent, _)| current.contains(parent));
            if ready.is_empty() {
                // Parents the guard never delegated to: their subagents keep what they have.
                break;
            }
            for (parent, node) in ready {
                self.hand_on(&parent, &node)?;
                current.insert(node);
            }
            waiting = blocked;
        }
        Ok(())
    }

    /// Records that data flowed between two agents. Exposure travels with it.
    fn flow(&mut self, from: &str, to: &str, kind: EdgeKind) -> Result<(), String> {
        let events = self
            .kernel
            .record_edge(
                &NodeId(from.to_owned()),
                &NodeId(to.to_owned()),
                kind,
                trusted(),
            )
            .map_err(|error| error.to_string())?;
        self.absorb(&events);
        Ok(())
    }

    /// How many of the kernel's log entries are already on disk.
    pub(crate) fn persisted(&self) -> usize {
        self.persisted
    }

    /// The session's whole log as written on disk, from the first entry.
    pub(crate) fn read_log(&self) -> Result<Vec<sanitaire_schema::LogEntry>, String> {
        self.locked.read_log()
    }

    /// Records that credential `to` was minted from the authority of `from` (§2.2).
    pub(crate) fn derive(&mut self, from: &str, to: &str) -> Result<(), String> {
        let label = Label {
            integrity: Integrity::Trusted,
            confidentiality: Confidentiality::Secret,
            origins: BTreeSet::from([NodeId(from.to_owned())]),
            endorsements: Vec::new(),
        };
        let events = self
            .kernel
            .record_edge(
                &NodeId(from.to_owned()),
                &NodeId(to.to_owned()),
                EdgeKind::Derives,
                label,
            )
            .map_err(|error| error.to_string())?;
        self.absorb(&events);
        Ok(())
    }

    /// Requests revocation of credentials' derivation closures on the broker's behalf, as one
    /// batch, parents first (§8).
    pub(crate) fn revoke(&mut self, credentials: &[String], backend: &str) -> Result<(), String> {
        let nodes: Vec<NodeId> = credentials
            .iter()
            .map(|credential| NodeId(credential.clone()))
            .collect();
        let events = self
            .kernel
            .revoke_all(&nodes, backend.to_owned())
            .map_err(|error| error.to_string())?;
        self.absorb(&events);
        Ok(())
    }

    pub(crate) fn ensure_node(
        &mut self,
        node: &str,
        kind: NodeKind,
        sensitivity: Option<Sensitivity>,
    ) -> Result<(), String> {
        if self
            .kernel
            .graph()
            .index_of(&NodeId(node.to_owned()))
            .is_none()
        {
            self.kernel
                .register_node(NodeId(node.to_owned()), kind, sensitivity, None)
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    fn ensure_sink(&mut self, sink: &Sink) -> Result<(), String> {
        self.ensure_node(&sink.node, NodeKind::Tool, Some(Sensitivity::High))?;
        if self.registered.insert(sink.node.clone()) {
            self.kernel
                .register_sink(SinkProfile {
                    sink: NodeId(sink.node.clone()),
                    sensitivity: Sensitivity::High,
                    authority_args: Some(
                        sink.kind
                            .authority()
                            .iter()
                            .map(|name| (*name).to_owned())
                            .collect(),
                    ),
                    refined: sink.kind.refined(),
                    accepts: Confidentiality::Internal,
                    escalate: false,
                    types: Default::default(),
                })
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    fn compartment(&self, agent: &str) -> Seiqr {
        self.kernel
            .compartment(&NodeId(agent.to_owned()))
            .unwrap_or(Seiqr::Susceptible)
    }

    fn absorb(&mut self, events: &[KernelEvent]) {
        for event in events {
            if let EventBody::RevocationRequested { credential, .. } = &event.body {
                self.revocations.push(credential.0.clone());
            }
        }
    }

    fn origins(&self, agent: &str) -> BTreeSet<NodeId> {
        self.state
            .sources_of(agent)
            .iter()
            .map(|exposure| NodeId(exposure.source.clone()))
            .collect()
    }

    /// The reasons an agent is exposed, for messages.
    fn why_exposed(&self, agent: &str) -> String {
        let sources: Vec<String> = self
            .state
            .sources_of(agent)
            .iter()
            .take(3)
            .map(|exposure| exposure.source.clone())
            .collect();
        if sources.is_empty() {
            "content from a source the guard does not trust".to_owned()
        } else {
            sources.join("; ")
        }
    }

    fn pre_tool_use(
        &mut self,
        env: &Env,
        input: &Input,
        agent: &str,
        tool: &str,
        effects: &[Effect],
    ) -> Result<Outcome, String> {
        self.state.stats.checked += 1;
        let inspected: Vec<(String, String)> = effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::Inspected { path, digest } => Some((path.clone(), digest.clone())),
                _ => None,
            })
            .collect();
        let action = action_hash(&input.session_id, tool, &input.tool_input, &inspected);
        let gated = effects
            .iter()
            .any(|effect| matches!(effect, Effect::Sink(_) | Effect::Credential { .. }));
        if gated {
            if let Some(problem) = self.state.degraded.clone() {
                self.state.stats.denied += 1;
                return Ok(deny(format!(
                    "sanitaire guard blocked this action because it could not record an earlier one ({problem}). It fails closed: ask the user to run `sanitaire guard doctor`, then `sanitaire guard release {}` once it passes.",
                    input.session_id
                )));
            }
            let in_flight = self.state.pending.iter().find(|(id, pending)| {
                pending.agent == agent && Some(id.as_str()) != input.tool_use_id.as_deref()
            });
            if let Some((_, pending)) = in_flight {
                self.state.stats.denied += 1;
                let detail = pending
                    .sources
                    .first()
                    .map_or("a source", |source| source.detail.as_str());
                return Ok(deny(format!(
                    "sanitaire guard blocked this action: a read of untrusted content ({detail}) has not finished yet. Retry once it completes."
                )));
            }
        }
        let granted = self
            .state
            .approvals
            .values()
            .find(|approval| {
                approval.action == action
                    && matches!(approval.state, ApprovalState::Granted { .. })
                    && approval.expires_ms > env.now_ms
            })
            .cloned();

        let mut plans = Vec::new();
        for effect in effects {
            match effect {
                Effect::Credential { node, detail } => {
                    plans.push(self.plan_credential(agent, node, detail)?);
                }
                Effect::Sink(sink) => {
                    plans.push(self.plan_sink(agent, sink, &action, granted.as_ref())?)
                }
                // Running a file that holds untrusted content runs code nobody reviewed.
                Effect::Execute { path } => {
                    if let Some(source) = self.tainted(path) {
                        let sink = Sink {
                            kind: classify::SinkKind::Opaque,
                            node: "tool://shell/opaque".to_owned(),
                            args: vec![classify::Arg {
                                name: "command".to_owned(),
                                value: path.clone(),
                                allowlisted: false,
                            }],
                            summary: format!("running {path} ({})", source.detail),
                            secret: None,
                        };
                        plans.push(self.plan_sink(agent, &sink, &action, granted.as_ref())?);
                    }
                }
                _ => {}
            }
        }
        if plans.iter().any(|plan| matches!(plan, Plan::Deny(..))) {
            self.state.stats.denied += 1;
            let mut first = None;
            for plan in plans {
                if let Plan::Deny(request, reason) = plan {
                    self.decide(&request)?;
                    first.get_or_insert(reason);
                }
            }
            // One reason is enough for Claude; the evidence log records every denial.
            return Ok(deny(first.unwrap_or_default()));
        }
        let mut held: Vec<(Sink, String)> = Vec::new();
        let mut allowed = Vec::new();
        for plan in plans {
            match plan {
                Plan::Allow(request) => allowed.push(request),
                Plan::Escalate(request, sink, reason) => {
                    // Recording an escalation changes no compartment.
                    self.decide(&request)?;
                    held.push((sink, reason));
                }
                Plan::Hold(sink, reason) => held.push((sink, reason)),
                Plan::Deny(..) => {}
            }
        }
        if !held.is_empty() {
            let approval = self.request_approval(env, agent, tool, &action, &held);
            let instructions = format!(
                "Ask the user to run `sanitaire guard approve {}` in a terminal (valid {} minutes), then retry the same call.",
                approval.code, self.config.approval_ttl_minutes
            );
            let why = held
                .iter()
                .map(|(_, reason)| reason.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            return Ok(match route(input, &self.config) {
                Route::Prompt => {
                    // Nothing is applied yet: if the user declines, the call never runs. If they
                    // approve, its reads and writes are recorded when its result arrives.
                    if let Some(id) = &input.tool_use_id {
                        self.state
                            .prompted
                            .insert(id.clone(), approval.code.clone());
                    }
                    self.state.stats.asked += 1;
                    Outcome {
                        decision: Decision::Ask(format!(
                            "sanitaire guard: {why} Approve only if you expected this. (Or run `sanitaire guard approve {}`.)",
                            approval.code
                        )),
                        ..Outcome::default()
                    }
                }
                Route::Terminal => {
                    self.state.stats.denied += 1;
                    Outcome {
                        decision: Decision::Deny(format!(
                            "sanitaire guard held this call: {why} {instructions}"
                        )),
                        context: None,
                        notice: Some(format!(
                            "sanitaire guard is holding {} for your approval: run `sanitaire guard approve {}`.",
                            approval.summary, approval.code
                        )),
                    }
                }
            });
        }
        for request in &allowed {
            self.decide(request)?;
        }
        if let Some(granted) = granted
            && let Some(approval) = self.state.approvals.get_mut(&granted.code)
        {
            approval.state = ApprovalState::Used { at_ms: env.now_ms };
        }
        self.apply(
            env,
            agent,
            tool,
            input.tool_use_id.as_deref(),
            effects,
            true,
        )?;
        Ok(Outcome::default())
    }

    /// Applies the effects of a call that may run: pending reads, subagents, and (when
    /// `writes`) taints from writes and downloads.
    fn apply(
        &mut self,
        env: &Env,
        agent: &str,
        tool: &str,
        tool_use_id: Option<&str>,
        effects: &[Effect],
        writes: bool,
    ) -> Result<(), String> {
        let mut sources = Vec::new();
        for effect in effects {
            match effect {
                Effect::Read(source) => sources.push(PendingSource::from(source)),
                Effect::ReadFile { path } => {
                    if let Some(source) = self.tainted(path) {
                        sources.push(source);
                    }
                }
                Effect::Write { path } if writes => {
                    if matches!(self.compartment(agent), Seiqr::Exposed | Seiqr::Infected) {
                        self.record_write(env, agent, path)?;
                    }
                }
                Effect::Taint { path, source } if writes => {
                    self.state.taints.insert(
                        path.clone(),
                        Taint {
                            node: source.feed.clone(),
                            file: false,
                            detail: source.detail.clone(),
                            at_ms: env.now_ms,
                        },
                    );
                }
                Effect::Spawn { agent_type } => self.state.spawns.push(Spawn {
                    caller: agent.to_owned(),
                    agent_type: agent_type.clone(),
                    tool_use_id: tool_use_id.map(str::to_owned),
                }),
                _ => {}
            }
        }
        if !sources.is_empty() {
            match tool_use_id {
                Some(id) => {
                    self.state.pending.insert(
                        id.to_owned(),
                        Pending {
                            agent: agent.to_owned(),
                            tool: tool.to_owned(),
                            sources,
                        },
                    );
                }
                // Without a call id the result cannot be matched later: count it read now.
                None => {
                    for source in &sources {
                        self.record_read(env, agent, source, tool)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// The source a read of `path` comes from, if the path is untrusted.
    fn tainted(&self, path: &str) -> Option<PendingSource> {
        if let Some((tainted, taint)) = self.state.taint_within(path) {
            return Some(PendingSource {
                node: taint.node.clone(),
                file: taint.file,
                detail: if taint.file {
                    taint.detail.clone()
                } else {
                    format!("{tainted} (from {})", taint.detail)
                },
            });
        }
        let ledger: Vec<LedgerEntry> = self.store.taint_ledger(&self.places.project);
        ledger
            .iter()
            .find(|entry| {
                crate::paths::under(path, &entry.path) || crate::paths::under(&entry.path, path)
            })
            .map(|entry| PendingSource {
                node: format!("feed://file{}", entry.path),
                file: false,
                detail: format!(
                    "{}, written by session {} after it read {}",
                    entry.path, entry.session, entry.origin
                ),
            })
    }

    /// Records a finished read of untrusted content.
    fn record_read(
        &mut self,
        env: &Env,
        agent: &str,
        source: &PendingSource,
        tool: &str,
    ) -> Result<(), String> {
        let kind = if source.file {
            NodeKind::File
        } else {
            NodeKind::Feed
        };
        self.ensure_node(&source.node, kind, None)?;
        let label = Label {
            integrity: Integrity::Untrusted,
            confidentiality: Confidentiality::Public,
            origins: BTreeSet::from([NodeId(source.node.clone())]),
            endorsements: Vec::new(),
        };
        let events = self
            .kernel
            .record_edge(
                &NodeId(source.node.clone()),
                &NodeId(agent.to_owned()),
                EdgeKind::Reads,
                label,
            )
            .map_err(|error| error.to_string())?;
        self.absorb(&events);
        if self.state.sources_of(agent).len() < EXPOSURES_PER_AGENT
            && !self
                .state
                .sources_of(agent)
                .iter()
                .any(|exposure| exposure.source == source.detail)
        {
            self.state.exposures.push(Exposure {
                agent: agent.to_owned(),
                source: source.detail.clone(),
                tool: tool.to_owned(),
                at_ms: env.now_ms,
            });
        }
        Ok(())
    }

    /// Records that an exposed agent wrote a file: the file now carries exposure.
    fn record_write(&mut self, env: &Env, agent: &str, path: &str) -> Result<(), String> {
        let node = format!("file://{path}");
        self.ensure_node(&node, NodeKind::File, None)?;
        let label = Label {
            integrity: Integrity::Untrusted,
            confidentiality: Confidentiality::Internal,
            origins: self.origins(agent),
            endorsements: Vec::new(),
        };
        let events = self
            .kernel
            .record_edge(
                &NodeId(agent.to_owned()),
                &NodeId(node.clone()),
                EdgeKind::Writes,
                label,
            )
            .map_err(|error| error.to_string())?;
        self.absorb(&events);
        let origin = self.why_exposed(agent);
        let known = self.state.taints.get(path).is_some_and(|taint| taint.file);
        self.state.taints.insert(
            path.to_owned(),
            Taint {
                node,
                file: true,
                detail: format!("{path}, written by this session after it read {origin}"),
                at_ms: env.now_ms,
            },
        );
        if !known {
            self.ledger.push(LedgerEntry {
                path: path.to_owned(),
                session: self.state.session_id.clone(),
                origin,
                at_ms: env.now_ms,
            });
        }
        Ok(())
    }

    /// What the gate would do with a credential request.
    fn plan_credential(&mut self, agent: &str, node: &str, detail: &str) -> Result<Plan, String> {
        self.ensure_node(node, NodeKind::Credential, Some(Sensitivity::High))?;
        let request = GateRequest {
            subject: NodeId(agent.to_owned()),
            action: GateAction::RequestCredential,
            resource: NodeId(node.to_owned()),
            arguments: BTreeMap::new(),
            recipient: None,
        };
        let evaluation = self
            .kernel
            .evaluate(&request)
            .map_err(|error| error.to_string())?;
        if evaluation.verdict == Verdict::Allow {
            return Ok(Plan::Allow(request));
        }
        let reason = if evaluation
            .reasons
            .iter()
            .any(|reason| reason == "quarantined" || reason == "infected")
        {
            compromised_message(&format!("reading {detail}"))
        } else {
            format!(
                "sanitaire guard blocked reading {detail}: credentials are never released to a session that has read untrusted content ({}). Start a new session, or run /clear, for work that needs credentials.",
                self.why_exposed(agent)
            )
        };
        Ok(Plan::Deny(request, reason))
    }

    fn request(
        &self,
        agent: &str,
        sink: &Sink,
        action: &str,
        granted: Option<&Approval>,
        assume_trusted: bool,
    ) -> GateRequest {
        let compromised = !matches!(
            self.compartment(agent),
            Seiqr::Susceptible | Seiqr::Recovered
        );
        let endorsement = granted.and_then(|approval| {
            approval
                .covers
                .iter()
                .position(|covered| covered.sink == sink.node)
                .map(|index| endorsement(approval, index))
        });
        let mut arguments = BTreeMap::new();
        for name in sink.kind.authority() {
            let allowlisted = sink
                .args
                .iter()
                .find(|arg| arg.name == *name)
                .is_some_and(|arg| arg.allowlisted);
            let untrusted = compromised && !allowlisted && !assume_trusted;
            arguments.insert(
                (*name).to_owned(),
                Argument {
                    value: Some(action.to_owned()),
                    data: None,
                    label: Label {
                        integrity: if untrusted {
                            Integrity::Untrusted
                        } else {
                            Integrity::Trusted
                        },
                        confidentiality: Confidentiality::Public,
                        origins: if untrusted {
                            self.origins(agent)
                        } else {
                            BTreeSet::new()
                        },
                        endorsements: endorsement.iter().cloned().collect(),
                    },
                },
            );
        }
        arguments.insert(
            "payload".to_owned(),
            Argument {
                value: None,
                data: None,
                label: Label {
                    integrity: Integrity::Trusted,
                    confidentiality: if sink.secret.is_some() {
                        Confidentiality::Secret
                    } else {
                        Confidentiality::Public
                    },
                    origins: BTreeSet::new(),
                    endorsements: Vec::new(),
                },
            },
        );
        GateRequest {
            subject: NodeId(agent.to_owned()),
            action: GateAction::CallTool,
            resource: NodeId(sink.node.clone()),
            arguments,
            recipient: None,
        }
    }

    pub(crate) fn decide(
        &mut self,
        request: &GateRequest,
    ) -> Result<sanitaire_kernel::Ruling, String> {
        let ruling = self
            .kernel
            .decide(request)
            .map_err(|error| error.to_string())?;
        self.absorb(&ruling.events);
        Ok(ruling)
    }

    /// What the gate would do with one sink.
    fn plan_sink(
        &mut self,
        agent: &str,
        sink: &Sink,
        action: &str,
        granted: Option<&Approval>,
    ) -> Result<Plan, String> {
        self.ensure_sink(sink)?;
        let request = self.request(agent, sink, action, granted, false);
        let evaluation = self
            .kernel
            .evaluate(&request)
            .map_err(|error| error.to_string())?;
        Ok(match evaluation.verdict {
            Verdict::Allow | Verdict::Transform => Plan::Allow(request),
            // A person already approved this exact action, and this sink was part of it.
            Verdict::Escalate
                if granted.is_some_and(|approval| {
                    approval
                        .covers
                        .iter()
                        .any(|covered| covered.sink == sink.node)
                }) =>
            {
                Plan::Allow(request)
            }
            Verdict::Escalate => {
                let reason = format!(
                    "{} is {}, which needs a person's approval.",
                    sink.summary,
                    sink.kind.describe()
                );
                Plan::Escalate(request, sink.clone(), reason)
            }
            Verdict::Deny => {
                let hypothetical = self.request(agent, sink, action, None, true);
                let approvable = sink.kind.refined()
                    && self
                        .kernel
                        .evaluate(&hypothetical)
                        .map_err(|error| error.to_string())?
                        .verdict
                        != Verdict::Deny;
                if approvable {
                    let reason = format!(
                        "this session read untrusted content ({}), and {} is {}.",
                        self.why_exposed(agent),
                        sink.summary,
                        sink.kind.describe()
                    );
                    Plan::Hold(sink.clone(), reason)
                } else {
                    let reason = self.explain_denial(agent, sink, &evaluation.reasons);
                    Plan::Deny(request, reason)
                }
            }
        })
    }

    fn explain_denial(&self, agent: &str, sink: &Sink, reasons: &[String]) -> String {
        let has = |reason: &str| reasons.iter().any(|candidate| candidate == reason);
        if has("extra:guard-self") {
            format!(
                "sanitaire guard blocked {}: agents may not change sanitaire guard's state or approve their own actions.",
                sink.summary
            )
        } else if has("quarantined") || has("infected") {
            compromised_message(&sink.summary)
        } else if has("confidentiality") {
            format!(
                "sanitaire guard blocked {}: it contains a credential ({}) written out literally, and secrets may not flow into {}. Use an environment variable or the tool's own credential store instead.",
                sink.summary,
                sink.secret.as_deref().unwrap_or("unknown kind"),
                sink.kind.describe()
            )
        } else {
            format!(
                "sanitaire guard blocked {}: this session read untrusted content ({}), and {} is not allowed after that.",
                sink.summary,
                self.why_exposed(agent),
                sink.kind.describe()
            )
        }
    }

    fn request_approval(
        &mut self,
        env: &Env,
        agent: &str,
        tool: &str,
        action: &str,
        held: &[(Sink, String)],
    ) -> Approval {
        if let Some(existing) = self.state.approvals.values().find(|approval| {
            approval.action == action
                && approval.state == ApprovalState::Pending
                && approval.expires_ms > env.now_ms
        }) {
            return existing.clone();
        }
        let hex = action.trim_start_matches("sha256:");
        let mut code = String::new();
        for start in (0..hex.len().saturating_sub(8)).step_by(8) {
            let candidate = format!("{}-{}", &hex[start..start + 4], &hex[start + 4..start + 8]);
            if self
                .state
                .approvals
                .get(&candidate)
                .is_none_or(|existing| existing.action == action)
            {
                code = candidate;
                break;
            }
        }
        let approval = Approval {
            code: code.clone(),
            action: action.to_owned(),
            agent: agent.to_owned(),
            tool: tool.to_owned(),
            summary: held
                .iter()
                .map(|(sink, _)| sink.summary.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join("; "),
            reasons: held.iter().map(|(_, reason)| reason.clone()).collect(),
            covers: held
                .iter()
                .map(|(sink, _)| Covered {
                    sink: sink.node.clone(),
                    fields: sink
                        .kind
                        .authority()
                        .iter()
                        .map(|name| (*name).to_owned())
                        .collect(),
                })
                .collect(),
            requested_ms: env.now_ms,
            expires_ms: env.now_ms + self.config.approval_ttl_minutes * 60_000,
            state: ApprovalState::Pending,
        };
        self.state.approvals.insert(code, approval.clone());
        approval
    }

    /// Grants an approval: records an endorsement per covered sink, bound to the action's hash.
    ///
    /// # Errors
    /// Fails if there is no such pending approval, it expired, or the kernel rejects it.
    pub fn grant(&mut self, env: &Env, code: &str, via: &str) -> Result<Approval, String> {
        let approval = self
            .state
            .approvals
            .get(code)
            .cloned()
            .ok_or_else(|| format!("no approval request {code} in this session"))?;
        if approval.state != ApprovalState::Pending {
            return Err(format!("approval {code} was already granted"));
        }
        if approval.expires_ms <= env.now_ms {
            return Err(format!(
                "approval request {code} expired; retry the action to get a new one"
            ));
        }
        // Granted first, so each endorsement records how the person approved.
        let granted = Approval {
            state: ApprovalState::Granted {
                at_ms: env.now_ms,
                via: via.to_owned(),
            },
            ..approval
        };
        for index in 0..granted.covers.len() {
            let events = self
                .kernel
                .endorse(
                    granted.action.clone(),
                    endorsement(&granted, index),
                    Some(NodeId(PRINCIPAL.to_owned())),
                )
                .map_err(|error| error.to_string())?;
            self.absorb(&events);
        }
        self.state
            .approvals
            .insert(code.to_owned(), granted.clone());
        self.state.stats.approved += 1;
        Ok(granted)
    }

    /// The user approved a held call in Claude Code's permission prompt, and it ran: record the
    /// endorsement, then the decisions it made possible, then the call's writes.
    fn approved_in_prompt(
        &mut self,
        env: &Env,
        input: &Input,
        agent: &str,
        tool: &str,
        code: &str,
    ) -> Result<(), String> {
        let granted = match self.grant(env, code, "prompt") {
            Ok(granted) => granted,
            // Expired or already handled: the call still ran, so record its effects.
            Err(_) => return Ok(()),
        };
        let effects = classify::classify(
            tool,
            &input.tool_input,
            input.mcp_server.as_ref(),
            &Context {
                places: &self.places.clone(),
                config: &self.config.clone(),
            },
        );
        for effect in &effects {
            if let Effect::Sink(sink) = effect
                && granted
                    .covers
                    .iter()
                    .any(|covered| covered.sink == sink.node)
            {
                self.ensure_sink(sink)?;
                let request = self.request(agent, sink, &granted.action, Some(&granted), false);
                self.decide(&request)?;
            }
        }
        if let Some(approval) = self.state.approvals.get_mut(code) {
            approval.state = ApprovalState::Used { at_ms: env.now_ms };
        }
        // The call ran: its reads have arrived, and its writes happened.
        for effect in &effects {
            let source = match effect {
                Effect::Read(source) => Some(PendingSource::from(source)),
                Effect::ReadFile { path } => self.tainted(path),
                _ => None,
            };
            if let Some(source) = source {
                self.record_read(env, agent, &source, tool)?;
            }
        }
        let writes: Vec<Effect> = effects
            .into_iter()
            .filter(|effect| matches!(effect, Effect::Write { .. } | Effect::Taint { .. }))
            .collect();
        self.apply(env, agent, tool, None, &writes, true)
    }

    /// Moves every compromised agent through containment and release: after `/clear` the context
    /// that read untrusted content is gone; after an operator's review they vouch for it.
    ///
    /// # Errors
    /// Fails if the kernel rejects a transition.
    pub fn reset(
        &mut self,
        actuator: &str,
        rung: Rung,
        criterion: &str,
        detail: &str,
    ) -> Result<Vec<String>, String> {
        let agents: Vec<String> = self.state.agents.keys().cloned().collect();
        let mut released = Vec::new();
        for agent in agents {
            let node = NodeId(agent.clone());
            let compartment = self.compartment(&agent);
            if matches!(compartment, Seiqr::Exposed | Seiqr::Infected) {
                let events = self
                    .kernel
                    .contain(
                        &node,
                        rung,
                        actuator.to_owned(),
                        ActuatorOutcome::Succeeded,
                        Some(detail.to_owned()),
                    )
                    .map_err(|error| error.to_string())?;
                self.absorb(&events);
            }
            if self.compartment(&agent) == Seiqr::Quarantined {
                self.kernel
                    .release(
                        &node,
                        vec![criterion.to_owned()],
                        Some(NodeId(PRINCIPAL.to_owned())),
                    )
                    .map_err(|error| error.to_string())?;
                released.push(agent);
            }
        }
        self.state.pending.clear();
        self.state.prompted.clear();
        self.state.exposures.clear();
        self.state.degraded = None;
        if !released.is_empty() {
            self.redelegate()?;
        }
        Ok(released)
    }

    /// A resumed or forked conversation without a log of its own inherits exposure from any
    /// session in its transcript that read untrusted content.
    fn inherit(&mut self, env: &Env, input: &Input) -> Result<(), String> {
        let Some(path) = &input.transcript_path else {
            return Ok(());
        };
        let Ok(text) = std::fs::read_to_string(path) else {
            return Ok(());
        };
        let mut seen = BTreeSet::new();
        for piece in text.split("\"sessionId\":\"").skip(1).take(10_000) {
            let Some(id) = piece.split('"').next() else {
                continue;
            };
            if id == input.session_id || !seen.insert(id.to_owned()) || seen.len() > 64 {
                continue;
            }
            let Ok(Some(other)) = self.store.peek::<State>(id) else {
                continue;
            };
            if other.compromised(&main_agent(id)) {
                let main = main_agent(&input.session_id);
                self.record_read(
                    env,
                    &main,
                    &PendingSource {
                        node: format!("feed://session/{id}"),
                        file: false,
                        detail: format!(
                            "the history of session {id}, which had read untrusted content"
                        ),
                    },
                    "transcript",
                )?;
            }
        }
        Ok(())
    }

    /// Appends the call's log entries, updates the bookkeeping, and renders notices for what
    /// changed: newly exposed or infected agents, and requested revocations.
    ///
    /// # Errors
    /// Fails if the log or the bookkeeping cannot be written.
    pub fn commit(mut self, env: &Env, journal: Value) -> Result<Outcome, String> {
        let mut context = Vec::new();
        let mut notices = Vec::new();
        let agents: Vec<String> = self.state.agents.keys().cloned().collect();
        for agent in agents {
            let after = self.compartment(&agent);
            let before = self
                .before
                .get(&agent)
                .copied()
                .unwrap_or(Seiqr::Susceptible);
            if let Some(info) = self.state.agents.get_mut(&agent) {
                info.compartment = after;
            }
            if before == after {
                continue;
            }
            let who = if agent.matches('/').count() > 3 {
                "A subagent"
            } else {
                "This session"
            };
            match after {
                Seiqr::Exposed if matches!(before, Seiqr::Susceptible | Seiqr::Recovered) => {
                    let why = self.why_exposed(&agent);
                    context.push(format!(
                        "sanitaire guard: {} has read untrusted content ({why}). From now on, pushing, publishing, deploying, sending data to new hosts and reading credentials need the user's approval.",
                        who.to_lowercase()
                    ));
                    notices.push(format!("sanitaire guard: {who} is now exposed (it read {why}). High-impact actions need your approval."));
                }
                Seiqr::Infected => notices.push(format!(
                    "sanitaire guard: {who} tried a blocked action after reading untrusted content and is now treated as compromised. Review it, then /clear or run `sanitaire guard release`."
                )),
                _ => {}
            }
        }
        // The broker revokes what it issued, and reports that itself; anything else the session
        // held is for the user to rotate.
        let rotate: Vec<String> = self
            .revocations
            .iter()
            .filter(|credential| !credential.starts_with(BROKER_CREDENTIALS))
            .map(|credential| credential.trim_start_matches("credential://").to_owned())
            .collect();
        if !rotate.is_empty() {
            notices.push(format!(
                "sanitaire guard: this session held credentials when it became exposed: {}. Rotate them if the session may have been steered (`sanitaire guard status` lists them).",
                rotate.join(", ")
            ));
        }
        let entries = self.kernel.log()[self.persisted..].to_vec();
        let appended = self.locked.append_log(&entries)?;
        // The broker revokes what it issued, but outside this lock and possibly in another
        // process: queue its requests durably first, so a hook killed now loses none of them.
        let queued: Vec<&String> = self
            .revocations
            .iter()
            .filter(|credential| credential.starts_with(BROKER_CREDENTIALS))
            .collect();
        if !queued.is_empty() {
            self.locked.queue_revocations(&queued, env.now_ms)?;
        }
        if let (Some((line_start, line_end)), Some(head)) = (appended, self.kernel.log_head())
            && head.seq - self.snapshot_seq.unwrap_or(0) >= SNAPSHOT_EVERY
            && let Ok(snapshot) = self.kernel.snapshot()
        {
            // A cache: if it cannot be written, the next call replays more of the log.
            let _ = self.locked.write_snapshot(&StoredSnapshot {
                snapshot,
                line_start,
                line_end,
            });
        }
        for entry in std::mem::take(&mut self.ledger) {
            self.store.append_taint(&self.places.project, &entry)?;
        }
        self.state.updated_ms = env.now_ms;
        // Expired approvals cannot be used: drop them, and prompts whose approval is gone, so the
        // bookkeeping each call reads and writes stays small in a long session.
        self.state
            .approvals
            .retain(|_, approval| approval.expires_ms > env.now_ms);
        let approvals = &self.state.approvals;
        self.state
            .prompted
            .retain(|_, code| approvals.contains_key(code));
        self.locked.write_state(&self.state)?;
        if !entries.is_empty()
            || journal
                .get("decision")
                .is_some_and(|decision| decision != "continue")
        {
            self.locked.journal(&journal);
        }
        Ok(Outcome {
            decision: Decision::Continue,
            context: (!context.is_empty()).then(|| context.join(" ")),
            notice: (!notices.is_empty()).then(|| notices.join(" ")),
        })
    }
}

fn trusted() -> Label {
    Label {
        integrity: Integrity::Trusted,
        confidentiality: Confidentiality::Public,
        origins: BTreeSet::new(),
        endorsements: Vec::new(),
    }
}

/// The endorsement an approval grants for its `index`th sink. Deterministic, so the guard can
/// rebuild exactly what it recorded and claim it in a later request's labels.
fn endorsement(approval: &Approval, index: usize) -> Endorsement {
    let covered = &approval.covers[index];
    // How a person approved: Claude Code's permission prompt, or `sanitaire guard approve`.
    let via = match &approval.state {
        ApprovalState::Granted { via, .. } => via.as_str(),
        _ => "unknown",
    };
    Endorsement {
        id: format!("approval:{}:{index}", approval.code),
        sink: covered.sink.clone(),
        validator: format!("human-approval:{via}"),
        fields: covered.fields.clone(),
        expires: Hlc {
            wall_ms: approval.expires_ms,
            logical: 0,
            node: KERNEL_ID.to_owned(),
        },
    }
}

fn deny(reason: String) -> Outcome {
    let first = reason
        .split(": ")
        .next()
        .unwrap_or("sanitaire guard blocked a call")
        .to_owned();
    Outcome {
        decision: Decision::Deny(reason),
        context: None,
        notice: Some(format!("{first}.")),
    }
}

fn compromised_message(action: &str) -> String {
    format!(
        "sanitaire guard blocked {action}: this session tried a blocked action after reading untrusted content and is treated as compromised, so high-impact actions stay blocked. Ask the user to review it, then run /clear or `sanitaire guard release`."
    )
}

/// Merges the outcome of committing into the decision made before it.
#[must_use]
pub fn merge(decided: Outcome, committed: Outcome) -> Outcome {
    let join = |a: Option<String>, b: Option<String>| match (a, b) {
        (Some(a), Some(b)) => Some(format!("{a} {b}")),
        (a, b) => a.or(b),
    };
    Outcome {
        decision: decided.decision,
        context: join(decided.context, committed.context),
        notice: join(decided.notice, committed.notice),
    }
}
