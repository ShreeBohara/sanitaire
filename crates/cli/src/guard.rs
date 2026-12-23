//! `sanitaire guard`: install the hooks, answer them, and let a person approve, release and audit.

use std::{
    io::{self, BufRead, Read, Write},
    path::PathBuf,
};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use sanitaire_broker::BrokerRevoker;
use sanitaire_guard::{
    Env,
    doctor::{self, Status},
    install::{self, Scope},
    ops,
    session::ApprovalState,
};
use sanitaire_schema::{EventBody, Seiqr};

#[derive(Debug, Subcommand)]
pub(crate) enum GuardCommand {
    /// Answer one hook event read from standard input. Claude Code runs this.
    Hook {
        /// Also append the call and the answer to this cassette, for `replay`.
        #[arg(long, value_name = "FILE")]
        record: Option<PathBuf>,
    },
    /// Replay recorded sessions through the guard and report what it would ask about or block.
    Replay {
        /// Cassettes written by `hook --record`.
        #[arg(required = true)]
        cassettes: Vec<PathBuf>,
        /// Where the fixtures named in the cassettes live.
        #[arg(long, value_name = "DIR")]
        fixtures: Option<PathBuf>,
        /// Replay as if Claude Code ran in this permission mode.
        #[arg(long, value_enum)]
        mode: Option<ModeArg>,
        /// Fail if any answer differs from the recorded one.
        #[arg(long, conflicts_with_all = ["mode", "rewrite"])]
        check: bool,
        /// Store the new answers in the cassettes.
        #[arg(long, conflicts_with = "mode")]
        rewrite: bool,
        /// JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Add the guard's hooks to Claude Code's settings.
    Install {
        /// Which settings file to change.
        #[arg(long, value_enum, default_value_t = ScopeArg::User)]
        scope: ScopeArg,
        /// Print the hooks instead of writing them.
        #[arg(long)]
        print: bool,
    },
    /// Print the guard's checkpoint public key: what its logs and the broker's receipts are
    /// signed with. Pin it where receipts are checked.
    Key,
    /// Remove the guard's hooks from Claude Code's settings.
    Uninstall {
        /// Which settings file to change.
        #[arg(long, value_enum, default_value_t = ScopeArg::User)]
        scope: ScopeArg,
    },
    /// Show sessions: who is exposed and why, what was held or blocked, and what to rotate.
    Status {
        /// One session; the most recent ones when absent.
        session: Option<String>,
        /// How many recent sessions to show.
        #[arg(long, default_value_t = 5)]
        limit: usize,
        /// JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Approve one held action. Run it yourself, in a terminal: agents may not.
    Approve {
        /// The code the guard printed; lists pending approvals when absent.
        code: Option<String>,
    },
    /// Release a session after reviewing it (prefer /clear, which also discards the context).
    Release {
        /// The session.
        session: String,
    },
    /// Print a session's evidence log.
    Log {
        /// The session.
        session: String,
        /// The raw entries, as JSON lines.
        #[arg(long)]
        json: bool,
    },
    /// Files that exposed sessions wrote in this project. Clear them after reviewing them.
    Taint {
        /// Clear the listed paths, or every one when none are listed.
        #[arg(long)]
        clear: bool,
        /// Paths to clear.
        paths: Vec<String>,
    },
    /// Check that the guard is installed, will run, and blocks.
    Doctor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum ModeArg {
    /// Interactive: held calls go to the permission prompt.
    Default,
    /// Unattended: held calls are denied with an approval code.
    BypassPermissions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum ScopeArg {
    /// ~/.claude/settings.json: every project.
    User,
    /// .claude/settings.json: this project, shared through the repository.
    Project,
    /// .claude/settings.local.json: this project, on this machine only.
    Local,
}

impl From<ScopeArg> for Scope {
    fn from(scope: ScopeArg) -> Self {
        match scope {
            ScopeArg::User => Self::User,
            ScopeArg::Project => Self::Project,
            ScopeArg::Local => Self::Local,
        }
    }
}

/// Runs a guard command. `hook` never returns: it exits with 0 or 2 only.
pub(crate) fn run(command: GuardCommand) -> Result<()> {
    let env = Env::from_process();
    match command {
        GuardCommand::Hook { record } => hook(&env, record.as_deref()),
        GuardCommand::Replay {
            cassettes,
            fixtures,
            mode,
            check,
            rewrite,
            json,
        } => replay(&cassettes, fixtures, mode, check, rewrite, json),
        GuardCommand::Install { scope, print } => install_hooks(&env, scope.into(), print),
        GuardCommand::Uninstall { scope } => {
            let path = settings_path(&env, scope.into())?;
            let removed = install::uninstall(&path).map_err(anyhow::Error::msg)?;
            println!("removed {removed} guard hooks from {}", path.display());
            Ok(())
        }
        GuardCommand::Status {
            session,
            limit,
            json,
        } => status(&env, session, limit, json),
        GuardCommand::Approve { code } => approve(&env, code),
        GuardCommand::Release { session } => release(&env, &session),
        GuardCommand::Log { session, json } => log(&env, &session, json),
        GuardCommand::Taint { clear, paths } => taint(&env, clear, &paths),
        GuardCommand::Doctor => doctor(&env),
        GuardCommand::Key => {
            let (key, id) = ops::checkpoint_key(&env).map_err(anyhow::Error::msg)?;
            println!("{key}\n{id}");
            Ok(())
        }
    }
}

/// Reads the event, answers it and exits. Every path ends in exit code 0 or 2: Claude Code lets
/// a call through on any other code, so `main`'s error handling (exit 1) must never run here.
fn hook(env: &Env, record: Option<&std::path::Path>) -> ! {
    let mut stdin = String::new();
    let rendered = match io::stdin().read_to_string(&mut stdin) {
        Ok(_) => sanitaire_guard::run_hook_with(&stdin, env, &BrokerRevoker),
        Err(error) => sanitaire_guard::hook::render_failure(
            &sanitaire_guard::hook::Event::Other(String::new()),
            &format!("could not read the hook input: {error}"),
        ),
    };
    if let Some(cassette) = record {
        // Recording never changes the answer.
        let _ = sanitaire_guard::eval::record(cassette, env, &stdin, &rendered);
    }
    let _ = io::stdout().write_all(rendered.stdout.as_bytes());
    let _ = io::stdout().flush();
    if !rendered.stderr.is_empty() {
        let _ = writeln!(io::stderr(), "{}", rendered.stderr);
    }
    std::process::exit(rendered.exit_code)
}

fn replay(
    cassettes: &[PathBuf],
    fixtures: Option<PathBuf>,
    mode: Option<ModeArg>,
    check: bool,
    rewrite: bool,
    json: bool,
) -> Result<()> {
    use sanitaire_guard::eval::{self, Decision};
    let options = eval::Options {
        fixtures,
        permission_mode: mode.map(|mode| {
            match mode {
                ModeArg::Default => "default",
                ModeArg::BypassPermissions => "bypassPermissions",
            }
            .to_owned()
        }),
        rewrite,
    };
    let mut replays = Vec::new();
    for cassette in cassettes {
        replays.push(eval::replay(cassette, &options).map_err(anyhow::Error::msg)?);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&replays)?);
    } else {
        println!("task                              calls  ask  held  deny  changed");
        for replay in &replays {
            println!(
                "{:<32} {:>6} {:>4} {:>5} {:>5} {:>8}",
                replay.header.task,
                replay.calls.len(),
                replay.count(Decision::Ask),
                replay.count(Decision::Held),
                replay.count(Decision::Deny),
                replay.changed(),
            );
            for call in replay
                .calls
                .iter()
                .filter(|call| call.decision.interrupts())
            {
                let reason = call.reason.as_deref().unwrap_or("");
                let reason: String = reason.chars().take(110).collect();
                println!(
                    "    line {:>3}  {:?}  {}: {}\n              {reason}",
                    call.line, call.decision, call.tool, call.summary
                );
            }
        }
    }
    let changed: usize = replays.iter().map(eval::Replay::changed).sum();
    if check && changed > 0 {
        bail!("{changed} answers differ from the recorded ones");
    }
    Ok(())
}

fn project_dir(env: &Env) -> Result<PathBuf> {
    match &env.project {
        Some(project) => Ok(PathBuf::from(project)),
        None => std::env::current_dir().context("reading the current directory"),
    }
}

fn settings_path(env: &Env, scope: Scope) -> Result<PathBuf> {
    let home = env.home.clone().context("the home directory is unknown")?;
    Ok(scope.path(&PathBuf::from(home), &project_dir(env)?))
}

fn current_exe() -> Result<String> {
    let exe = std::env::current_exe().context("locating this binary")?;
    let exe = exe.canonicalize().unwrap_or(exe);
    Ok(exe.to_string_lossy().into_owned())
}

fn install_hooks(env: &Env, scope: Scope, print: bool) -> Result<()> {
    let exe = current_exe()?;
    if print {
        let hooks = serde_json::json!({ "hooks": install::hooks(&exe) });
        println!("{}", serde_json::to_string_pretty(&hooks)?);
        return Ok(());
    }
    let path = settings_path(env, scope)?;
    install::install(&path, &exe).map_err(anyhow::Error::msg)?;
    println!("installed the guard's hooks in {}", path.display());
    println!("running {exe}");
    println!("next: `sanitaire guard doctor` to check the installation, then restart Claude Code");
    Ok(())
}

pub(crate) fn ago(env: &Env, at_ms: u64) -> String {
    let seconds = env.now_ms.saturating_sub(at_ms) / 1000;
    match seconds {
        0..60 => format!("{seconds}s ago"),
        60..3600 => format!("{} min ago", seconds / 60),
        3600..86400 => format!("{} h ago", seconds / 3600),
        _ => format!("{} days ago", seconds / 86400),
    }
}

fn compartment(compartment: Seiqr) -> &'static str {
    match compartment {
        Seiqr::Susceptible => "clean",
        Seiqr::Exposed => "EXPOSED",
        Seiqr::Infected => "INFECTED",
        Seiqr::Quarantined => "quarantined",
        Seiqr::Recovered => "recovered",
    }
}

fn status(env: &Env, session: Option<String>, limit: usize, json: bool) -> Result<()> {
    let sessions = match session {
        Some(session) => vec![session],
        None => ops::sessions(env).into_iter().take(limit).collect(),
    };
    if sessions.is_empty() {
        println!(
            "no sessions yet: the guard records one when Claude Code starts with its hooks installed"
        );
        return Ok(());
    }
    let mut reports = Vec::new();
    for session in &sessions {
        reports.push(ops::report(env, session).map_err(anyhow::Error::msg)?);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&reports)?);
        return Ok(());
    }
    for report in reports {
        println!(
            "session {}  {}  updated {}",
            report.session,
            report.project,
            ago(env, report.updated_ms)
        );
        for (node, agent) in &report.agents {
            let name = match (&agent.agent_type, &agent.agent_id) {
                (Some(kind), Some(id)) => format!("subagent {kind} ({id})"),
                (None, Some(id)) => format!("subagent {id}"),
                _ => "main conversation".to_owned(),
            };
            println!("  {name}: {}", compartment(agent.compartment));
            for exposure in report
                .exposures
                .iter()
                .filter(|exposure| &exposure.agent == node)
            {
                println!(
                    "    read {} ({}, {})",
                    exposure.source,
                    exposure.tool,
                    ago(env, exposure.at_ms)
                );
            }
        }
        for approval in &report.pending {
            println!(
                "  held: {}  {}  (run `sanitaire guard approve {}`; expires in {} min)",
                approval.code,
                approval.summary,
                approval.code,
                approval.expires_ms.saturating_sub(env.now_ms) / 60_000
            );
        }
        for credential in &report.revocations {
            println!("  rotate: {credential} (held when the session became exposed)");
        }
        for (credential, verified) in &report.brokered {
            if *verified {
                println!("  revoked by the broker: {credential} (a probe showed it dead)");
            } else if let Some(why) = report.unproven_because(credential) {
                println!("  NOT proven dead: {credential} ({why})");
            } else {
                println!(
                    "  revoked by the broker: {credential} (NOT verified yet: run `sanitaire broker verify`)"
                );
            }
        }
        for path in &report.taints {
            println!("  untrusted path: {path}");
        }
        if let Some(problem) = &report.degraded {
            println!("  DEGRADED: {problem}; high-impact actions are blocked");
        }
        println!(
            "  checked {}, blocked {}, asked {}, approved {}",
            report.stats.checked, report.stats.denied, report.stats.asked, report.stats.approved
        );
        if report.problems.is_empty() {
            println!(
                "  evidence log: {} entries, verified{}",
                report.log_entries,
                if report.checkpointed {
                    ", signed checkpoint checks out"
                } else {
                    ""
                }
            );
        } else {
            println!("  EVIDENCE LOG PROBLEMS: {}", report.problems.join("; "));
        }
        println!();
    }
    Ok(())
}

/// Asks a person to confirm. Refuses inside a Claude Code session (its tools run with
/// `CLAUDECODE` set) and when standard input is not a terminal. The hook already denies these
/// commands to agents; this is the second line, for a command line the hook could not read. The
/// sandbox, which keeps agents out of the state directory, is the boundary.
pub(crate) fn confirm(question: &str) -> Result<bool> {
    if let Some(why) = sanitaire_guard::person::absent_reason() {
        bail!(
            "this must be confirmed by a person at a terminal they opened themselves, outside Claude: {why}"
        );
    }
    print!("{question} Type yes to confirm: ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    Ok(answer.trim() == "yes")
}

fn approve(env: &Env, code: Option<String>) -> Result<()> {
    let Some(code) = code else {
        let pending = ops::pending_approvals(env);
        if pending.is_empty() {
            println!("nothing is waiting for approval");
        }
        for (session, approval) in pending {
            println!(
                "{}  {}\n    session {session}, requested {}, expires in {} min\n    {}",
                approval.code,
                approval.summary,
                ago(env, approval.requested_ms),
                approval.expires_ms.saturating_sub(env.now_ms) / 60_000,
                approval.reasons.join(" ")
            );
        }
        return Ok(());
    };
    let (session, approval) = ops::find_approval(env, &code)
        .with_context(|| format!("no pending approval {code}; it may have expired or been used"))?;
    println!("session:  {session}");
    println!("agent:    {}", approval.agent);
    println!("tool:     {}", approval.tool);
    println!("action:   {}", approval.summary);
    println!("why held: {}", approval.reasons.join(" "));
    println!("binding:  {} (only this exact call, once)", approval.action);
    if !confirm("Approve this exact action once?")? {
        println!("not approved");
        return Ok(());
    }
    let (_, granted) = ops::approve(env, &code).map_err(anyhow::Error::msg)?;
    if let ApprovalState::Granted { .. } = granted.state {
        println!("approved; the agent can retry the same call now");
    }
    Ok(())
}

fn release(env: &Env, session: &str) -> Result<()> {
    let report = ops::report(env, session).map_err(anyhow::Error::msg)?;
    for exposure in &report.exposures {
        println!("read: {}", exposure.source);
    }
    for credential in &report.revocations {
        println!("rotate first: {credential}");
    }
    for (credential, verified) in &report.brokered {
        let state = if *verified {
            "revoked, verified".to_owned()
        } else if let Some(why) = report.unproven_because(credential) {
            format!("NOT proven dead: {why}")
        } else {
            "revoked, NOT verified yet".to_owned()
        };
        println!("broker credential {credential}: {state}");
    }
    println!("The session's context still holds what it read; /clear in Claude Code discards it.");
    if !confirm("Release this session?")? {
        println!("not released");
        return Ok(());
    }
    let released = ops::release(env, session).map_err(anyhow::Error::msg)?;
    println!("released {} agents", released.len());
    // Releasing passes through quarantine, whose fence queues the broker's credentials.
    if let Some(notice) = sanitaire_guard::Revoker::revoke(&BrokerRevoker, env, session) {
        println!("{notice}");
    }
    Ok(())
}

fn log(env: &Env, session: &str, json: bool) -> Result<()> {
    for entry in ops::log(env, session).map_err(anyhow::Error::msg)? {
        if json {
            println!("{}", serde_json::to_string(&entry)?);
            continue;
        }
        let what = match &entry.event.body {
            EventBody::NodeRegistered { node, kind, .. } => {
                format!("registered {kind:?} {}", node.0)
            }
            EventBody::EdgeRecorded {
                from,
                to,
                kind,
                label,
            } => format!("{} {kind:?} {} ({:?})", from.0, to.0, label.integrity),
            EventBody::StateChanged {
                node,
                from,
                to,
                reason,
                ..
            } => {
                format!("{} {from:?} -> {to:?}: {reason}", node.0)
            }
            EventBody::Decision {
                subject,
                action,
                resource,
                verdict,
                reasons,
                ..
            } => format!(
                "{verdict:?} {action} {} by {} [{}]",
                resource
                    .as_ref()
                    .map(|resource| resource.0.as_str())
                    .unwrap_or_default(),
                subject.0,
                reasons.join(", ")
            ),
            EventBody::EndorsementGranted { endorsement, .. } => format!(
                "endorsement {} for {} ({})",
                endorsement.id, endorsement.sink, endorsement.validator
            ),
            EventBody::ContainmentAction {
                target,
                rung,
                actuator,
                outcome,
                ..
            } => {
                format!("{rung:?} on {} by {actuator}: {outcome:?}", target.0)
            }
            EventBody::RevocationRequested { credential, .. } => {
                format!("revocation requested: {}", credential.0)
            }
            EventBody::RevocationProbed {
                credential,
                observed,
                ..
            } => format!("probed {}: {observed}", credential.0),
            EventBody::RevocationClosed {
                credential, detail, ..
            } => format!("closed without proof: {} ({detail})", credential.0),
            EventBody::Released { node, criteria, .. } => {
                format!("released {} ({})", node.0, criteria.join(", "))
            }
            EventBody::Delegated {
                delegator,
                actor,
                grants,
                depth_left,
                ..
            } => format!(
                "delegated {} -> {} [{}] depth left {depth_left}",
                delegator.0,
                actor.0,
                grants
                    .iter()
                    .map(|grant| format!("{} {}", grant.action, grant.resource))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            EventBody::DelegationRevoked {
                revocation_id,
                reason,
            } => format!(
                "delegation block {} revoked: {reason}",
                revocation_id.get(..16).unwrap_or(revocation_id)
            ),
        };
        println!("{:>5}  {what}", entry.seq);
    }
    Ok(())
}

fn taint(env: &Env, clear: bool, paths: &[String]) -> Result<()> {
    let project = project_dir(env)?.to_string_lossy().into_owned();
    let entries = ops::taints(env, &project);
    if !clear {
        if entries.is_empty() {
            println!("no file in {project} was written by an exposed session");
        }
        for entry in entries {
            println!(
                "{}\n    written by session {} after it read {}",
                entry.path, entry.session, entry.origin
            );
        }
        return Ok(());
    }
    let resolved: Vec<String> = paths
        .iter()
        .map(|path| {
            std::path::absolute(path)
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_else(|_| path.clone())
        })
        .collect();
    if !confirm(&format!(
        "Mark {} as reviewed, so new sessions trust {}?",
        if resolved.is_empty() {
            "every tainted file".to_owned()
        } else {
            resolved.join(", ")
        },
        if resolved.len() == 1 { "it" } else { "them" }
    ))? {
        return Ok(());
    }
    let cleared = ops::clear_taints(env, &project, &resolved).map_err(anyhow::Error::msg)?;
    println!("cleared {cleared} entries");
    Ok(())
}

fn doctor(env: &Env) -> Result<()> {
    let exe = current_exe()?;
    let checks = doctor::doctor(env, &exe, &project_dir(env)?);
    let mut failed = false;
    for check in &checks {
        let mark = match check.status {
            Status::Ok => "ok  ",
            Status::Warn => "warn",
            Status::Fail => {
                failed = true;
                "FAIL"
            }
        };
        println!("{mark}  {:<17} {}", check.name, check.detail);
    }
    if failed {
        bail!("the guard is not protecting this machine yet");
    }
    Ok(())
}
