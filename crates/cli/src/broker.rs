//! `sanitaire broker`: issue credentials through the gate, revoke them with proof, and check
//! receipts offline.

use std::{borrow::Cow, fmt::Write as _, path::PathBuf, time::Duration};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use sanitaire_broker::{Broker, CONFIG_FILE, IssueRequest, receipt};
use sanitaire_guard::{Env, engine::now_ms};
use sanitaire_scan::text::escape;

use crate::guard::ago;

#[derive(Debug, Subcommand)]
pub(crate) enum BrokerCommand {
    /// List the credentials the broker issued: who holds each, and whether its revocation is
    /// verified.
    Status {
        /// Only this session's.
        #[arg(long)]
        session: Option<String>,
        /// JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Issue a credential to an agent of a guard session, if its gate allows, and print the
    /// secret on standard output. Only a person can run this.
    Issue {
        /// The credential's name in broker.toml.
        credential: String,
        /// The holder's Claude Code session.
        #[arg(long)]
        session: String,
        /// The holder's agent node; the session's main agent by default.
        #[arg(long)]
        agent: Option<String>,
        /// Derive it from this grant, which its holder then mints for the new holder.
        #[arg(long, value_name = "GRANT")]
        from: Option<String>,
    },
    /// Exchange a delegation token for a credential (OAuth 2.0 Token Exchange, RFC 8693). Reads
    /// the form-encoded request from standard input and prints the JSON response; exits 1 with
    /// RFC 8693's error response if the exchange is refused. Only a person can run this.
    Exchange {
        /// The Claude Code session of the token's current actor.
        #[arg(long)]
        session: String,
    },
    /// Revoke grants and everything derived from them, parents first, and probe each until it is
    /// shown dead. Exits 0 only if every revocation in their sessions' logs was proven dead. Only
    /// a person can run this.
    Revoke {
        /// Grant identifiers (`g-…`).
        #[arg(required = true)]
        grants: Vec<String>,
    },
    /// Retry revocations not yet verified. For one session, exits 0 only if every revocation in
    /// its log was proven dead, whoever did the work. For all, exits 0 only if none is still open.
    Verify {
        /// Only this session.
        #[arg(long)]
        session: Option<String>,
        /// How long to keep probing, in seconds.
        #[arg(long, default_value_t = 30)]
        budget: u64,
    },
    /// Revocation receipts.
    #[command(subcommand)]
    Receipt(ReceiptCommand),
    /// Check broker.toml and that the broker's own token or key works with each backend.
    Doctor,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ReceiptCommand {
    /// Check a receipt offline: the hash chain and signature, the closure, the order, the cause,
    /// and that every credential of its incident was proven dead. Exits 1 unless it is valid and
    /// complete.
    Verify {
        /// The receipt.
        file: PathBuf,
        /// The guard's checkpoint public key, in hex, as `sanitaire guard key` prints it on the
        /// machine that wrote the receipt.
        #[arg(long, required = true)]
        key: String,
        /// JSON output.
        #[arg(long)]
        json: bool,
    },
}

pub(crate) fn run(command: BrokerCommand) -> Result<()> {
    let env = Env::from_process();
    match command {
        BrokerCommand::Status { session, json } => status(&env, session.as_deref(), json),
        BrokerCommand::Issue {
            credential,
            session,
            agent,
            from,
        } => issue(&env, credential, session, agent, from),
        BrokerCommand::Exchange { session } => exchange(&env, &session),
        BrokerCommand::Revoke { grants } => revoke(&env, &grants),
        BrokerCommand::Verify { session, budget } => verify(&env, session.as_deref(), budget),
        BrokerCommand::Receipt(ReceiptCommand::Verify { file, key, json }) => {
            verify_receipt(&file, &key, json)
        }
        BrokerCommand::Doctor => doctor(&env),
    }
}

fn open(env: &Env) -> Result<Broker> {
    Broker::open(env)
        .map_err(anyhow::Error::msg)?
        .with_context(|| {
            format!(
                "no {} in {}: see docs/authority.md to configure the broker",
                CONFIG_FILE,
                env.state.display()
            )
        })
}

fn require_person(action: &str) -> Result<()> {
    if let Some(why) = sanitaire_guard::person::absent_reason() {
        bail!(
            "{action} must be done by a person at a terminal they opened themselves, outside Claude: {why}"
        );
    }
    Ok(())
}

/// Prints a line that may quote a backend, a log or someone else's receipt, with characters that
/// could move the cursor or reorder text escaped.
macro_rules! say {
    ($($part:tt)*) => {
        println!("{}", escape(&format!($($part)*)))
    };
}

fn status(env: &Env, session: Option<&str>, json: bool) -> Result<()> {
    let broker = open(env)?;
    let (grants, unreadable) = broker.store().read_grants();
    for file in &unreadable {
        eprintln!("cannot be read: {}", escape(file));
    }
    let grants: Vec<_> = grants
        .into_iter()
        .filter(|grant| session.is_none_or(|session| grant.session == session))
        .collect();
    if json {
        // Never the sealed secret, even encrypted.
        let mut values = serde_json::to_value(&grants)?;
        for value in values.as_array_mut().into_iter().flatten() {
            if let Some(object) = value.as_object_mut() {
                object.remove("sealed");
            }
        }
        print_json(&serde_json::to_string_pretty(&values)?)?;
        return listed_all(&unreadable);
    }
    if grants.is_empty() {
        // Not that it issued none: a record can be lost, or be one of those named above.
        let whose = session.map_or_else(String::new, |session| format!(" for session {session}"));
        say!("the broker has no readable record of a credential{whose}");
    }
    for grant in &grants {
        say!(
            "{}  {}  {}  issued {}",
            grant.id,
            grant.credential,
            grant.status(env.now_ms),
            ago(env, grant.issued_ms)
        );
        let holds = if grant.failed.is_some() {
            "minted for"
        } else {
            "held by"
        };
        say!("    {holds} {} (session {})", grant.holder, grant.session);
        if let Some(parent) = &grant.parent {
            say!("    derived from {parent}");
        }
        if let Some(why) = &grant.failed {
            say!("    never handed out: {why}");
        }
        if grant.verified() {
            println!("    a probe showed it dead{}", after(grant.zombie_ms()));
        } else if let Some(probe) = grant
            .revocation
            .as_ref()
            .and_then(|revocation| revocation.probes.last())
        {
            say!("    last probe: {} -> {}", probe.probe, probe.observed);
        }
        if let Some(error) = grant
            .revocation
            .as_ref()
            .and_then(|revocation| revocation.error.as_ref())
        {
            say!("    last error: {error}");
        }
    }
    listed_all(&unreadable)
}

/// Fails if a list of grants leaves some out.
fn listed_all(unreadable: &[String]) -> Result<()> {
    if !unreadable.is_empty() {
        bail!(
            "{} record(s) of credentials cannot be read",
            unreadable.len()
        );
    }
    Ok(())
}

fn issue(
    env: &Env,
    credential: String,
    session: String,
    agent: Option<String>,
    from: Option<String>,
) -> Result<()> {
    require_person("issuing a credential")?;
    let broker = open(env)?;
    let issued = broker
        .issue(&IssueRequest {
            credential,
            session,
            holder: agent,
            parent: from,
            delegation: None,
        })
        // It may quote the server.
        .map_err(|error| anyhow::Error::msg(escape(&error).into_owned()))?;
    eprintln!(
        "issued {} to {} (expires {}); revoked with proof if the session is exposed",
        issued.grant.id,
        issued.grant.holder,
        if issued.grant.expires_ms == u64::MAX {
            "never".to_owned()
        } else {
            format!(
                "in {} min",
                issued.grant.expires_ms.saturating_sub(env.now_ms) / 60_000
            )
        }
    );
    println!("{}", issued.secret.as_str());
    Ok(())
}

fn exchange(env: &Env, session: &str) -> Result<()> {
    require_person("exchanging a token for a credential")?;
    let broker = open(env)?;
    let mut body = String::new();
    let limit = u64::try_from(sanitaire_broker::exchange::MAX_REQUEST_BYTES + 1)?;
    std::io::Read::read_to_string(&mut std::io::Read::take(std::io::stdin(), limit), &mut body)
        .context("reading the request from standard input")?;
    let outcome = sanitaire_broker::exchange::ExchangeRequest::from_form(&body)
        .and_then(|request| broker.exchange(session, &request));
    match outcome {
        Ok(response) => {
            println!("{}", serde_json::to_string(&response)?);
            Ok(())
        }
        Err(error) => {
            println!("{}", serde_json::to_string(&error)?);
            bail!("the exchange was refused: {}", escape(&error.to_string()));
        }
    }
}

/// Prints pretty JSON in which the characters [`say!`] escapes are escaped too. JSON allows most of them
/// raw in a string. The value is the same to whoever parses it.
fn print_json(json: &str) -> Result<()> {
    let mut out = String::new();
    for c in json.chars() {
        // A line end here is the layout's: one in a string is escaped already.
        if c != '\n' && matches!(escape(c.encode_utf8(&mut [0; 4])), Cow::Owned(_)) {
            write!(out, "\\u{:04x}", u32::from(c))?;
        } else {
            out.push(c);
        }
    }
    println!("{out}");
    Ok(())
}

/// ` 1.2 s after the request`, or that the clock did not measure it.
fn after(window_ms: Option<u64>) -> String {
    window_ms.map_or_else(
        || format!("; how long after the request {}", receipt::UNMEASURED),
        |ms| format!(" {:.1} s after the request", ms as f64 / 1000.0),
    )
}

fn print_report(report: &sanitaire_broker::CascadeReport) {
    say!("session {}", report.session);
    for (credential, zombie) in &report.verified {
        say!(
            "  revoked {credential}: a probe showed it dead{}{}",
            after(*zombie),
            if report.late.contains(credential) {
                ", but only after it had expired, so nothing shows the revocation itself worked"
            } else {
                ""
            }
        );
    }
    for (credential, why) in &report.pending {
        if report.overdue.contains(credential) {
            say!("  STILL WORKING, after the expiry its issuer set: {credential} ({why})");
        } else if report.working.contains(credential) {
            say!("  STILL WORKING when last probed: {credential} ({why})");
        } else {
            say!("  not verified yet: {credential} ({why})");
        }
    }
    for credential in &report.zombies {
        say!("  still working after many probes: {credential}; rotate what minted it");
    }
    for credential in &report.expired {
        say!("  expired before any probe saw it dead, so not proven: {credential}");
    }
    for credential in &report.rotate {
        say!("  cannot be revoked, rotate it yourself: {credential}");
    }
    for error in &report.errors {
        say!("  error: {error}");
    }
    for path in &report.receipts {
        say!("  receipt: {}", path.display());
    }
    if !report.receipts.is_empty() {
        say!("  note: {}", receipt::SHARING);
    }
}

/// How a revocation came out, for a person.
fn describe(revoked: &receipt::Revoked) -> String {
    let seconds = |ms: u64| format!("{:.1} s", ms as f64 / 1000.0);
    let seen_live = match (revoked.seen_live, revoked.seen_live_ms) {
        (true, Some(ms)) => format!(
            "; a probe recorded {} after the request saw it still working",
            seconds(ms)
        ),
        (true, None) => "; a probe after the request saw it still working".to_owned(),
        (false, _) => String::new(),
    };
    let first = revoked
        .asked_ms
        .and_then(|asked_ms| revoked.requested_ms.checked_sub(asked_ms))
        .filter(|_| revoked.window_ms.is_some() || revoked.seen_live_ms.is_some())
        .map(|ms| {
            format!(
                "; counted from the first request, which by the broker's own record came {} before the log's",
                seconds(ms)
            )
        })
        .unwrap_or_default();
    let how = match revoked.outcome {
        receipt::Outcome::ProvenDead => {
            let (probe, observed) = revoked.verified_by.clone().unwrap_or_default();
            let window = revoked.window_ms.map_or_else(
                || {
                    format!(
                        "; how long it may have worked after the request {}",
                        receipt::UNMEASURED
                    )
                },
                |ms| format!("; it may have worked for {} after the request", seconds(ms)),
            );
            let late = if revoked.dead_after_expiry {
                "; first seen dead after it had expired, so nothing shows the revocation itself worked"
            } else {
                ""
            };
            format!("proven dead: {probe} -> {observed}{window}{late}")
        }
        receipt::Outcome::Expired => format!(
            "NOT proven: {}; it may have worked for {} after the request",
            revoked.closed.as_deref().unwrap_or("it expired"),
            revoked
                .window_ms
                .map_or_else(|| "an unknown time".to_owned(), seconds)
        ),
        receipt::Outcome::CannotRevoke => format!(
            "NOT revoked: {}",
            revoked.closed.as_deref().unwrap_or("rotate it yourself")
        ),
        receipt::Outcome::NotIssued => {
            "NOT revoked: the broker did not issue it. Rotate it yourself".to_owned()
        }
        receipt::Outcome::Open => "NOT proven: its revocation is still open".to_owned(),
    };
    let derived = revoked
        .derived_from
        .as_ref()
        .map(|parent| format!(" (derived from {parent})"))
        .unwrap_or_default();
    format!("{}{derived}: {how}{seen_live}{first}", revoked.credential)
}

/// Prints what is not proven by a session's log, or by the broker's records of what the log does not
/// show, and returns how many revocations that is. Those still open are the run's to report.
fn print_unproven(broker: &Broker, session: &str) -> Result<usize> {
    let mut logged = broker.standing(session).map_err(anyhow::Error::msg)?;
    let grants = broker.store().session_grants(session).0;
    if broker.ended(session) {
        say!(
            "session {session}: what the guard kept beside its log is gone, so the broker's own records say what became of its credentials, and no receipt is written"
        );
        logged.retain(|revoked| {
            revoked.outcome != receipt::Outcome::Open
                || !grants.iter().any(|grant| {
                    grant.node == revoked.credential
                        && grant
                            .revocation
                            .as_ref()
                            .is_some_and(|known| known.closed())
                })
        });
    }
    let mut unproven: Vec<String> = logged
        .iter()
        .filter(|revoked| revoked.outcome != receipt::Outcome::ProvenDead)
        .map(describe)
        .collect();
    let now = now_ms();
    // `finish` names those that cannot be read.
    for grant in &grants {
        if grant
            .revocation
            .as_ref()
            .is_some_and(|revocation| revocation.closed() && revocation.verified_ms.is_none())
            && !logged
                .iter()
                .any(|revoked| revoked.credential == grant.node)
        {
            unproven.push(format!(
                "{}: {}, says the broker's record. The log {} it",
                grant.node,
                grant.status(now),
                if grant.failed.is_some() {
                    "never shows"
                } else if grant.asked_off_the_log() || broker.ended(session) {
                    "does not show"
                } else {
                    "no longer shows"
                }
            ));
        }
    }
    if !unproven.is_empty() {
        say!("not proven dead in session {session}:");
    }
    for line in &unproven {
        say!("  {line}");
    }
    Ok(unproven.len())
}

/// Prints which credentials may still work although no request to revoke them is on record, of one
/// session or of all, and returns of how many a request may have been lost.
fn print_unasked(broker: &Broker, session: Option<&str>) -> usize {
    let (lost, others): (Vec<_>, Vec<_>) = broker
        .unasked(session)
        .into_iter()
        .partition(|(_, lost)| *lost);
    for (grant, _) in &lost {
        let command = format!("`sanitaire broker revoke {}`", grant.id);
        let what = if grant.revocable {
            format!("{command} revokes it")
        } else {
            format!("it cannot be revoked, so rotate it. {command} then closes it without proof")
        };
        say!(
            "{} may still work, and a request to revoke it may be lost: {what}",
            grant.node
        );
    }
    if !others.is_empty() {
        say!(
            "{} credential(s) may still work: no request to revoke them is on record. `sanitaire broker status` lists them",
            others.len()
        );
    }
    lost.len()
}

fn revoke(env: &Env, grants: &[String]) -> Result<()> {
    require_person("revoking a credential")?;
    let broker = open(env)?;
    let budget = Duration::from_millis(broker.config().budget_ms().max(10_000));
    let reports = broker.revoke(grants, budget).map_err(anyhow::Error::msg);
    if reports.is_err() {
        print_unreadable(&broker.store().read_grants().1);
    }
    let reports = reports?;
    for report in &reports {
        print_report(report);
    }
    finish(&broker, &reports)
}

/// Prints which grants' files cannot be read, and what to do about it.
fn print_unreadable(files: &[String]) {
    for file in files {
        say!("cannot be read: {file}");
    }
    if !files.is_empty() {
        say!("{}.", sanitaire_broker::UNREADABLE_HELP);
    }
}

/// Fails unless the logs of the reported sessions show every revocation in them proven dead,
/// whoever did the work, nothing is left to do, and nothing went wrong. A log that was deleted or
/// cut back no longer shows what is still pending or was closed without proof, so the broker's
/// records count too, and one that cannot be read may be of any session.
fn finish(broker: &Broker, reports: &[sanitaire_broker::CascadeReport]) -> Result<()> {
    let mut unproven = 0;
    for report in reports {
        unproven += print_unproven(broker, &report.session)?;
    }
    let unreadable = broker.store().read_grants().1;
    print_unreadable(&unreadable);
    if unproven > 0 {
        bail!("{unproven} credential(s) not proven dead");
    }
    let pending: usize = reports.iter().map(|report| report.pending.len()).sum();
    if pending > 0 {
        bail!("{pending} revocation(s) still open, though the log does not show it");
    }
    if !unreadable.is_empty() || reports.iter().any(|report| !report.errors.is_empty()) {
        bail!("something went wrong; see the errors above");
    }
    Ok(())
}

fn verify(env: &Env, session: Option<&str>, budget: u64) -> Result<()> {
    let broker = open(env)?;
    let budget = Duration::from_secs(budget.clamp(1, 300));
    if let Some(session) = session {
        // First, so an unknown session is an error rather than one with nothing to do.
        broker.standing(session).map_err(anyhow::Error::msg)?;
        let report = broker.cascade(session, budget);
        if !report.is_empty() {
            print_report(&report);
        }
        let unasked = print_unasked(&broker, Some(session));
        finish(&broker, std::slice::from_ref(&report))?;
        if unasked > 0 {
            bail!("{unasked} credential(s) may still work");
        }
        say!("nothing left to prove in session {session}");
        return Ok(());
    }
    let reports = broker.cascade_all(budget);
    for report in &reports {
        print_report(report);
    }
    // What is recorded decides, not what this run did.
    let (open, unreadable) = broker.still_open();
    for (session, credential) in &open {
        say!("still open: {credential} (session {session})");
    }
    let (grants, damaged) = broker.store().read_grants();
    print_unreadable(&damaged);
    for error in unreadable.iter().filter(|error| !damaged.contains(error)) {
        say!("cannot be read: {error}");
    }
    let unproven = grants
        .iter()
        .filter_map(|grant| grant.revocation.as_ref())
        .filter(|revocation| revocation.closed() && revocation.verified_ms.is_none())
        .count();
    if unproven > 0 {
        say!("{unproven} closed without proof; `sanitaire broker status` lists them");
    }
    let unasked = print_unasked(&broker, None);
    if !open.is_empty() {
        bail!("{} revocation(s) still open", open.len());
    }
    if !unreadable.is_empty() || reports.iter().any(|report| !report.errors.is_empty()) {
        bail!("something went wrong; see the errors above");
    }
    if unasked > 0 {
        bail!("{unasked} credential(s) may still work");
    }
    say!("no revocation is open");
    Ok(())
}

fn verify_receipt(file: &PathBuf, key: &str, json: bool) -> Result<()> {
    // The error quotes the receipt, which may be hostile, and so may its name.
    let refused = |error: String| {
        let error = format!("{}: {error}", file.display());
        anyhow::anyhow!("{}", escape(&error))
    };
    let text = std::fs::read(file).map_err(|error| refused(error.to_string()))?;
    let bundle = receipt::read(&text).map_err(|error| refused(error.to_string()))?;
    let verification = receipt::verify(&bundle, Some(key));
    if json {
        print_json(&serde_json::to_string_pretty(&verification)?)?;
    } else {
        print_verification(&bundle, &verification);
    }
    if !verification.complete() {
        std::process::exit(1);
    }
    Ok(())
}

fn print_verification(bundle: &receipt::Bundle, verification: &receipt::Verification) {
    say!(
        "receipt {}, signed by {}, over {} log entries",
        bundle.receipt.incident,
        verification.key_id,
        bundle.entries.len()
    );
    // Nothing it says can be relied on, so none of it is repeated.
    if !verification.valid() {
        for problem in &verification.problems {
            say!("PROBLEM: {problem}");
        }
        say!("INVALID");
        return;
    }
    match verification
        .incident
        .as_ref()
        .map(|incident| &incident.cause)
    {
        Some(Some(cause)) => {
            say!("  cause: {} {}", cause.node, cause.reason);
            if let Some(source) = &cause.source {
                say!("  source: {source}");
            }
            if let Some(patient_zero) = &cause.patient_zero {
                say!("  first exposed: {patient_zero}");
            }
        }
        Some(None) => say!("  cause: asked for by an operator or the broker, not by a fence"),
        None => {}
    }
    for revoked in &verification.revocations {
        say!("  {}", describe(revoked));
    }
    if !verification.elsewhere.is_empty() {
        say!("not part of this incident, and not proven either:");
    }
    for revoked in &verification.elsewhere {
        say!("  {}", describe(revoked));
    }
    say!(
        "{}",
        if verification.complete() {
            "valid and complete: every credential of this incident was proven dead"
        } else {
            "valid, but not complete: some credentials were not proven dead"
        }
    );
}

fn doctor(env: &Env) -> Result<()> {
    let broker = open(env)?;
    say!(
        "{}: {} backend(s), {} credential(s)",
        env.state.join(CONFIG_FILE).display(),
        broker.config().backends.len(),
        broker.config().credentials.len()
    );
    let mut failed = false;
    for (name, result) in broker.check_backends() {
        match result {
            Ok(found) => say!("  ok    {name}: {found}"),
            Err(problem) => {
                failed = true;
                say!("  FAIL  {name}: {problem}");
            }
        }
    }
    let (pending, unreadable) = broker.store().pending();
    for file in unreadable.into_iter().chain(broker.store().read_grants().1) {
        failed = true;
        say!("  FAIL  cannot read {file}");
    }
    if !pending.is_empty() {
        say!(
            "  {} session(s) have revocations not verified yet: run `sanitaire broker verify`",
            pending.len()
        );
    }
    if failed {
        bail!("something does not work; see FAIL above");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receipt_says_whose_time_it_counts_from() {
        let mut revoked = receipt::Revoked {
            credential: "credential://broker/reports/g-1".to_owned(),
            derived_from: None,
            brokered: true,
            outcome: receipt::Outcome::ProvenDead,
            requested_ms: 9000,
            asked_ms: Some(1000),
            verified_by: None,
            zombie_ms: Some(8200),
            window_ms: Some(8200),
            seen_live: false,
            seen_live_ms: None,
            expires_ms: None,
            dead_after_expiry: false,
            closed: None,
        };
        let said = describe(&revoked);
        assert!(said.contains("may have worked for 8.2 s"), "{said}");
        let first =
            "counted from the first request, which by the broker's own record came 8.0 s before";
        assert!(said.contains(first), "{said}");

        revoked.asked_ms = None;
        assert!(!describe(&revoked).contains("first request"));

        // A time that cannot be right.
        revoked.asked_ms = Some(0);
        revoked.window_ms = None;
        let said = describe(&revoked);
        assert!(said.contains(receipt::UNMEASURED), "{said}");
        assert!(!said.contains("first request"), "{said}");
    }
}
