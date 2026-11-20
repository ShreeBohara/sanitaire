//! `sanitaire broker`: issue credentials through the gate, revoke them with proof, and check
//! receipts offline.

use std::{path::PathBuf, time::Duration};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use sanitaire_broker::{Broker, CONFIG_FILE, IssueRequest, receipt};
use sanitaire_guard::Env;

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
    /// shown dead. Only a person can run this.
    Revoke {
        /// Grant identifiers (`g-…`).
        #[arg(required = true)]
        grants: Vec<String>,
    },
    /// Retry revocations not yet verified, for one session or every session that has any.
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
    /// Check a receipt offline: the hash chain and signature, the closure, the order, and that
    /// every brokered revocation was verified. Exits 1 unless it is valid and complete.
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

fn status(env: &Env, session: Option<&str>, json: bool) -> Result<()> {
    let broker = open(env)?;
    let grants: Vec<_> = broker
        .store()
        .grants()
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
        println!("{}", serde_json::to_string_pretty(&values)?);
        return Ok(());
    }
    if grants.is_empty() {
        println!("the broker has issued no credentials");
        return Ok(());
    }
    for grant in &grants {
        println!(
            "{}  {}  {}  issued {}",
            grant.id,
            grant.credential,
            grant.status(env.now_ms),
            ago(env, grant.issued_ms)
        );
        println!("    held by {} (session {})", grant.holder, grant.session);
        if let Some(parent) = &grant.parent {
            println!("    derived from {parent}");
        }
        if let Some(zombie) = grant.zombie_ms() {
            println!(
                "    a probe showed it dead {:.1} s after the request",
                zombie as f64 / 1000.0
            );
        } else if let Some(probe) = grant
            .revocation
            .as_ref()
            .and_then(|revocation| revocation.probes.last())
        {
            println!("    last probe: {} -> {}", probe.probe, probe.observed);
        }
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
        .map_err(anyhow::Error::msg)?;
    eprintln!(
        "issued {} to {} (expires {}); revoked with proof if the session is exposed",
        issued.grant.id,
        issued.grant.holder,
        if issued.grant.expires_ms == u64::MAX {
            "never: a static secret".to_owned()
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
            bail!("the exchange was refused: {error}");
        }
    }
}

fn print_report(report: &sanitaire_broker::CascadeReport) {
    println!("session {}", report.session);
    for (credential, zombie) in &report.verified {
        println!(
            "  revoked {credential}: a probe showed it dead {:.1} s after the request",
            *zombie as f64 / 1000.0
        );
    }
    for (credential, why) in &report.pending {
        println!("  not verified yet: {credential} ({why})");
    }
    for credential in &report.zombies {
        println!("  STILL WORKS after many probes: {credential}; rotate what minted it");
    }
    for credential in &report.rotate {
        println!("  cannot be revoked, rotate it yourself: {credential}");
    }
    for error in &report.errors {
        println!("  error: {error}");
    }
    if let Some(path) = &report.receipt {
        println!("  receipt: {}", path.display());
    }
}

fn revoke(env: &Env, grants: &[String]) -> Result<()> {
    require_person("revoking a credential")?;
    let broker = open(env)?;
    let budget = Duration::from_millis(broker.config().budget_ms().max(10_000));
    let reports = broker.revoke(grants, budget).map_err(anyhow::Error::msg)?;
    for report in &reports {
        print_report(report);
    }
    if reports.iter().any(|report| !report.pending.is_empty()) {
        bail!("some revocations are not verified yet; run `sanitaire broker verify`");
    }
    Ok(())
}

fn verify(env: &Env, session: Option<&str>, budget: u64) -> Result<()> {
    let broker = open(env)?;
    let budget = Duration::from_secs(budget.clamp(1, 300));
    let reports = match session {
        Some(session) => vec![broker.cascade(session, budget)],
        None => broker.cascade_all(budget),
    };
    if reports
        .iter()
        .all(sanitaire_broker::CascadeReport::is_empty)
    {
        println!("nothing to revoke or verify");
        return Ok(());
    }
    for report in &reports {
        print_report(report);
    }
    if reports.iter().any(|report| !report.pending.is_empty()) {
        bail!("some revocations are still not verified");
    }
    Ok(())
}

fn verify_receipt(file: &PathBuf, key: &str, json: bool) -> Result<()> {
    let text = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let bundle: receipt::Bundle =
        serde_json::from_slice(&text).with_context(|| format!("parsing {}", file.display()))?;
    let verification = receipt::verify(&bundle, Some(key));
    if json {
        println!("{}", serde_json::to_string_pretty(&verification)?);
    } else {
        println!(
            "receipt for session {}, signed by {}, over {} log entries",
            bundle.session,
            verification.key_id,
            bundle.entries.len()
        );
        for revoked in &verification.revocations {
            let how = match (&revoked.verified_by, revoked.brokered) {
                (Some((probe, observed)), _) => format!(
                    "verified: {probe} -> {observed}{}",
                    revoked
                        .zombie_ms
                        .map(|ms| format!(", {:.1} s after the request", ms as f64 / 1000.0))
                        .unwrap_or_default()
                ),
                (None, true) => "NOT verified".to_owned(),
                (None, false) => "not issued by the broker: rotate it yourself".to_owned(),
            };
            let derived = revoked
                .derived_from
                .as_ref()
                .map(|parent| format!(" (derived from {parent})"))
                .unwrap_or_default();
            println!("  {}{derived}: {how}", revoked.credential);
        }
        for problem in &verification.problems {
            println!("PROBLEM: {problem}");
        }
        println!(
            "{}",
            if verification.complete() {
                "valid and complete: every brokered revocation was proven"
            } else if verification.valid() {
                "valid, but not complete: some revocations were not proven"
            } else {
                "INVALID"
            }
        );
    }
    if !verification.complete() {
        std::process::exit(1);
    }
    Ok(())
}

fn doctor(env: &Env) -> Result<()> {
    let broker = open(env)?;
    println!(
        "{}: {} backend(s), {} credential(s)",
        env.state.join(CONFIG_FILE).display(),
        broker.config().backends.len(),
        broker.config().credentials.len()
    );
    let mut failed = false;
    for (name, result) in broker.check_backends() {
        match result {
            Ok(found) => println!("  ok    {name}: {found}"),
            Err(problem) => {
                failed = true;
                println!("  FAIL  {name}: {problem}");
            }
        }
    }
    let pending = broker.store().pending_sessions();
    if !pending.is_empty() {
        println!(
            "  {} session(s) have revocations not verified yet: run `sanitaire broker verify`",
            pending.len()
        );
    }
    if failed {
        bail!("some backends do not work");
    }
    Ok(())
}
