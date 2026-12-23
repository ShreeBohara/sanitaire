//! The `sanitaire` command-line interface.
//!
//! `scan` finds attack paths for AI agents in a repository. `guard` is a provenance guard for
//! Claude Code, run through its hooks. `broker` issues credentials through the gate, revokes them
//! and checks whether they still work, and `mcp run` starts MCP servers with them. `gateway` serves
//! MCP servers over HTTP, gating every call for callers that prove a SPIFFE identity, and the same
//! decisions through the AuthZEN API, and `agentgateway` makes agentgateway ask the same gate.
//! Schema and conformance tooling serve code generation.
//! `serve`, `verify` and `replay` arrive in later phases (see `docs/roadmap.md`).

mod agentgateway;
mod broker;
mod gateway;
mod guard;
mod mcp;

use std::{
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sanitaire_kernel::conformance::Vector;

#[derive(Debug, Parser)]
#[command(
    name = "sanitaire",
    version,
    about = "Security for AI coding agents: withhold, revoke, prove (pre-alpha)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Find attack paths for AI agents: CI workflows, agent settings and MCP configurations.
    Scan(ScanArgs),
    /// Guard Claude Code sessions: after an untrusted read, high-impact actions need approval.
    #[command(subcommand)]
    Guard(guard::GuardCommand),
    /// Watch guard sessions live: compartments, actions waiting for you, what was stopped, and why.
    Tui(TuiArgs),
    /// Issue short-lived credentials through the gate, revoke them, and check that they are dead.
    #[command(subcommand)]
    Broker(broker::BrokerCommand),
    /// Run MCP servers with a withheld environment and credentials bound to the session.
    #[command(subcommand)]
    Mcp(mcp::McpCommand),
    /// Serve MCP servers over HTTP to callers that prove a SPIFFE identity, gating every call on
    /// provenance, and answer AuthZEN decision requests.
    #[command(subcommand)]
    Gateway(gateway::GatewayCommand),
    /// Serve agentgateway's remote guardrail processor (ExtMcp), so every MCP call it relays is a
    /// decision of a Sanitaire gateway.
    #[command(subcommand)]
    Agentgateway(agentgateway::AgentgatewayCommand),
    /// Schema tooling used by code generation.
    #[command(subcommand)]
    Schema(SchemaCommand),
    /// Conformance vectors shared by every binding.
    #[command(subcommand)]
    Conformance(ConformanceCommand),
}

#[derive(Debug, clap::Args)]
struct TuiArgs {
    /// Write one frame of the current state as an SVG image instead of opening the UI.
    #[arg(long, value_name = "FILE")]
    snapshot: Option<PathBuf>,
    /// The snapshot's size, as COLUMNSxROWS.
    #[arg(long, default_value = "120x36", value_parser = parse_size)]
    size: (u16, u16),
}

fn parse_size(text: &str) -> std::result::Result<(u16, u16), String> {
    let (columns, rows) = text
        .split_once('x')
        .ok_or("expected COLUMNSxROWS, such as 120x36")?;
    let parse = |value: &str| value.parse::<u16>().map_err(|error| error.to_string());
    let size = (parse(columns)?, parse(rows)?);
    if size.0 < 64 || size.1 < 14 {
        return Err("the TUI needs at least 64x14".to_owned());
    }
    Ok(size)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Format {
    /// Human-readable text.
    Text,
    /// JSON, with the merged attack graph.
    Json,
    /// SARIF 2.1.0, for GitHub code scanning.
    Sarif,
}

#[derive(Debug, clap::Args)]
struct ScanArgs {
    /// Repository to scan.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Write the report to this file instead of standard output.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Exit with status 1 if any finding is at least this severe: low, medium, high, critical or
    /// none.
    #[arg(long, default_value = "high")]
    fail_on: String,
    /// Path prefix to leave out, relative to the repository (repeatable).
    #[arg(long)]
    exclude: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum ConformanceCommand {
    /// Fill in (or refresh) every vector's expected responses from the Rust kernel.
    Fill {
        /// Directory of `*.json` vectors.
        #[arg(long, default_value = "conformance/vectors")]
        dir: PathBuf,
    },
    /// Check that the Rust kernel reproduces every vector's expected responses.
    Check {
        /// Directory of `*.json` vectors.
        #[arg(long, default_value = "conformance/vectors")]
        dir: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum SchemaCommand {
    /// Write the JSON Schema bundle.
    Export {
        /// Output directory.
        #[arg(long, default_value = "schemas")]
        out: PathBuf,
    },
    /// Write deterministic fixtures, one per wire type and event variant.
    Fixtures {
        /// Output directory. Existing `*.json` files in it are replaced.
        #[arg(long, default_value = "fixtures")]
        out: PathBuf,
    },
}

/// How much stack the command line runs on. Cedar refuses to evaluate a policy when it measures too
/// little left, and in a static Linux binary the main thread can measure only the part of its stack
/// that it has used so far. So the work runs on a thread whose size is known.
const STACK: usize = 8 << 20;

fn main() -> Result<()> {
    let thread = std::thread::Builder::new()
        .name("main".to_owned())
        .stack_size(STACK)
        .spawn(run);
    match thread {
        Ok(thread) => thread
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
        // The system has no thread to give. On this one the guard still answers, if only to block.
        Err(error) => {
            // Not `eprintln!`, which panics when nobody can read it.
            let _ = writeln!(
                io::stderr(),
                "sanitaire: could not start a thread ({error}), so the guard may block more than usual"
            );
            run()
        }
    }
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Scan(args) => scan(&args),
        Command::Guard(command) => guard::run(command),
        Command::Tui(args) => tui(&args),
        Command::Broker(command) => broker::run(command),
        Command::Mcp(command) => mcp::run(command),
        Command::Gateway(command) => gateway::run(command),
        Command::Agentgateway(command) => agentgateway::run(command),
        Command::Schema(SchemaCommand::Export { out }) => export_schema(&out),
        Command::Schema(SchemaCommand::Fixtures { out }) => write_fixtures(&out),
        Command::Conformance(ConformanceCommand::Fill { dir }) => fill_vectors(&dir),
        Command::Conformance(ConformanceCommand::Check { dir }) => check_vectors(&dir),
    }
}

fn tui(args: &TuiArgs) -> Result<()> {
    let env = sanitaire_guard::Env::from_process();
    match &args.snapshot {
        Some(path) => {
            // A picture of the sessions; whether this process could approve is beside the point.
            let app = sanitaire_tui::App::new(env, None);
            let svg = sanitaire_tui::snapshot(&app, args.size.0, args.size.1);
            std::fs::write(path, svg).with_context(|| format!("writing {}", path.display()))?;
            println!("wrote {}", path.display());
            Ok(())
        }
        None => sanitaire_tui::run(env).map_err(anyhow::Error::msg),
    }
}

fn scan(args: &ScanArgs) -> Result<()> {
    let threshold = match args.fail_on.as_str() {
        "none" => None,
        level => Some(sanitaire_scan::Severity::parse(level).with_context(|| {
            format!("--fail-on must be low, medium, high, critical or none, not {level}")
        })?),
    };
    let options = sanitaire_scan::Options {
        exclude: args.exclude.clone(),
    };
    let report = sanitaire_scan::scan(&args.path, &options)
        .with_context(|| format!("scanning {}", args.path.display()))?;
    let text = match args.format {
        Format::Text => sanitaire_scan::text::render(&report),
        Format::Json => sanitaire_schema::to_pretty_json(&serde_json::to_value(&report)?)?,
        Format::Sarif => {
            sanitaire_schema::to_pretty_json(&sanitaire_scan::sarif::to_sarif(&report))?
        }
    };
    match &args.output {
        Some(path) => {
            fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
        }
        None => print!("{text}"),
    }
    if let (Some(threshold), Some(worst)) = (threshold, report.worst())
        && worst >= threshold
    {
        std::process::exit(1);
    }
    Ok(())
}

fn vector_paths(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()?;
    paths.retain(|path| {
        path.extension()
            .is_some_and(|extension| extension == "json")
    });
    paths.sort();
    Ok(paths)
}

fn read_vector(path: &Path) -> Result<Vector> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn fill_vectors(dir: &Path) -> Result<()> {
    let paths = vector_paths(dir)?;
    for path in &paths {
        let mut vector = read_vector(path)?;
        vector.fill()?;
        let text = sanitaire_schema::to_pretty_json(&serde_json::to_value(&vector)?)?;
        fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
    }
    println!("filled {} vectors in {}", paths.len(), dir.display());
    Ok(())
}

fn check_vectors(dir: &Path) -> Result<()> {
    let mut failures = 0;
    for path in vector_paths(dir)? {
        let vector = read_vector(&path)?;
        for (index, expected, actual) in vector.mismatches()? {
            failures += 1;
            eprintln!(
                "{} step {index}:\n  expected {}\n  actual   {}",
                vector.name,
                serde_json::to_string(&expected)?,
                serde_json::to_string(&actual)?
            );
        }
    }
    anyhow::ensure!(failures == 0, "{failures} conformance steps differ");
    println!("all conformance vectors pass");
    Ok(())
}

fn export_schema(out: &Path) -> Result<()> {
    fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let path = out.join(sanitaire_schema::SCHEMA_FILE);
    let text = sanitaire_schema::to_pretty_json(&sanitaire_schema::bundle_schema())?;
    fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?;
    println!("wrote {}", path.display());
    Ok(())
}

fn write_fixtures(out: &Path) -> Result<()> {
    fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    for entry in fs::read_dir(out)? {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    let fixtures = sanitaire_schema::fixtures::all()?;
    for (name, value) in &fixtures {
        let path = out.join(format!("{name}.json"));
        fs::write(&path, sanitaire_schema::to_pretty_json(value)?)
            .with_context(|| format!("writing {}", path.display()))?;
    }
    println!("wrote {} fixtures to {}", fixtures.len(), out.display());
    Ok(())
}
