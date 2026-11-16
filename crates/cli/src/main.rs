//! The `sanitaire` command-line interface.
//!
//! `scan` finds attack paths for AI agents in a repository. `guard` is a provenance guard for
//! Claude Code, run through its hooks. Schema and conformance tooling serve code generation.
//! `gateway`, `serve`, `verify` and `replay` arrive in later phases (see `docs/roadmap.md`).

mod guard;

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sanitaire_kernel::conformance::Vector;

#[derive(Debug, Parser)]
#[command(
    name = "sanitaire",
    version,
    about = "Containment for AI agent swarms (pre-alpha)"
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
    /// Schema tooling used by code generation.
    #[command(subcommand)]
    Schema(SchemaCommand),
    /// Conformance vectors shared by every binding.
    #[command(subcommand)]
    Conformance(ConformanceCommand),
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

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Scan(args) => scan(&args),
        Command::Guard(command) => guard::run(command),
        Command::Schema(SchemaCommand::Export { out }) => export_schema(&out),
        Command::Schema(SchemaCommand::Fixtures { out }) => write_fixtures(&out),
        Command::Conformance(ConformanceCommand::Fill { dir }) => fill_vectors(&dir),
        Command::Conformance(ConformanceCommand::Check { dir }) => check_vectors(&dir),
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
