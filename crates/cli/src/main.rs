//! The `sanitaire` command-line interface.
//!
//! Phase 1 ships schema tooling only. `scan`, `guard`, `gateway`, `serve`, `verify` and `replay`
//! arrive in later phases (see `docs/roadmap.md`).

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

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
    /// Schema tooling used by code generation.
    #[command(subcommand)]
    Schema(SchemaCommand),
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
        Command::Schema(SchemaCommand::Export { out }) => export_schema(&out),
        Command::Schema(SchemaCommand::Fixtures { out }) => write_fixtures(&out),
    }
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
