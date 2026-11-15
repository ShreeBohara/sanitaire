//! `sanitaire scan`: static attack-path analysis for AI agents in CI and developer workspaces.
//!
//! The scanner reads a repository and reports paths from untrusted input to authority:
//!
//! - **CI** (`.github/workflows`): agents that any GitHub user can trigger, untrusted text in their
//!   prompts, secrets and write tokens in their reach, shell access, cache poisoning toward
//!   privileged workflows (the Clinejection chain), comment-triggered agent escalation (the Google
//!   ADK chain), and long-lived publishing tokens.
//! - **Workspace** (agent settings and MCP configurations): committed Claude Code personal settings,
//!   plaintext credentials, permission bypasses, and unpinned MCP servers.
//!
//! Results come as text, as JSON with a merged attack graph, or as SARIF 2.1.0 for GitHub code
//! scanning. Rules are listed in [`RULES`].

pub mod agents;
pub mod ci;
pub mod config;
pub mod report;
pub mod sarif;
pub mod secrets;
pub mod text;
pub mod workflow;
pub mod yaml;

use std::{
    cell::OnceCell,
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

pub use report::{Finding, RULES, Report, Severity};

use crate::{report::FileError, workflow::Workflow};

/// Directories never descended into.
const SKIPPED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    "vendor",
    "__pycache__",
    ".tox",
];

/// How deep the workspace walk goes.
const MAX_DEPTH: usize = 8;

/// Scan options.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Path prefixes, relative to the root, to leave out (e.g. `tests/fixtures`).
    pub exclude: Vec<String>,
}

impl Options {
    fn excluded(&self, path: &str) -> bool {
        self.exclude.iter().any(|prefix| {
            let prefix = prefix.trim_start_matches("./").trim_end_matches('/');
            !prefix.is_empty() && (path == prefix || path.starts_with(&format!("{prefix}/")))
        })
    }
}

/// Which files are under version control. Without a `.git` directory at the root (as in a CI
/// checkout, which contains only committed files) every file counts as tracked.
///
/// The answer comes from `git ls-files`, which reads the scanned repository's own `.git/config`.
/// A hostile repository can configure commands there (`core.fsmonitor`, for one), so git runs
/// only when a rule actually needs the answer, with the repository's command settings overridden
/// and the system and global configuration ignored.
struct Tracked {
    root: PathBuf,
    listed: OnceCell<Option<BTreeSet<String>>>,
}

impl Tracked {
    fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            listed: OnceCell::new(),
        }
    }

    fn contains(&self, path: &str) -> bool {
        self.listed
            .get_or_init(|| list_tracked(&self.root))
            .as_ref()
            .is_none_or(|tracked| tracked.contains(path))
    }
}

fn list_tracked(root: &Path) -> Option<BTreeSet<String>> {
    if !root.join(".git").exists() {
        return None;
    }
    let null_device = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let output = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_device)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.hooksPath=/nonexistent-sanitaire-hooks",
        ])
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z", "--"])
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    Some(
        String::from_utf8_lossy(&output.stdout)
            .split('\0')
            .filter(|path| !path.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
    )
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Every regular file below `dir`, without following symbolic links (so the walk cannot leave
/// the repository), skipping dependency and build directories.
fn walk(root: &Path, dir: &Path, depth: usize, options: &Options, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut entries = entries.filter_map(Result::ok).collect::<Vec<_>>();
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if options.excluded(&relative(root, &path)) {
            continue;
        }
        if file_type.is_dir() {
            let name = entry.file_name();
            if depth < MAX_DEPTH && !SKIPPED_DIRS.iter().any(|skipped| name == *skipped) {
                walk(root, &path, depth + 1, options, out);
            }
        } else if file_type.is_file() {
            out.push(path);
        }
    }
}

/// Scans the repository at `root`.
///
/// # Errors
/// Fails only if `root` cannot be read. Files that cannot be parsed are reported in
/// [`Report::errors`].
pub fn scan(root: &Path, options: &Options) -> std::io::Result<Report> {
    fs::read_dir(root)?;
    let mut findings = Vec::new();
    let mut errors = Vec::new();
    let mut scanned = 0;

    let mut workflows = Vec::new();
    let workflow_dir = root.join(".github").join("workflows");
    if let Ok(entries) = fs::read_dir(&workflow_dir) {
        let mut paths = entries
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "yml" || extension == "yaml")
            })
            .collect::<Vec<_>>();
        paths.sort();
        for path in paths {
            let name = relative(root, &path);
            if options.excluded(&name) {
                continue;
            }
            scanned += 1;
            match fs::read_to_string(&path)
                .map_err(|error| error.to_string())
                .and_then(|text| Workflow::parse(&name, &text))
            {
                Ok(workflow) => workflows.push(workflow),
                Err(message) => errors.push(FileError {
                    file: name,
                    message,
                }),
            }
        }
    }
    findings.extend(ci::analyze(&workflows));

    let tracked = Tracked::new(root);
    let mut files = Vec::new();
    walk(root, root, 0, options, &mut files);
    for path in files {
        let name = relative(root, &path);
        let Some(kind) = config::kind_of(&name) else {
            continue;
        };
        scanned += 1;
        match fs::read_to_string(&path)
            .map_err(|error| error.to_string())
            .and_then(|text| config::analyze(&name, &text, kind, || tracked.contains(&name)))
        {
            Ok(found) => findings.extend(found),
            Err(message) => errors.push(FileError {
                file: name,
                message,
            }),
        }
    }
    Ok(Report::new(findings, scanned, errors))
}
