//! `sanitaire scan`: static attack-path analysis for AI agents in CI and developer workspaces.
//!
//! The scanner reads a repository and reports paths from untrusted input to authority:
//!
//! - **CI** (`.github/workflows`): agents that any GitHub user can trigger, untrusted text in their
//!   prompts, secrets and write tokens in their reach, shell access, cache poisoning toward
//!   privileged workflows (the Clinejection chain), comment-triggered agent escalation (the Google
//!   ADK chain), and long-lived publishing tokens.
//!   Steps are followed into the repository's own scripts, `package.json` scripts, Makefiles,
//!   justfiles, local actions and reusable workflows.
//! - **Workspace** (settings of agents, MCP servers, editors and dev containers): committed Claude
//!   Code personal settings, plaintext credentials, permission bypasses, unpinned MCP servers, and
//!   commands that run by themselves when somebody opens the repository.
//!
//! A clean result has to be earned: a file that cannot be analyzed is a finding, what is not
//! followed is a note, and a finding a person accepted stays in the counts with its reason
//! (ADR-0023).
//!
//! Results come as text, as JSON with a merged attack graph, or as SARIF 2.1.0 for GitHub code
//! scanning. Rules are listed in [`RULES`].

pub mod agents;
pub mod ci;
pub mod config;
pub mod follow;
pub mod gate;
pub mod json;
mod launch;
mod named;
pub mod reach;
pub mod report;
pub mod sarif;
pub mod secrets;
pub mod shell;
mod shown;
pub mod signs;
pub mod startup;
pub mod suppress;
mod tasks;
pub mod text;
mod variables;
pub mod versions;
pub mod workflow;
pub mod yaml;

use std::{
    cell::OnceCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    process::Command,
};

pub use report::{Finding, RULES, Report, Severity};

use crate::{
    config::ConfigKind,
    follow::Repo,
    gate::TemplateLabels,
    report::{Collected, FileError, Location, Note},
    startup::Startup,
    versions::Versions,
    workflow::Workflow,
};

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

/// The files that make a directory an action.
const ACTION_FILES: [&str; 2] = ["action.yml", "action.yaml"];

/// How deep the workspace walk goes. Whatever is deeper is reported as not analyzed.
const MAX_DEPTH: usize = 40;

/// How many entries of linked directories are looked at. Links can lead to the same large
/// directory many times.
const MAX_LINKED: usize = 100_000;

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

/// The files below a repository's root, and the places that could not be searched.
#[derive(Default)]
struct Walk {
    files: Vec<PathBuf>,
    errors: Vec<FileError>,
    /// How many entries of linked directories were looked at.
    linked: usize,
}

impl Walk {
    fn fail(&mut self, file: String, message: impl Into<String>) {
        self.errors.push(FileError {
            file,
            message: message.into(),
        });
    }

    /// Collects every file below `dir`, skipping dependency and build directories. It descends
    /// into no symbolic link, so it cannot leave the repository or loop, but it lists linked files
    /// and the settings in linked directories; [`read`] checks where they lead.
    fn search(&mut self, root: &Path, dir: &Path, depth: usize, options: &Options) {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) => {
                self.fail(relative(root, dir), error.to_string());
                return;
            }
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
            let name = entry.file_name();
            if file_type.is_dir() {
                if SKIPPED_DIRS.iter().any(|skipped| name == *skipped) {
                    // An action may have such a name too, as in `.github/actions/build`.
                    let actions = ACTION_FILES.map(|name| path.join(name)).into_iter();
                    let actions = actions.filter(|path| path.is_file());
                    self.files
                        .extend(actions.filter(|path| !options.excluded(&relative(root, path))));
                    continue;
                }
                if depth < MAX_DEPTH {
                    self.search(root, &path, depth + 1, options);
                } else {
                    self.fail(relative(root, &path), "nested too deeply to search");
                }
            } else if file_type.is_symlink() && path.is_dir() {
                if config::may_hold_settings(&relative(root, &path)) {
                    self.search_linked(root, &path, &mut Vec::new(), options);
                }
            } else {
                self.files.push(path);
            }
        }
    }

    /// Collects the settings in a linked directory. `above` are the directories on the way to it,
    /// which it may lead back to.
    fn search_linked(
        &mut self,
        root: &Path,
        dir: &Path,
        above: &mut Vec<PathBuf>,
        options: &Options,
    ) {
        let entries = dir
            .canonicalize()
            .and_then(|target| Ok((fs::read_dir(dir)?, target)));
        let entries = match entries {
            Ok((_, target)) if above.contains(&target) => return,
            Ok((entries, target)) => {
                above.push(target);
                entries
            }
            Err(error) => {
                self.fail(relative(root, dir), error.to_string());
                return;
            }
        };
        for path in entries.filter_map(Result::ok).map(|entry| entry.path()) {
            self.linked += 1;
            if self.linked > MAX_LINKED {
                self.fail(relative(root, dir), "too many files in linked directories");
                break;
            }
            let name = relative(root, &path);
            if options.excluded(&name) {
                continue;
            }
            if path.is_dir() {
                if config::may_hold_settings(&name) {
                    self.search_linked(root, &path, above, options);
                }
            } else if config::is_settings(&name) {
                self.files.push(path);
            }
        }
        above.pop();
    }
}

/// Reads a file as text. Also says what is wrong with it, if part of it could not be read as
/// text; the rest is still worth searching for credentials.
fn read(root: &Path, path: &Path) -> (String, Option<String>) {
    let bytes = path.canonicalize().and_then(|file| {
        if file.starts_with(root.canonicalize()?) {
            // Opening a named pipe waits for whoever writes to it.
            if !file.is_file() {
                return Err(std::io::Error::other("not a regular file"));
            }
            fs::read(file)
        } else {
            Err(std::io::Error::other(
                "a symbolic link that leaves the repository",
            ))
        }
    });
    let bytes = match bytes {
        Ok(bytes) => bytes,
        Err(error) => return (String::new(), Some(error.to_string())),
    };
    // Windows tools write UTF-16 with a byte order mark.
    let wide = |decode: fn([u8; 2]) -> u16| {
        let units = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| decode(*pair))
            .collect::<Vec<_>>();
        (String::from_utf16_lossy(&units), None)
    };
    match bytes.as_slice() {
        [0xff, 0xfe, ..] => wide(u16::from_le_bytes),
        [0xfe, 0xff, ..] => wide(u16::from_be_bytes),
        _ => match String::from_utf8(bytes) {
            Ok(text) => (text, None),
            Err(error) => (
                String::from_utf8_lossy(error.as_bytes()).into_owned(),
                Some("not valid UTF-8".to_owned()),
            ),
        },
    }
}

/// The labels that issue and discussion templates apply. A template that cannot be read may apply
/// any label, so it is noted and no label counts as a gate.
fn template_labels(root: &Path, files: &[PathBuf], notes: &mut Vec<Note>) -> TemplateLabels {
    let mut labels = Vec::new();
    for path in files {
        let name = relative(root, path).to_ascii_lowercase();
        if !(name.contains("issue_template") || name.contains("discussion_template")) {
            continue;
        }
        let (text, problem) = read(root, path);
        let text = text.trim_start_matches('\u{feff}');
        // A Markdown template keeps its settings between two `---` lines.
        let settings = if name.ends_with(".md") {
            text.trim_start()
                .strip_prefix("---")
                .and_then(|rest| rest.split("\n---").next())
                .unwrap_or_default()
        } else {
            text
        };
        let settings = match problem.map_or_else(|| yaml::parse(settings), Err) {
            Ok(settings) => settings,
            Err(message) => {
                labels.push(TemplateLabels::UNKNOWN.to_owned());
                notes.push(Note {
                    location: Location {
                        file: relative(root, path),
                        line: 1,
                        column: 1,
                    },
                    message: format!(
                        "this template could not be read ({message}), so it may apply any label \
                         and no label counts as a gate on issues and discussions"
                    ),
                });
                continue;
            }
        };
        if let Some(node) = settings.get("labels") {
            let listed = node.items().iter().filter_map(yaml::Node::text);
            labels.extend(
                node.text()
                    .into_iter()
                    .chain(listed)
                    .flat_map(|text| {
                        text.split(',')
                            .map(|label| label.trim().to_owned())
                            .collect::<Vec<_>>()
                    })
                    .filter(|label| !label.is_empty()),
            );
        }
    }
    TemplateLabels(labels)
}

/// The workflow files of the repository. GitHub reads only this one directory.
fn workflow_files(root: &Path, options: &Options, walk: &mut Walk) -> Vec<PathBuf> {
    let dir = root.join(".github").join("workflows");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) => {
            if error.kind() != ErrorKind::NotFound
                && !walk
                    .errors
                    .iter()
                    .any(|known| known.file == relative(root, &dir))
            {
                walk.fail(relative(root, &dir), error.to_string());
            }
            return Vec::new();
        }
    };
    let mut paths = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "yml" || extension == "yaml")
                && !path.is_dir()
                && !options.excluded(&relative(root, path))
        })
        .collect::<Vec<_>>();
    paths.sort();
    paths
}

/// Scans the repository at `root`.
///
/// # Errors
/// Fails only if `root` cannot be read. Files that cannot be analyzed are reported in
/// [`Report::errors`] and as `SAN301` findings.
pub fn scan(root: &Path, options: &Options) -> std::io::Result<Report> {
    fs::read_dir(root)?;
    let mut collected = Collected::default();
    let mut walk = Walk::default();
    walk.search(root, root, 0, options);

    let mut versions = Versions::default();
    let lock = root.join(versions::LOCK);
    if lock.symlink_metadata().is_ok() && !options.excluded(versions::LOCK) {
        let (text, problem) = read(root, &lock);
        let text = text.trim_start_matches('\u{feff}');
        if let Err(message) = problem.map_or_else(|| versions.lock(text), Err) {
            walk.fail(versions::LOCK.to_owned(), message);
        }
    }
    let mut workflows = Vec::new();
    for path in workflow_files(root, options, &mut walk) {
        let name = relative(root, &path);
        collected.files_scanned += 1;
        let (text, problem) = read(root, &path);
        let text = text.trim_start_matches('\u{feff}');
        let tree = problem.map_or_else(|| yaml::parse(text), Err);
        let parsed = tree.and_then(|tree| {
            versions.analyze(&name, text, &tree);
            Workflow::read(&name, &tree, text.len())
        });
        match parsed {
            Ok(workflow) => workflows.push(workflow),
            Err(message) => walk.fail(name, message),
        }
    }
    let packages = walk
        .files
        .iter()
        .map(|path| relative(root, path))
        .filter(|name| config::kind_of(name) == Some(ConfigKind::PackageJson))
        .collect();
    let repo = Repo::new(root, packages);
    let by_path = workflows
        .iter()
        .map(|workflow| (workflow.path.clone(), workflow.clone()))
        .collect::<BTreeMap<_, _>>();
    for workflow in &mut workflows {
        workflow.follow(&repo, &by_path);
        for (at, what) in &workflow.not_followed {
            collected.notes.push(Note {
                location: Location {
                    file: workflow.path.clone(),
                    line: at.line,
                    column: at.column,
                },
                message: format!("not followed: {what}"),
            });
        }
    }
    // Other repositories may use an action that no workflow here does, and a workflow one that is in a
    // directory of dependencies.
    let found = walk.files.iter().map(|path| relative(root, path));
    let used = repo.files_read().into_iter();
    let used = used.filter_map(|path| follow::join("", &path));
    let actions = found.chain(used.filter(|path| !options.excluded(path)));
    let actions = actions.filter(|name| {
        let file = name.rsplit('/').next().unwrap_or_default();
        ACTION_FILES.contains(&file) && !versions::is_workflow(name)
    });
    for name in actions.collect::<BTreeSet<_>>() {
        let (text, problem) = read(root, &root.join(&name));
        if !versions::mentions(&text) && (problem.is_none() || !text.is_empty()) {
            continue;
        }
        collected.files_scanned += 1;
        let text = text.trim_start_matches('\u{feff}');
        match problem.map_or_else(|| yaml::parse(text), Err) {
            Ok(tree) => versions.analyze(&name, text, &tree),
            Err(message) => walk.fail(name, message),
        }
    }
    collected.findings.extend(versions.findings);
    collected.notes.extend(versions.notes);
    // Several workflows may run the same script.
    let mut unread: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (file, why) in workflows.iter().flat_map(|workflow| &workflow.unread) {
        unread.entry(file).or_default().insert(why);
    }
    for (file, why) in unread {
        let why = why.into_iter().collect::<Vec<_>>().join("; ");
        walk.fail(file.to_owned(), why);
    }
    let labels = template_labels(root, &walk.files, &mut collected.notes);
    let (found, notes) = ci::analyze(&workflows, &labels, &repo);
    collected.findings.extend(found);
    collected.notes.extend(notes);
    if repo.is_spent() {
        walk.fail(
            ".github/workflows".to_owned(),
            "following everything that the workflows run takes more work than one scan does, so \
             part of it was left out",
        );
    }

    let names = walk.files.iter().map(|path| relative(root, path));
    collected.notes.extend(config::unread(names));
    let tracked = Tracked::new(root);
    let mut settings = walk
        .files
        .iter()
        .filter_map(|path| {
            let name = relative(root, path);
            config::kind_of(&name).map(|kind| (path.clone(), name, kind))
        })
        .collect::<Vec<_>>();
    // Claude Code's settings say which servers of an `.mcp.json` start without a question, and an
    // editor's settings belong to the `tasks.json` beside them.
    settings.sort_by_cached_key(|(_, name, kind)| match kind {
        ConfigKind::ClaudeSettings { .. } => (0, String::new(), 0),
        ConfigKind::Editor => (1, config::project(name), 0),
        ConfigKind::Tasks => (1, config::project(name), 1),
        _ => (2, String::new(), 0),
    });
    // With a limit of its own: workflows cannot use up the work that is left for settings.
    let repo = Repo::new(root, Vec::new());
    let editors = settings.iter().filter_map(|(_, name, kind)| {
        let is_editor = *kind == config::ConfigKind::Editor;
        is_editor.then(|| name.clone())
    });
    let mut startup = Startup::new(&repo, editors.collect::<Vec<_>>());
    for (path, name, kind) in settings {
        let (text, problem) = read(root, &path);
        if problem.is_none() && !config::matters(kind, &text) {
            continue;
        }
        collected.files_scanned += 1;
        let is_tracked = || tracked.contains(&name);
        let (found, error) = config::analyze(&name, &text, kind, is_tracked);
        collected.findings.extend(found);
        let unread = startup.analyze(&name, &text, kind, is_tracked);
        if let Some(message) = problem.or(error).or(unread) {
            walk.fail(name, message);
        }
    }
    for (name, message) in startup.finish() {
        walk.fail(name, message);
    }
    collected.findings.extend(startup.findings);
    collected.notes.extend(startup.notes);

    let suppressions = root.join(suppress::FILE);
    if suppressions.symlink_metadata().is_ok() {
        let (text, problem) = read(root, &suppressions);
        let (found, problems) = match problem {
            Some(problem) => (Vec::new(), vec![problem]),
            None => suppress::parse(&text),
        };
        collected.suppressions = found;
        if !problems.is_empty() {
            walk.fail(suppress::FILE.to_owned(), problems.join("; "));
        }
    }
    collected.errors = walk.errors;
    Ok(Report::new(collected))
}
