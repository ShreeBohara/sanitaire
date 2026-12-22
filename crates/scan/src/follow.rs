//! Following what a workflow step runs: from its `run:` text into the repository's own scripts,
//! `package.json` scripts, Makefiles and justfiles, to the agents they start.
//!
//! What cannot be followed (a downloaded script, a file that is not in the repository) is
//! recorded, so the report can say so instead of passing over it.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::LazyLock,
};

use regex::Regex;
use serde_json::Value;

use crate::{
    agents::{self, AgentUse},
    secrets,
    shell::{self, Command, Dialect, Vars},
};

/// How many files deep a step is followed.
const MAX_DEPTH: usize = 8;

/// How many scripts one step is followed into.
const MAX_FILES: usize = 100;

/// Larger scripts are not read.
const MAX_BYTES: u64 = 4 * 1024 * 1024;

/// The scanned repository's files.
#[derive(Debug, Default)]
pub struct Repo {
    root: Option<PathBuf>,
    /// Every `package.json`, by path, for commands that run a script in several packages.
    packages: Vec<String>,
}

/// Why a file was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// It is not in the repository.
    Missing,
    /// It is not text, or too large.
    NotText,
}

/// `path` relative to `dir`, without `.` and `..`. `None` if it leaves the repository.
fn join(dir: &str, path: &str) -> Option<String> {
    let path = path.replace('\\', "/");
    if path.starts_with('/') || path.starts_with('~') || path.contains(['$', '\0', ':']) {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in dir.split('/').chain(path.split('/')) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

impl Repo {
    /// The repository at `root`, whose `package.json` files are `packages`.
    #[must_use]
    pub fn new(root: &Path, packages: Vec<String>) -> Self {
        Self {
            root: Some(root.to_owned()),
            packages,
        }
    }

    /// Reads a text file by its path relative to the root. It never leaves the repository, also
    /// not through a symbolic link.
    ///
    /// # Errors
    /// Says why there is no text to read.
    pub fn read(&self, path: &str) -> Result<String, Unread> {
        let root = self.root.as_ref().ok_or(Unread::Missing)?;
        let root = root.canonicalize().map_err(|_| Unread::Missing)?;
        let file = root
            .join(path)
            .canonicalize()
            .map_err(|_| Unread::Missing)?;
        let metadata = fs::metadata(&file).map_err(|_| Unread::Missing)?;
        if !file.starts_with(&root) || !metadata.is_file() {
            return Err(Unread::Missing);
        }
        if metadata.len() > MAX_BYTES {
            return Err(Unread::NotText);
        }
        let bytes = fs::read(&file).map_err(|_| Unread::NotText)?;
        if bytes.contains(&0) {
            return Err(Unread::NotText);
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// How a step's text is to be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// A shell script. Without a dialect it may be `PowerShell`, as on Windows runners.
    Shell(Option<Dialect>),
    /// A program in another language, searched for the commands and libraries that start agents.
    Code,
}

/// The language of a script that nothing says more about.
const SHELL: Language = Language::Shell(Some(Dialect::Posix));

/// What a step runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Followed {
    /// The agents it starts.
    pub agents: Vec<AgentUse>,
    /// The scripts it was followed into, with their text.
    pub files: Vec<(String, String)>,
    /// What it runs that was not followed, and why.
    pub not_followed: BTreeSet<String>,
    /// Scripts that could not be read to their end, by file (none for the step's own), and why.
    pub unread: BTreeSet<(Option<String>, String)>,
}

impl Followed {
    /// Adds what another part of the same step runs.
    pub fn merge(&mut self, other: Self) {
        self.agents.extend(other.agents);
        self.files.extend(other.files);
        self.not_followed.extend(other.not_followed);
        self.unread.extend(other.unread);
    }
}

/// Follows `source`, run in `directory` with the variables `vars`.
#[must_use]
pub fn follow(
    repo: &Repo,
    source: &str,
    language: Language,
    vars: &Vars,
    directory: &str,
) -> Followed {
    let mut tracer = Tracer::new(repo, directory);
    match language {
        Language::Shell(dialect) => tracer.script(source, vars, None, dialect, 0),
        Language::Code => tracer.code(source, None, 0),
    }
    tracer.out
}

/// Follows a file of the repository, such as a JavaScript action's entry point.
#[must_use]
pub fn follow_file(repo: &Repo, path: &str, directory: &str) -> Followed {
    let mut tracer = Tracer::new(repo, directory);
    tracer.file(path, &[], Language::Code, &Vars::new(), 0);
    tracer.out
}

/// The first agent a command line starts, without following any file.
#[must_use]
pub fn agent_in(script: &str) -> Option<AgentUse> {
    follow(&Repo::default(), script, SHELL, &Vars::new(), "")
        .agents
        .into_iter()
        .next()
}

/// The agents that single lines of `text` seem to start.
#[must_use]
pub fn agents_in_lines(text: &str) -> Vec<AgentUse> {
    let everything = [text.to_owned()];
    unexplained_agents(text)
        .into_iter()
        .map(|(cli, args)| agents::agent_use(cli, &args, &everything, None))
        .collect()
}

/// Words of the shell's grammar that a command can follow.
const KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "&",
];

/// Programs that run the rest of their command line: which of their flags take a value, and how
/// many arguments come before the command.
const PREFIXES: &[(&str, &[&str], usize)] = &[
    ("env", &["-u", "--unset", "-C", "--chdir"], 0),
    ("timeout", &["-k", "-s", "--kill-after", "--signal"], 1),
    ("gtimeout", &["-k", "-s", "--kill-after", "--signal"], 1),
    ("nice", &["-n", "--adjustment"], 0),
    ("ionice", &["-c", "-n", "--class", "--classdata"], 0),
    ("nohup", &[], 0),
    ("setsid", &[], 0),
    ("stdbuf", &["-i", "-o", "-e"], 0),
    (
        "sudo",
        &[
            "-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "--user", "--group",
        ],
        0,
    ),
    ("doas", &["-u", "-C"], 0),
    ("command", &[], 0),
    ("coproc", &[], 0),
    ("builtin", &[], 0),
    ("exec", &["-a"], 0),
    ("time", &["-f", "-o"], 0),
    ("unbuffer", &[], 0),
    ("chronic", &[], 0),
    ("caffeinate", &["-t", "-w"], 0),
    ("xvfb-run", &["-s", "-n", "-e", "-w", "-p"], 0),
    ("flock", &["-w", "-E"], 1),
    (
        "xargs",
        &[
            "-I",
            "-n",
            "-P",
            "-L",
            "-d",
            "-s",
            "-E",
            "-a",
            "--max-args",
            "--max-procs",
        ],
        0,
    ),
    ("npx", &["-p", "--package"], 0),
    ("bunx", &["-p", "--package"], 0),
    ("pnpx", &["-p", "--package"], 0),
    (
        "uvx",
        &[
            "--from",
            "--with",
            "--python",
            "-p",
            "--index-url",
            "--env-file",
        ],
        0,
    ),
    ("dotenv", &["-e", "-f"], 0),
];

/// The same for programs that do it with a subcommand.
const RUNNERS: &[(&str, &[&str], &[&str], usize)] = &[
    (
        "npm",
        &["exec", "x"],
        &["-p", "--package", "-w", "--workspace"],
        0,
    ),
    ("pnpm", &["dlx", "exec"], &["--package"], 0),
    ("yarn", &["dlx", "exec"], &["-p", "--package"], 0),
    ("bun", &["x"], &["-p", "--package"], 0),
    (
        "uv",
        &["run"],
        &[
            "--with",
            "--python",
            "-p",
            "--group",
            "--extra",
            "--env-file",
            "--directory",
            "--project",
            "--package",
        ],
        0,
    ),
    ("pipx", &["run"], &["--spec", "--python"], 0),
    ("poetry", &["run"], &[], 0),
    ("pdm", &["run"], &[], 0),
    ("hatch", &["run"], &[], 0),
    ("rye", &["run"], &[], 0),
    ("pipenv", &["run"], &[], 0),
    ("bundle", &["exec"], &[], 0),
    ("conda", &["run"], &["-n", "-p"], 0),
    ("asdf", &["exec"], &[], 0),
    ("volta", &["run"], &["--node", "--npm"], 0),
    ("nix", &["run"], &[], 0),
    ("mise", &["exec", "x"], &[], 0),
    ("op", &["run"], &["--env-file", "--account"], 0),
    (
        "doppler",
        &["run"],
        &["-p", "-c", "--project", "--config", "-t"],
        0,
    ),
    (
        "infisical",
        &["run"],
        &["--env", "--projectId", "--path"],
        0,
    ),
    ("dotenvx", &["run"], &["-f", "-e"], 0),
    ("aws-vault", &["exec"], &["-d"], 1),
    ("direnv", &["exec"], &[], 1),
];

/// Programs that take a command as one quoted argument, or read one from their standard input.
const TAKES_COMMAND: &[&str] = &[
    "su",
    "runuser",
    "script",
    "ssh",
    "tmux",
    "screen",
    "watch",
    "parallel",
    "docker",
    "podman",
    "kubectl",
    "nix",
    "npx",
    "concurrently",
    "wsl",
    "cmd",
    "expect",
    "nix-shell",
    "retry",
];

/// Programs that never run their arguments. An agent's name among them is only text. `git` and
/// `gh` are not here, because some of their subcommands do.
const INERT: &[&str] = &[
    "echo",
    "printf",
    "cat",
    "which",
    "type",
    "hash",
    "test",
    "[",
    "[[",
    "ls",
    "rm",
    "cp",
    "mv",
    "mkdir",
    "rmdir",
    "touch",
    "ln",
    "chmod",
    "chown",
    "tar",
    "zip",
    "unzip",
    "curl",
    "wget",
    "jq",
    "yq",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "sed",
    "awk",
    "sort",
    "uniq",
    "head",
    "tail",
    "tee",
    "cut",
    "tr",
    "wc",
    "diff",
    "export",
    "declare",
    "local",
    "readonly",
    "typeset",
    "set",
    "unset",
    "shift",
    "return",
    "exit",
    "break",
    "continue",
    "wait",
    "cd",
    "pushd",
    "popd",
    "read",
    "case",
    "for",
    "select",
    "function",
    "true",
    "false",
    ":",
    "sleep",
    "date",
    "brew",
    "apt",
    "apt-get",
    "apk",
    "dnf",
    "yum",
    "pip",
    "pip3",
    "cargo",
    "rustup",
    "go",
    "kill",
    "pkill",
    "pgrep",
    "ps",
    "man",
    "actionlint",
    "shellcheck",
    "Write-Host",
    "Write-Output",
    "basename",
    "dirname",
    "realpath",
    "sha256sum",
    "shasum",
];

/// Task runners whose files are not read.
const TASK_RUNNERS: &[&str] = &[
    "task",
    "rake",
    "turbo",
    "nx",
    "lerna",
    "tox",
    "nox",
    "invoke",
    "poe",
    "gulp",
    "grunt",
    "mage",
    "ant",
    "mvn",
    "gradle",
    "run-parts",
];

const SHELLS: &[&str] = &[
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "fish",
    "pwsh",
    "powershell",
];

const INTERPRETERS: &[&str] = &[
    "node", "nodejs", "deno", "tsx", "ts-node", "ruby", "perl", "php", "python", "pypy", "pypy3",
    "zx", "jiti",
];

const CODE_EXTENSIONS: &[&str] = &[
    "py", "js", "mjs", "cjs", "ts", "mts", "cts", "tsx", "rb", "pl", "php",
];

const SHELL_EXTENSIONS: &[&str] = &["sh", "bash", "zsh", "ksh", "ps1", "bat", "cmd"];

/// What an import may leave out of a file's name.
const IMPORT_ENDINGS: &[&str] = &[
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".mts",
    ".tsx",
    "/index.js",
    "/index.ts",
];

/// A quoted path.
#[allow(clippy::expect_used)]
static NAMED_FILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'`]([A-Za-z0-9_@./-]*/[A-Za-z0-9_@./-]+|[A-Za-z0-9_-]+\.[a-z0-9]{2,4})["'`]"#)
        .expect("valid pattern")
});

#[allow(clippy::expect_used)]
static PYTHON_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(?:from|import)\s+(\.*[A-Za-z0-9_.]*)(?:\s+import\s+([A-Za-z0-9_, ]+))?")
        .expect("valid pattern")
});

/// Package-manager subcommands that run neither a script nor a package's program.
const PACKAGE_COMMANDS: &[&str] = &[
    "install",
    "i",
    "ci",
    "add",
    "remove",
    "rm",
    "uninstall",
    "un",
    "update",
    "up",
    "upgrade",
    "link",
    "unlink",
    "publish",
    "pack",
    "config",
    "set",
    "get",
    "cache",
    "store",
    "audit",
    "outdated",
    "why",
    "list",
    "ls",
    "init",
    "create",
    "import",
    "rebuild",
    "prune",
    "patch",
    "login",
    "logout",
    "whoami",
    "view",
    "info",
    "version",
    "versions",
    "setup",
    "env",
    "fetch",
    "dedupe",
    "deploy",
    "licenses",
    "root",
    "bin",
    "pm",
    "build",
    "help",
    "pkg",
    "global",
];

fn extension(path: &str) -> Option<&str> {
    let name = path.rsplit('/').next()?;
    name.rsplit_once('.').map(|(_, extension)| extension)
}

/// The words after a program's flags. `value_flags` take the word after them.
fn after_flags<'w>(words: &'w [String], value_flags: &[&str]) -> &'w [String] {
    let mut index = 0;
    while let Some(word) = words.get(index) {
        if !word.starts_with('-') {
            break;
        }
        index += if value_flags.contains(&word.as_str()) {
            2
        } else {
            1
        };
    }
    words.get(index..).unwrap_or_default()
}

/// The command that a wrapper such as `timeout 600 …` or `npx …` runs, if `words` is one.
fn unwrap(words: &[String]) -> Option<Vec<String>> {
    // PowerShell: `$out = claude -p x`.
    if words.len() > 2 && words[0].starts_with('$') && words[1] == "=" {
        return Some(words[2..].to_vec());
    }
    let (first, rest) = words.split_first()?;
    if KEYWORDS.contains(&first.as_str()) || shell::assignment(first).is_some() {
        return Some(rest.to_vec());
    }
    let program = agents::program_name(first);
    if let Some((_, value_flags, positional)) =
        PREFIXES.iter().find(|(name, _, _)| *name == program)
    {
        // `env -S "claude -p"` splits its argument.
        if program == "env"
            && let Some(at) = rest
                .iter()
                .position(|word| word == "-S" || word == "--split-string")
        {
            return Some(
                rest[at + 1..]
                    .iter()
                    .flat_map(|w| shell::words(w))
                    .collect(),
            );
        }
        // `command -v claude` only looks the program up.
        if program == "command"
            && rest
                .first()
                .is_some_and(|word| word == "-v" || word == "-V")
        {
            return Some(Vec::new());
        }
        let command = after_flags(rest, value_flags);
        return Some(command.get(*positional..).unwrap_or_default().to_vec());
    }
    let rest = after_flags(
        rest,
        &["-C", "--dir", "--cwd", "--filter", "-F", "--directory"],
    );
    let (subcommand, rest) = rest.split_first()?;
    // `uv tool run` is `uvx`.
    if program == "uv" && subcommand == "tool" && rest.first().is_some_and(|word| word == "run") {
        return Some([&["uvx".to_owned()], &rest[1..]].concat());
    }
    let (_, _, value_flags, positional) = RUNNERS.iter().find(|(name, subcommands, _, _)| {
        *name == program && subcommands.contains(&subcommand.as_str())
    })?;
    if matches!(
        program,
        "mise" | "op" | "doppler" | "infisical" | "dotenvx" | "aws-vault"
    ) && let Some(at) = rest.iter().position(|word| word == "--")
    {
        return Some(rest[at + 1..].to_vec());
    }
    let command = after_flags(rest, value_flags);
    Some(command.get(*positional..).unwrap_or_default().to_vec())
}

/// A short, safe way to show a command in a report.
fn show(text: &str) -> String {
    let text = secrets::mask(text.trim());
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > 80 {
        format!("`{}…`", line.chars().take(79).collect::<String>())
    } else {
        format!("`{line}`")
    }
}

/// A recipe of a Makefile or justfile.
#[derive(Debug, Default)]
struct Recipe {
    needs: Vec<String>,
    parameters: Vec<String>,
    body: String,
}

struct Tracer<'a> {
    repo: &'a Repo,
    out: Followed,
    visited: BTreeSet<String>,
    /// Directories relative paths may start from: the step's own, those it changes to, the root.
    directories: Vec<String>,
    /// The directory of the script being followed.
    beside: Option<String>,
}

/// What the commands of one script share.
struct Context<'c> {
    file: Option<&'c str>,
    assigned: Vec<String>,
    vars: &'c Vars,
    depth: usize,
}

impl<'a> Tracer<'a> {
    fn new(repo: &'a Repo, directory: &str) -> Self {
        let mut directories = vec![join("", directory).unwrap_or_default()];
        if !directories[0].is_empty() {
            directories.push(String::new());
        }
        Self {
            repo,
            out: Followed::default(),
            visited: BTreeSet::new(),
            directories,
            beside: None,
        }
    }

    fn skip(&mut self, what: &str, why: &str) {
        self.out
            .not_followed
            .insert(format!("{}: {why}", show(what)));
    }

    /// Follows a whole script. What cannot be read to its end counts as not analyzed, and an agent
    /// that a line of it seems to start is reported although the commands do not show it.
    fn script(
        &mut self,
        source: &str,
        vars: &Vars,
        file: Option<&str>,
        dialect: Option<Dialect>,
        depth: usize,
    ) {
        let before = self.out.agents.len();
        let mut open = self.read(source, vars, file, dialect.unwrap_or(Dialect::Posix), depth);
        if dialect.is_none() {
            // On a Windows runner it is PowerShell. What fits neither was not read.
            let notes = self.out.not_followed.clone();
            open = open.and(self.read(source, vars, file, Dialect::PowerShell, depth));
            self.out.not_followed = notes;
        }
        if let Some(open) = open {
            self.out.unread.insert((
                file.map(ToOwned::to_owned),
                format!("it ends inside {open}, so commands in it may have been taken for text"),
            ));
        }
        for (cli, args) in unexplained_agents(source) {
            let known = self.out.agents[before..]
                .iter()
                .filter(|agent| agent.name == cli.name)
                .map(|agent| agent.shell.clone())
                .max();
            // One that the reader found has its own arguments. Otherwise nothing is certain, and
            // what stands anywhere in the script counts.
            let elsewhere = [source.to_owned()];
            let elsewhere = if known.is_some() { &[][..] } else { &elsewhere };
            let agent = agents::agent_use(cli, &args, elsewhere, file);
            if known.is_none_or(|known| known < agent.shell) {
                self.out.agents.push(agent);
            }
        }
    }

    /// Follows commands given as text, such as the argument of `bash -c`.
    fn shell(&mut self, source: &str, vars: &Vars, file: Option<&str>, depth: usize) {
        if let Some(open) = self.read(source, vars, file, Dialect::Posix, depth) {
            self.skip(source, &format!("it ends inside {open}"));
        }
    }

    /// Reads a script and follows its commands. Returns what was still open at its end.
    fn read(
        &mut self,
        source: &str,
        vars: &Vars,
        file: Option<&str>,
        dialect: Dialect,
        depth: usize,
    ) -> Option<&'static str> {
        if depth > MAX_DEPTH {
            self.skip(source, "nested too deeply to follow");
            return None;
        }
        let mut vars = vars.clone();
        let script = shell::read_as(source, &mut vars, dialect);
        if script.cut_short {
            self.skip(file.unwrap_or(source), "too large to read all of it");
        }
        let context = Context {
            file,
            assigned: script.assigned,
            vars: &vars,
            depth,
        };
        for command in &script.commands {
            self.command(command, &context);
        }
        script.open
    }

    /// Reads commands from `file` (a package.json or a Makefile), which run in its directory.
    fn shell_beside(&mut self, file: &str, source: &str, vars: &Vars, depth: usize) {
        let before = self.directories.clone();
        let here = file.rsplit_once('/').map_or("", |(here, _)| here);
        self.directories.insert(0, here.to_owned());
        self.script(source, vars, Some(file), Some(Dialect::Posix), depth);
        self.directories = before;
    }

    fn started(&mut self, words: &[String], context: &Context<'_>) -> bool {
        let Some(cli) = agents::started_by(words) else {
            return false;
        };
        self.out.agents.push(agents::agent_use(
            cli,
            &words[1..],
            &context.assigned,
            context.file,
        ));
        true
    }

    fn command(&mut self, command: &Command, context: &Context<'_>) {
        let mut words = command.words.clone();
        for _ in 0..24 {
            if self.started(&words, context) {
                return;
            }
            match unwrap(&words) {
                Some(inner) => words = inner,
                None => break,
            }
        }
        let Some(first) = words.first().cloned() else {
            return;
        };
        let program = agents::program_name(&first).to_owned();
        let args = &words[1..];
        let deeper = context.depth + 1;
        match program.as_str() {
            "cd" | "pushd" => {
                if let Some(target) = args.iter().find(|word| !word.starts_with('-')) {
                    let moved = self
                        .directories
                        .iter()
                        .filter_map(|from| join(from, target))
                        .filter(|to| !self.directories.contains(to))
                        .collect::<BTreeSet<_>>();
                    if self.directories.len() < 32 {
                        self.directories.splice(0..0, moved);
                    }
                }
            }
            "source" | "." => {
                if let Some(path) = args.first() {
                    self.file(path, &args[1..], SHELL, context.vars, deeper);
                }
            }
            "git" => self.git(args, context),
            // `Start-Process claude -ArgumentList '-p x'`
            name if name.eq_ignore_ascii_case("start-process") => {
                let words = args.iter().filter(|word| {
                    ![
                        "-filepath",
                        "-argumentlist",
                        "-args",
                        "-wait",
                        "-nonewwindow",
                    ]
                    .contains(&word.to_ascii_lowercase().as_str())
                });
                let line = words.map(|word| word.replace(',', " ")).collect::<Vec<_>>();
                self.shell(&line.join(" "), context.vars, context.file, deeper);
            }
            "alias" => {
                for (_, command) in args.iter().filter_map(|word| word.split_once('=')) {
                    self.shell(command, context.vars, context.file, deeper);
                }
            }
            "go" | "cargo" if args.first().is_some_and(|word| word == "run") => {
                self.skip(&words.join(" "), "it runs a program that is built first");
            }
            "trap" => {
                if let Some(handler) = args.iter().find(|word| !word.starts_with('-')) {
                    self.shell(handler, context.vars, context.file, deeper);
                }
            }
            "eval" => self.shell(&args.join(" "), context.vars, context.file, deeper),
            "gh" => self.github(args, context),
            "npm" | "pnpm" | "yarn" | "bun" => self.package_manager(&program, args, context),
            "make" | "gmake" | "just" => self.recipes(&program, args, context),
            name if SHELLS.contains(&name) => self.shell_program(command, &words, context),
            name if INTERPRETERS.contains(&name) || name.starts_with("python") => {
                self.interpreter(command, &words, context);
            }
            name if INERT.contains(&name) => {}
            name if TASK_RUNNERS.contains(&name) => {
                self.skip(&words.join(" "), "this task runner's files are not read");
            }
            // A quoted command that a wrapper runs: `npx -c "claude -p"`.
            _ if words.len() == 1
                && first.contains(char::is_whitespace)
                && !first.starts_with(['$', '<']) =>
            {
                self.shell(&first, context.vars, context.file, deeper);
            }
            _ if first.starts_with('$') && self.find(&first).is_ok() => {
                self.file(&first, args, SHELL, context.vars, deeper);
            }
            _ if first.starts_with("$(") => {
                // `$(which claude) -p`
                let inner = shell::words(first.trim_start_matches("$(").trim_end_matches(')'));
                let mut resolved = inner.last().cloned().into_iter().collect::<Vec<_>>();
                resolved.extend_from_slice(args);
                if !self.started(&resolved, context) {
                    self.skip(&first, "runs what another command prints");
                }
            }
            _ if first.starts_with('$') => {
                self.skip(
                    &words.join(" "),
                    "the program is named by a value that is not in the workflow",
                );
            }
            // A flag, or the address of a package (`npx github:org/tool`).
            _ if first.starts_with('-') || (first.contains(':') && !first.contains('\\')) => {
                self.unknown(command, &program, &words, context);
            }
            _ if first.contains('/')
                || extension(&first).is_some_and(|extension| {
                    SHELL_EXTENSIONS.contains(&extension) || CODE_EXTENSIONS.contains(&extension)
                }) =>
            {
                self.file(&first, args, SHELL, context.vars, deeper);
                self.unknown(command, &program, &words, context);
            }
            _ => self.unknown(command, &program, &words, context),
        }
    }

    /// A program this scanner does not know. If an agent's name and an unattended flag are among
    /// its arguments, it counts as running that agent.
    fn unknown(
        &mut self,
        command: &Command,
        program: &str,
        words: &[String],
        context: &Context<'_>,
    ) {
        if let Some((cli, at)) = agents::started_within(words) {
            self.out.agents.push(agents::agent_use(
                cli,
                &words[at + 1..],
                &context.assigned,
                context.file,
            ));
            return;
        }
        let takes_command = TAKES_COMMAND.contains(&program);
        for word in words[1..]
            .iter()
            .filter(|word| word.contains(char::is_whitespace))
        {
            if takes_command {
                self.shell(word, context.vars, context.file, context.depth + 1);
            } else {
                // Any other program's argument is probably text. Only a whole agent command
                // counts.
                for inner in shell::read(word, &mut Vars::new()).commands {
                    if let Some((cli, 1)) =
                        agents::started_within(&[&[String::new()], &inner.words[..]].concat())
                    {
                        self.out.agents.push(agents::agent_use(
                            cli,
                            &inner.words[1..],
                            &context.assigned,
                            context.file,
                        ));
                    }
                }
            }
        }
        if takes_command && let Some(stdin) = &command.stdin {
            self.shell(stdin, context.vars, context.file, context.depth + 1);
        }
    }

    /// The commands that `git` runs: for a bisection, in submodules, between rebased commits and
    /// as an alias. Its other arguments are text.
    fn git(&mut self, args: &[String], context: &Context<'_>) {
        let deeper = context.depth + 1;
        for word in args {
            // `git config alias.ask '!claude -p'` and `git -c alias.ask='!claude -p' ask`
            let value = word
                .split_once('=')
                .map_or(word.as_str(), |(_, value)| value);
            if let Some(command) = value.strip_prefix('!') {
                self.shell(command, context.vars, context.file, deeper);
            }
        }
        match after_flags(args, &["-C", "-c", "--git-dir", "--work-tree"]) {
            [bisect, run, words @ ..] if bisect == "bisect" && run == "run" => {
                self.command(
                    &Command {
                        words: words.to_vec(),
                        ..Command::default()
                    },
                    context,
                );
            }
            [submodule, foreach, words @ ..]
                if submodule == "submodule" && foreach == "foreach" =>
            {
                let words = after_flags(words, &[]).join(" ");
                self.shell(&words, context.vars, context.file, deeper);
            }
            [rebase, words @ ..] if rebase == "rebase" => {
                for (at, word) in words.iter().enumerate() {
                    let command = match word.as_str() {
                        "-x" | "--exec" => words.get(at + 1).map(String::as_str),
                        word => word
                            .strip_prefix("--exec=")
                            .or_else(|| word.strip_prefix("-x").filter(|rest| !rest.is_empty())),
                    };
                    if let Some(command) = command {
                        self.shell(command, context.vars, context.file, deeper);
                    }
                }
            }
            _ => {}
        }
    }

    fn github(&mut self, args: &[String], context: &Context<'_>) {
        match args {
            [first, ..] if first == "copilot" => {
                self.started(args, context);
            }
            [first, second, ..] if first == "models" && second == "run" => {
                self.out.agents.push(AgentUse {
                    name: "GitHub Models".to_owned(),
                    shell: agents::Shell::None,
                    file: context.file.map(ToOwned::to_owned),
                });
            }
            _ => {}
        }
    }

    fn shell_program(&mut self, command: &Command, words: &[String], context: &Context<'_>) {
        let deeper = context.depth + 1;
        let mut index = 1;
        while let Some(word) = words.get(index) {
            let lower = word.to_ascii_lowercase();
            if matches!(lower.as_str(), "-command" | "-c") || {
                // Clustered short flags: `-lc`, `-ec`.
                word.starts_with('-')
                    && !word.starts_with("--")
                    && lower.len() <= 6
                    && word.contains('c')
            } {
                if let Some(code) = words.get(index + 1) {
                    let mut vars = context.vars.clone();
                    set_arguments(&mut vars, words.get(index + 3..).unwrap_or_default());
                    self.shell(code, &vars, context.file, deeper);
                }
                return;
            }
            if word == "--" || lower == "-file" {
                index += 1;
                break;
            }
            if !word.starts_with(['-', '+']) || word.len() == 1 {
                break;
            }
            index += if matches!(word.as_str(), "--rcfile" | "--init-file")
                || (!word.starts_with("--") && lower.ends_with('o'))
            {
                2
            } else {
                1
            };
        }
        match words.get(index).filter(|word| *word != "-") {
            Some(path) if path.starts_with("<(") => {
                self.skip(&words.join(" "), "runs what another command prints");
            }
            Some(path) => self.file(
                path,
                words.get(index + 1..).unwrap_or_default(),
                SHELL,
                context.vars,
                deeper,
            ),
            None => {
                if let Some(stdin) = &command.stdin {
                    self.shell(stdin, context.vars, context.file, deeper);
                } else if let Some(path) = &command.stdin_file {
                    self.file(path, &[], SHELL, context.vars, deeper);
                } else if command.piped {
                    self.skip(
                        &format!("| {}", words.join(" ")),
                        "runs what another command prints",
                    );
                }
            }
        }
    }

    fn interpreter(&mut self, command: &Command, words: &[String], context: &Context<'_>) {
        let mut rest = &words[1..];
        if words[0].ends_with("deno") && rest.first().is_some_and(|word| word == "run") {
            rest = &rest[1..];
        }
        while let Some((word, after)) = rest.split_first() {
            match word.as_str() {
                "-c" | "-e" | "--eval" | "-pe" | "-ne" => {
                    if let Some(code) = after.first() {
                        self.code(code, context.file, context.depth);
                    }
                    return;
                }
                "-m" if words[0].contains("py") => {
                    if self.started(after, context) {
                        return;
                    }
                    if let Some((module, args)) = after.split_first() {
                        let path = module.replace('.', "/");
                        for file in [format!("{path}.py"), format!("{path}/__main__.py")] {
                            if self.find(&file).is_ok() {
                                self.file(
                                    &file,
                                    args,
                                    Language::Code,
                                    context.vars,
                                    context.depth + 1,
                                );
                            }
                        }
                    }
                    return;
                }
                "-r" | "--require" | "--import" | "--loader" | "-W" | "-X" => {
                    rest = after.get(1..).unwrap_or_default();
                }
                "-" => {
                    rest = &[];
                }
                flag if flag.starts_with('-') => rest = after,
                path => {
                    if !self.started(rest, context) {
                        self.file(path, after, Language::Code, context.vars, context.depth + 1);
                    }
                    return;
                }
            }
        }
        if let Some(stdin) = &command.stdin {
            self.code(stdin, context.file, context.depth);
        } else if let Some(path) = &command.stdin_file {
            self.file(path, &[], Language::Code, context.vars, context.depth + 1);
        } else if command.piped {
            self.skip(
                &format!("| {}", words.join(" ")),
                "runs what another command prints",
            );
        }
    }

    /// Searches a program for agents, and follows the repository's files that it names: what it
    /// imports, and the scripts it starts. `file` is where the program is.
    fn code(&mut self, text: &str, file: Option<&str>, depth: usize) {
        self.out.agents.extend(agents::in_code(text, file));
        if self.repo.root.is_none() {
            return;
        }
        if depth >= MAX_DEPTH {
            self.skip(file.unwrap_or("code"), "nested too deeply to follow");
            return;
        }
        let here = file
            .and_then(|file| file.rsplit_once('/'))
            .map_or("", |(here, _)| here);
        let python = file.and_then(extension) == Some("py") || file.is_none();
        let mut wanted = Vec::new();
        for hit in NAMED_FILE.captures_iter(text) {
            let name = &hit[1];
            let relative = name.starts_with("./") || name.starts_with("../");
            let known = extension(name).is_some_and(|extension| {
                CODE_EXTENSIONS.contains(&extension) || SHELL_EXTENSIONS.contains(&extension)
            });
            if known {
                wanted.push(name.to_owned());
                // TypeScript imports name the JavaScript file that will be built.
                if let Some(stem) = name.strip_suffix(".js").filter(|_| relative) {
                    wanted.push(format!("{stem}.ts"));
                }
            } else if relative {
                wanted.extend(
                    IMPORT_ENDINGS
                        .iter()
                        .map(|ending| format!("{name}{ending}")),
                );
            }
        }
        if python {
            for hit in PYTHON_IMPORT.captures_iter(text) {
                let module = hit[1].trim_start_matches('.').replace('.', "/");
                if module.is_empty() {
                    // `from . import a`
                    wanted.extend(hit.get(2).into_iter().flat_map(|names| {
                        names
                            .as_str()
                            .split(',')
                            .map(|name| format!("{}.py", name.trim()))
                    }));
                } else {
                    wanted.push(format!("{module}.py"));
                    wanted.push(format!("{module}/__init__.py"));
                }
            }
        }
        let wanted = wanted.into_iter().collect::<BTreeSet<_>>();
        self.directories.insert(0, here.to_owned());
        for name in wanted {
            // What is not here is a package, a built file or no file at all.
            if self.find(&name).is_ok() {
                self.file(&name, &[], Language::Code, &Vars::new(), depth + 1);
            }
        }
        self.directories.remove(0);
    }

    /// Finds a file from any directory the script may be in. Returns its path and text.
    fn find(&self, path: &str) -> Result<(String, String), Unread> {
        let mut problem = Unread::Missing;
        // `"$(dirname "$0")/b.sh"` and `"$HERE/b.sh"` mostly name a file next to the script.
        let (path, beside) = match unknown_directory(path) {
            Some(rest) => (rest, self.beside.as_ref()),
            None => (path, None),
        };
        for directory in beside.into_iter().chain(&self.directories) {
            let Some(joined) = join(directory, path) else {
                continue;
            };
            match self.repo.read(&joined) {
                Ok(text) => return Ok((joined, text)),
                Err(Unread::NotText) => problem = Unread::NotText,
                Err(Unread::Missing) => {}
            }
        }
        Err(problem)
    }

    /// Follows a script file. `assume` is its language if neither its name nor its first line
    /// says.
    fn file(&mut self, path: &str, args: &[String], assume: Language, vars: &Vars, depth: usize) {
        if self.repo.root.is_none() {
            return;
        }
        let (path, text) = match self.find(path) {
            Ok(found) => found,
            Err(problem) => {
                let script = extension(path).is_some_and(|extension| {
                    SHELL_EXTENSIONS.contains(&extension) || CODE_EXTENSIONS.contains(&extension)
                });
                // `/usr/bin/tool` is an installed program, not a script of this repository.
                if script || !path.starts_with(['/', '~']) {
                    self.skip(
                        path,
                        match problem {
                            Unread::Missing => "not a file in this repository",
                            Unread::NotText => "not a text file, or larger than 4 MiB",
                        },
                    );
                }
                return;
            }
        };
        if !self.enter(&format!("{path} {}", args.join(" "))) {
            return;
        }
        let shebang = text
            .strip_prefix("#!")
            .and_then(|rest| rest.lines().next())
            .unwrap_or_default();
        let language = match extension(&path) {
            Some(extension) if CODE_EXTENSIONS.contains(&extension) => Language::Code,
            Some("ps1") => Language::Shell(Some(Dialect::PowerShell)),
            Some("bat" | "cmd") => Language::Shell(Some(Dialect::Cmd)),
            Some(extension) if SHELL_EXTENSIONS.contains(&extension) => SHELL,
            _ if shebang.contains("pwsh") => Language::Shell(Some(Dialect::PowerShell)),
            _ if shebang.contains("sh") => SHELL,
            _ if !shebang.is_empty() => Language::Code,
            _ => assume,
        };
        match language {
            Language::Shell(dialect) => {
                let mut vars = vars.clone();
                set_arguments(&mut vars, args);
                let directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
                let before = self.beside.replace(directory.to_owned());
                self.script(&text, &vars, Some(&path), dialect, depth);
                self.beside = before;
            }
            Language::Code => self.code(&text, Some(&path), depth),
        }
        self.out.files.push((path, text));
    }

    /// Whether to follow something, once.
    fn enter(&mut self, key: &str) -> bool {
        if self.visited.len() >= MAX_FILES {
            self.skip(key, "this step runs too many scripts to follow them all");
            return false;
        }
        self.visited.insert(key.to_owned())
    }

    fn package_manager(&mut self, program: &str, args: &[String], context: &Context<'_>) {
        let mut directory = None;
        let mut everywhere = false;
        let mut index = 0;
        while let Some(word) = args.get(index).filter(|word| word.starts_with('-')) {
            let (flag, inline) = word
                .split_once('=')
                .map_or((word.as_str(), None), |(flag, value)| (flag, Some(value)));
            let takes_value = match flag {
                "--prefix" | "-C" | "--dir" | "--cwd" => {
                    directory = inline.or_else(|| args.get(index + 1).map(String::as_str));
                    true
                }
                "--filter" | "-F" | "--workspace" | "-w" => {
                    everywhere = true;
                    // `pnpm -w` is a switch; `npm -w NAME` names a workspace.
                    !(program == "pnpm" && flag == "-w")
                }
                "-r" | "--recursive" | "--workspaces" | "-ws" => {
                    everywhere = true;
                    false
                }
                _ => false,
            };
            index += if takes_value && inline.is_none() {
                2
            } else {
                1
            };
        }
        let Some((subcommand, rest)) = args.get(index..).and_then(<[String]>::split_first) else {
            return;
        };
        everywhere |= rest.iter().any(|word| {
            ["--workspace", "--workspaces", "-w", "-ws"]
                .contains(&word.split('=').next().unwrap_or(word))
        });
        if program == "yarn" && subcommand == "workspace" {
            return self.package_manager(program, rest.get(1..).unwrap_or_default(), context);
        }
        let (name, args, explicit) = match subcommand.as_str() {
            // Without the name of a package, it runs the hooks of this one.
            "install" | "i" | "ci"
                if rest
                    .iter()
                    .all(|word| word.starts_with('-') && word != "--ignore-scripts") =>
            {
                ("install", &[][..], false)
            }
            "run" | "run-script" => {
                let rest = after_flags(rest, &["-w", "--workspace", "--filter"]);
                let Some((name, args)) = rest.split_first() else {
                    return;
                };
                (name.as_str(), args, true)
            }
            "t" | "tst" => ("test", rest, false),
            "test" if program == "bun" => return,
            name @ ("test" | "start" | "stop" | "restart") => (name, rest, false),
            _ if program == "npm" => return,
            name if PACKAGE_COMMANDS.contains(&name) => return,
            name => (name, rest, false),
        };
        let mut packages = Vec::new();
        if everywhere {
            packages.clone_from(&self.repo.packages);
        } else {
            for from in &self.directories {
                packages.extend(
                    join(from, directory.unwrap_or_default())
                        .and_then(|directory| join(&directory, "package.json")),
                );
            }
        }
        let mut found = false;
        for package in packages {
            let Some(scripts) = self
                .repo
                .read(&package)
                .ok()
                .and_then(|text| crate::config::parse_json(&text).ok())
                .map(|document: Value| document["scripts"].clone())
            else {
                continue;
            };
            let mut hooks = vec![format!("pre{name}"), name.to_owned(), format!("post{name}")];
            if name == "install" {
                hooks.push("prepare".to_owned());
            } else if scripts[name].as_str().is_none() {
                continue;
            }
            found = true;
            for hook in hooks {
                let Some(body) = scripts[&hook].as_str() else {
                    continue;
                };
                if !self.enter(&format!("{package} {hook}")) {
                    continue;
                }
                let mut line = body.to_owned();
                if hook == name {
                    for arg in args.iter().filter(|arg| *arg != "--") {
                        line.push_str(&format!(" '{}'", arg.replace('\'', "'\\''")));
                    }
                }
                self.shell_beside(&package, &line, context.vars, context.depth + 1);
                self.out.files.push((package.clone(), body.to_owned()));
            }
            if !everywhere {
                break;
            }
        }
        if found || self.repo.root.is_none() || name == "install" {
            return;
        }
        if program == "bun" && extension(name).is_some() {
            self.file(name, args, Language::Code, context.vars, context.depth + 1);
        } else if explicit {
            self.skip(
                &format!("{program} run {name}"),
                "no package.json in this repository has that script",
            );
        } else if program != "npm" && !["test", "start", "stop", "restart"].contains(&name) {
            // `yarn claude -p` runs a dependency's program.
            let words = [&[name.to_owned()], args].concat();
            self.command(
                &Command {
                    words,
                    ..Command::default()
                },
                context,
            );
        }
    }

    fn recipes(&mut self, program: &str, args: &[String], context: &Context<'_>) {
        let just = program == "just";
        let mut directory = None;
        let mut file = None;
        let mut targets = Vec::new();
        let mut vars = context.vars.clone();
        let mut index = 0;
        while let Some(word) = args.get(index) {
            index += 1;
            let value = args.get(index).map(String::as_str);
            match word.as_str() {
                "-C" | "--directory" | "-d" | "--working-directory" => {
                    directory = value;
                    index += 1;
                }
                "-f" | "--file" | "--makefile" | "--justfile" => {
                    file = value;
                    index += 1;
                }
                "-j" | "-o" | "-l"
                    if value.is_some_and(|v| v.chars().all(|c| c.is_ascii_digit())) =>
                {
                    index += 1;
                }
                flag if flag.starts_with('-') => {}
                word => match shell::assignment(word) {
                    Some((name, value)) => {
                        vars.insert(name.to_owned(), vec![value.to_owned()]);
                    }
                    None => targets.push(word.to_owned()),
                },
            }
        }
        if self.repo.root.is_none() {
            return;
        }
        if targets.is_empty() && args.iter().any(|arg| agents::HELP.contains(&arg.as_str())) {
            return;
        }
        let names: &[&str] = match (file, just) {
            (Some(_), _) => &[],
            (None, true) => &["justfile", ".justfile", "Justfile"],
            (None, false) => &["GNUmakefile", "makefile", "Makefile"],
        };
        let command = format!("{program} {}", args.join(" "));
        let found = file
            .into_iter()
            .chain(names.iter().copied())
            .find_map(|name| {
                self.find(&match directory {
                    Some(directory) => format!("{directory}/{name}"),
                    None => name.to_owned(),
                })
                .ok()
            });
        let Some((path, text)) = found else {
            self.skip(&command, "its recipes are not in this repository");
            return;
        };
        let (recipes, first) = parse_recipes(&text, just, &mut vars);
        // `just recipe a b` passes arguments; `make a b` names two targets.
        let mut arguments = Vec::new();
        if just && targets.len() > 1 {
            arguments = targets.split_off(1);
        }
        if targets.is_empty() {
            targets.extend(first);
        }
        while let Some(target) = targets.pop() {
            let Some(recipe) = recipes.get(&target) else {
                self.skip(
                    &format!("{program} {target}"),
                    &format!("{path} has no such recipe"),
                );
                continue;
            };
            if !self.enter(&format!("{path} {target} {}", arguments.join(" "))) {
                continue;
            }
            targets.extend(
                recipe
                    .needs
                    .iter()
                    .filter(|need| recipes.contains_key(*need))
                    .cloned(),
            );
            let mut vars = vars.clone();
            for (index, parameter) in recipe.parameters.iter().enumerate() {
                let (name, default) = parameter
                    .split_once('=')
                    .map_or((parameter.as_str(), None), |(name, default)| {
                        (name, Some(default.trim_matches(['"', '\''])))
                    });
                let value = if name.starts_with(['*', '+']) {
                    arguments.get(index..).unwrap_or_default().join(" ")
                } else {
                    match arguments.get(index).map(String::as_str).or(default) {
                        Some(value) => value.to_owned(),
                        None => continue,
                    }
                };
                vars.insert(
                    name.trim_start_matches(['*', '+', '$']).to_owned(),
                    vec![value],
                );
            }
            let shebang = recipe
                .body
                .trim_start()
                .strip_prefix("#!")
                .map(|rest| rest.lines().next().unwrap_or_default().to_owned());
            if shebang.is_some_and(|line| !line.contains("sh")) {
                self.code(&recipe.body, Some(&path), context.depth + 1);
            } else {
                self.shell_beside(&path, &recipe.body, &vars, context.depth + 1);
            }
            self.out.files.push((path.clone(), recipe.body.clone()));
        }
    }
}

#[allow(clippy::expect_used)]
static HERE_DOCUMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<<-?\s*\\?["']?([A-Za-z_][A-Za-z0-9_]*)"#).expect("valid pattern")
});

#[allow(clippy::expect_used)]
static OUTPUT_FILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#">\s*["']?([^\s"'<>|&;$]+)"#).expect("valid pattern"));

/// The agents that single lines of a script seem to start, each with the arguments from all of its
/// lines. Each line is read
/// on its own, so that no mistake about the lines before it can hide one. Lines that certainly
/// hold an agent's name as text are left out: comments, `echo`, and documents that `cat` prints.
fn unexplained_agents(source: &str) -> Vec<(&'static agents::Cli, Vec<String>)> {
    let mut found: Vec<(&'static agents::Cli, Vec<String>)> = Vec::new();
    if !source
        .lines()
        .any(|line| agents::in_line(line).next().is_some())
    {
        return found;
    }
    let mut document: Option<String> = None;
    let mut documents = 0;
    let mut rest = source;
    while !rest.is_empty() {
        let from_here = rest;
        let (line, after) = rest.split_once('\n').unwrap_or((rest, ""));
        rest = after;
        if let Some(end) = &document {
            if line.trim() == end {
                document = None;
            }
            continue;
        }
        // Each one looks through the rest of the script, so a hostile one gets no more.
        documents += usize::from(line.contains("<<"));
        if documents < MAX_FILES
            && let Some(hit) = HERE_DOCUMENT.captures(line)
            && rest.lines().any(|line| line.trim() == &hit[1])
            && only_text(line, true)
            // Unless the script uses the file that the document goes to.
            && !runs_output(line, rest)
        {
            document = Some(hit[1].to_owned());
            continue;
        }
        // `echo "` and `git commit -m "` whose text goes on for some lines.
        if documents < MAX_FILES && line.contains(['"', '\'']) && only_text(line, true) {
            let mut end = line.len();
            while documents < MAX_FILES
                && end < from_here.len()
                && shell::read(&from_here[..end], &mut Vars::new()).open == Some("a quote")
            {
                documents += 1;
                let next = &from_here[end + 1..];
                end += 1 + next.find('\n').unwrap_or(next.len());
            }
            if only_text(&from_here[..end], false) {
                rest = from_here.get(end + 1..).unwrap_or_default();
                continue;
            }
        }
        let mut agents = agents::in_line(line).peekable();
        if agents.peek().is_none() {
            continue;
        }
        if only_text(line, false) {
            documents += usize::from(line.contains('>'));
            // Past the limit nothing is certainly text.
            if documents < MAX_FILES && !runs_output(line, rest) {
                continue;
            }
        }
        for (cli, at) in agents {
            // Only its own arguments, not those of a command after it.
            let script = shell::read(&line[at..], &mut Vars::new());
            let own = script.commands.into_iter().next();
            let args = own
                .map(|own| own.words)
                .unwrap_or_default()
                .into_iter()
                .skip(1);
            match found.iter_mut().find(|(known, _)| known.name == cli.name) {
                Some((_, known)) => known.extend(args),
                None => found.push((cli, args.collect())),
            }
        }
    }
    found
}

/// Whether `line` writes a file that the `rest` of the script names again and so may run.
fn runs_output(line: &str, rest: &str) -> bool {
    OUTPUT_FILE.captures(line).is_some_and(|file| {
        !file[1].ends_with(".md") && !file[1].ends_with(".txt") && rest.contains(&file[1])
    })
}

/// Whether some lines, read on their own, only run programs that take an agent's name as text.
/// `open` allows a here-document that starts on it.
fn only_text(line: &str, open: bool) -> bool {
    let script = shell::read(line, &mut Vars::new());
    // What a variable holds may be run somewhere else.
    let stored = !script.assigned.is_empty() && script.commands.is_empty();
    !stored
        && (open || script.open.is_none())
        && script.commands.iter().all(|command| {
            let mut words = command.words.clone();
            for _ in 0..8 {
                match unwrap(&words) {
                    Some(inner) => words = inner,
                    None => break,
                }
            }
            words.first().is_none_or(|first| {
                let program = agents::program_name(first);
                INERT.contains(&program)
                    || ["git", "gh"].contains(&program)
                    || (agents::named(first).is_some() && agents::started_by(&words).is_none())
            })
        })
}

/// What follows the directory in a path that starts with an unknown one: `b.sh` in `$HERE/b.sh`.
fn unknown_directory(path: &str) -> Option<&str> {
    let rest = if path.starts_with("$(") {
        &path[path.rfind(')')? + 1..]
    } else if path.starts_with('$') {
        &path[path.find('/')?..]
    } else {
        return None;
    };
    rest.strip_prefix('/').filter(|rest| !rest.is_empty())
}

/// Sets `$1`, `$2`, … and `$@`.
fn set_arguments(vars: &mut Vars, args: &[String]) {
    for (index, arg) in args.iter().enumerate().take(9) {
        vars.insert((index + 1).to_string(), vec![arg.clone()]);
    }
    vars.insert("@".to_owned(), args.to_vec());
    vars.insert("*".to_owned(), args.to_vec());
}

#[allow(clippy::expect_used)]
static MAKE_VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\(([A-Za-z_][A-Za-z0-9_]*)\)|\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
        .expect("valid pattern")
});

#[allow(clippy::expect_used)]
static JUST_VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\{\{\s*([A-Za-z_][A-Za-z0-9_-]*)\s*\}\}").expect("valid pattern")
});

/// Reads a Makefile's or justfile's recipes, adding its variables to `vars`. Also returns the
/// first recipe's name, which runs when none is named.
fn parse_recipes(
    text: &str,
    just: bool,
    vars: &mut Vars,
) -> (BTreeMap<String, Recipe>, Option<String>) {
    let mut recipes: BTreeMap<String, Recipe> = BTreeMap::new();
    let mut first = None;
    let mut current: Vec<String> = Vec::new();
    if !just {
        vars.insert("MAKE".to_owned(), vec!["make".to_owned()]);
    }
    let joined = text.replace("\r\n", "\n");
    let mut lines = joined.lines();
    while let Some(line) = lines.next() {
        let indented = line.starts_with('\t') || (just && line.starts_with(' '));
        if indented {
            let line = line.trim_start().trim_start_matches(['@', '-', '+']);
            let line = if just {
                JUST_VARIABLE.replace_all(line, "$${$1}").into_owned()
            } else {
                MAKE_VARIABLE
                    .replace_all(line, "$${$1$2}")
                    .replace("$$", "$")
            };
            for name in &current {
                if let Some(recipe) = recipes.get_mut(name) {
                    recipe.body.push_str(&line);
                    recipe.body.push('\n');
                }
            }
            continue;
        }
        let mut line = line.to_owned();
        while line.ends_with('\\') {
            line.pop();
            let Some(next) = lines.next() else { break };
            line.push_str(next.trim_start());
        }
        let line = line.trim_end();
        if line.is_empty() || line.starts_with(['#', '[']) {
            continue;
        }
        if let Some((name, value)) = line.split_once(":=").or_else(|| {
            line.split_once('=')
                .filter(|(name, _)| !just && !name.contains(':'))
        }) {
            let name = name.trim().trim_end_matches(['?', ':', '+', '!']).trim();
            let value = value.trim();
            if let Some(alias) = name.strip_prefix("alias ").filter(|_| just) {
                recipes.insert(
                    alias.trim().to_owned(),
                    Recipe {
                        needs: vec![value.to_owned()],
                        ..Recipe::default()
                    },
                );
                continue;
            }
            let name = name.strip_prefix("export ").unwrap_or(name).trim();
            let value = if just {
                value.trim_matches(['"', '\'']).to_owned()
            } else {
                MAKE_VARIABLE
                    .replace_all(value, |captures: &regex::Captures<'_>| {
                        let name = captures.get(1).or_else(|| captures.get(2));
                        name.and_then(|name| vars.get(name.as_str()))
                            .map_or_else(|| captures[0].to_owned(), |items| items.join(" "))
                    })
                    .chars()
                    .take(4096)
                    .collect()
            };
            vars.insert(name.to_owned(), vec![value]);
            current.clear();
            continue;
        }
        let Some((head, needs)) = line.split_once(':') else {
            current.clear();
            continue;
        };
        let head = head
            .trim_start_matches('@')
            .split_whitespace()
            .map(ToOwned::to_owned);
        let mut needs = needs.trim_start_matches(':');
        let mut body = String::new();
        if !just && let Some((before, inline)) = needs.split_once(';') {
            needs = before;
            body = format!("{}\n", inline.trim().trim_start_matches(['@', '-', '+']));
        }
        let needs = needs
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .map(|need| need.trim_matches(['(', ')', '&']).to_owned())
            .filter(|need| !need.is_empty())
            .collect::<Vec<_>>();
        let (names, parameters) = if just {
            let mut head = head;
            (head.next().into_iter().collect(), head.collect())
        } else {
            (head.collect::<Vec<_>>(), Vec::new())
        };
        for name in &names {
            if first.is_none() && !name.starts_with('.') {
                first = Some(name.clone());
            }
            let recipe = recipes.entry(name.clone()).or_default();
            recipe.needs.extend(needs.iter().cloned());
            recipe.body.push_str(&body);
            recipe.parameters.clone_from(&parameters);
        }
        current = names;
    }
    (recipes, first)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn agent(script: &str) -> Option<String> {
        agent_in(script).map(|agent| agent.name)
    }

    #[test]
    fn finds_agents_however_they_are_started() {
        for script in [
            "claude -p x",
            "claude \\\n  -p x",
            "claude \\\n  --model y \\\n  -p x",
            "npx @anthropic-ai/claude-code -p x",
            "npx -y @anthropic-ai/claude-code@latest -p x",
            "npx --package @anthropic-ai/claude-code -- claude -p x",
            "npx -c 'claude -p x'",
            "bunx @anthropic-ai/claude-code -p x",
            "bun x @anthropic-ai/claude-code -p x",
            "pnpm dlx @anthropic-ai/claude-code -p x",
            "pnpm --silent dlx @anthropic-ai/claude-code -p x",
            "pnpm exec claude -p x",
            "yarn dlx @anthropic-ai/claude-code -p x",
            "npm exec --yes -- @anthropic-ai/claude-code -p x",
            "nix run nixpkgs#claude-code -- -p x",
            "./node_modules/.bin/claude -p x",
            "~/.local/bin/claude -p x",
            "\"$HOME/.local/bin/claude\" -p x",
            "node node_modules/@anthropic-ai/claude-code/cli.js -p x",
            "FOO=1 BAR='a b' claude -p x",
            "env -u CI FOO=1 claude -p x",
            "env -S 'claude -p x'",
            "timeout 600 claude -p x",
            "timeout -k 5 --signal KILL 10m claude -p x",
            "sudo -u runner -E nice -n 5 claude -p x",
            "nohup claude -p x &",
            "time claude -p x",
            "bash -c 'claude -p x'",
            "bash -lc \"claude -p 'x y'\"",
            "bash -euo pipefail -c 'claude -p x'",
            "sh -c 'timeout 5 npx @anthropic-ai/claude-code -p x'",
            "eval \"claude -p x\"",
            "bash <<'EOF'\nclaude -p x\nEOF",
            "echo \"$BODY\" | claude -p",
            "cat prompt.md | claude",
            "OUT=$(claude -p x)",
            "OUT=\"$(cat y | claude -p \"$(cat z)\")\"",
            "echo `claude -p x`",
            "if ! claude -p x; then exit 1; fi",
            "for i in 1 2; do claude -p x; done",
            "true && (cd app && claude -p x)",
            "CLI=claude\n$CLI -p x",
            "CMD=(npx @anthropic-ai/claude-code)\n\"${CMD[@]}\" -p x",
            "$(which claude) -p x",
            "xargs -I{} claude -p {} < list",
            "docker run --rm -v \"$PWD:/w\" image claude -p x",
            "docker run image sh -c 'claude -p x'",
            "ssh host 'claude -p x'",
            "op run --env-file .env -- claude -p x",
            "mise exec node@22 -- claude -p x",
            "some-new-wrapper --flag claude -p x",
            "& claude -p x",
            "claude `\n  -p x",
            "claude 'fix the build'",
            "find . -name '*.md' -exec claude -p {} \\;",
        ] {
            assert_eq!(
                agent(script).as_deref(),
                Some("Claude Code CLI"),
                "{script}"
            );
        }
        for (script, name) in [
            ("copilot -p x --allow-all-tools", "Copilot CLI"),
            ("npx @github/copilot -p x", "Copilot CLI"),
            ("gh copilot -p x", "Copilot CLI"),
            ("codex --model y exec x", "Codex CLI"),
            ("npx -y @openai/codex exec --full-auto x", "Codex CLI"),
            ("gemini --yolo -p x", "Gemini CLI"),
            (
                "npx https://github.com/google-gemini/gemini-cli -p x",
                "Gemini CLI",
            ),
            ("uvx --from aider-chat aider --message x", "Aider"),
            ("uv tool run --from aider-chat aider --message x", "Aider"),
            ("uvx aider-chat --yes --message x", "Aider"),
            ("python3 -m aider --message x", "Aider"),
            ("poetry run aider --message x", "Aider"),
            ("opencode run x", "OpenCode"),
            ("goose run -t x", "Goose"),
            ("cursor-agent -p x", "Cursor agent"),
            ("gh models run openai/gpt-5 x", "GitHub Models"),
        ] {
            assert_eq!(agent(script).as_deref(), Some(name), "{script}");
        }
    }

    #[test]
    fn text_about_agents_is_not_an_agent() {
        for script in [
            "echo claude is great",
            "echo 'run claude -p x'",
            "npm install -g @anthropic-ai/claude-code",
            "npm i @openai/codex && codex --version",
            "command -v claude",
            "which claude || exit 1",
            "claude --version",
            "claude mcp add x -- npx y",
            "# claude -p x",
            "docker build -t claude .",
            "git commit -m 'use claude -p x'",
            "gh issue create --body 'claude -p x'",
            "notify --text 'claude is done'",
            "mkdir -p claude",
            "goose postgres up",
            "cat > run.txt <<'EOF'\nclaude -p x\nEOF",
        ] {
            assert_eq!(agent(script), None, "{script}");
        }
    }

    #[test]
    fn reads_flags_wherever_they_are_written() {
        for script in [
            "FLAGS='--dangerously-skip-permissions'\nclaude -p x $FLAGS",
            "if [ -n \"$X\" ]; then F=--dangerously-skip-permissions; else F=; fi\nclaude -p x $F",
            "case $X in a) F=--dangerously-skip-permissions ;; *) F= ;; esac\nclaude -p x $F",
            "if x; then A=(--dangerously-skip-permissions); else A=(); fi\nclaude -p x \"${A[@]}\"",
            "ARGS=(-p x)\nARGS+=(--dangerously-skip-permissions)\nclaude \"${ARGS[@]}\"",
            "claude -p x \\\n  --allowedTools \\\n  Bash",
            "claude -p x --settings '{\"permissions\": {\"defaultMode\": \"bypassPermissions\"}}'",
            "gemini -y -p x",
            "copilot -p x --allow-all-tools",
        ] {
            let shell = agent_in(script).unwrap().shell;
            assert!(
                matches!(shell, agents::Shell::Unrestricted(_)),
                "{script}: {shell:?}"
            );
        }
    }

    #[test]
    fn reads_imports() {
        let imports = |text: &str| {
            PYTHON_IMPORT
                .captures_iter(text)
                .map(|hit| hit[1].to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            imports("import os\nfrom tools.agent import run\nfrom . import a, b\n"),
            ["os", "tools.agent", "."]
        );
        let named = NAMED_FILE
            .captures_iter("require('./a'); import x from \"../b.js\"; run(['bash', 'run.sh'])")
            .map(|hit| hit[1].to_owned())
            .collect::<Vec<_>>();
        assert_eq!(named, ["./a", "../b.js", "run.sh"]);
    }

    #[test]
    fn reads_recipes() {
        let mut vars = Vars::new();
        let (recipes, first) = parse_recipes(
            "NPX ?= npx\nCLAUDE := $(NPX) claude\n.PHONY: all\nall: triage\ntriage: setup ; @echo a\n\t@$(CLAUDE) -p $$X\n",
            false,
            &mut vars,
        );
        assert_eq!(first.as_deref(), Some("all"));
        assert_eq!(recipes["triage"].needs, ["setup"]);
        assert_eq!(recipes["triage"].body, "echo a\n${CLAUDE} -p $X\n");
        assert_eq!(vars["CLAUDE"], ["npx claude"]);
        let (recipes, _) = parse_recipes(
            "cli := \"claude\"\nalias t := triage\ntriage *args: (setup)\n    {{cli}} -p {{ args }}\n",
            true,
            &mut vars,
        );
        assert_eq!(recipes["triage"].body, "${cli} -p ${args}\n");
        assert_eq!(recipes["triage"].parameters, ["*args"]);
        assert_eq!(recipes["t"].needs, ["triage"]);
    }

    #[test]
    fn paths_never_leave_the_repository() {
        assert_eq!(join("a/b", "../c.sh").as_deref(), Some("a/c.sh"));
        assert_eq!(join("", "./x.sh").as_deref(), Some("x.sh"));
        for path in ["../x", "/etc/passwd", "~/x", "$X/y", "C:\\x"] {
            assert_eq!(join("", path), None, "{path}");
        }
    }
}
