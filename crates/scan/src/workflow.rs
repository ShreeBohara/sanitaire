//! A model of a GitHub Actions workflow: triggers, permissions, jobs and steps, with positions.

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use regex::Regex;

use crate::{
    agents::{self, AgentUse, Shell},
    follow::{self, Followed, Language, Repo},
    gate, reach,
    shell::{Dialect, Vars},
    yaml::{self, Node},
};

/// Events any GitHub user can cause, which run with the repository's secrets.
pub const UNTRUSTED_TRIGGERS: &[&str] = &[
    "issues",
    "issue_comment",
    "discussion",
    "discussion_comment",
    "pull_request_target",
    "workflow_run",
    // These run without secrets on pull requests from forks, but anyone can also comment on a
    // pull request from a branch of the repository, where they run with them.
    "pull_request_review",
    "pull_request_review_comment",
];

/// Untrusted events that run in a pull request's own cache scope. The others run in the default
/// branch's, so code they run can write cache entries every branch restores.
pub const PULL_REQUEST_CACHE_TRIGGERS: &[&str] =
    &["pull_request_review", "pull_request_review_comment"];

/// How deep local actions and reusable workflows may call each other.
const MAX_CALLS: usize = 6;

/// How many steps a workflow may grow to when the actions and workflows it calls are included.
const MAX_STEPS: usize = 5_000;

/// How many jobs a workflow may grow to, for the same reason.
const MAX_JOBS: usize = 1_000;

/// How much text including actions and workflows may add to one workflow in all.
const MAX_INCLUDED: usize = 8 * 1024 * 1024;

/// How many combinations of `matrix` values are tried.
const MAX_MATRIX: usize = 16;

/// Events raised by comments, which some workflows treat as commands (`@bot do X`).
pub const COMMENT_TRIGGERS: &[&str] = &[
    "issue_comment",
    "pull_request_review_comment",
    "discussion_comment",
];

/// A position in a file (1-based).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    /// Line.
    pub line: usize,
    /// Column.
    pub column: usize,
}

/// A `key: value` pair from `env:` or `with:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    /// The key.
    pub key: String,
    /// The value as text.
    pub value: String,
    /// Where the key is.
    pub at: Position,
}

/// A workflow trigger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trigger {
    /// The event, e.g. `issues`.
    pub event: String,
    /// Its `types:`, if it lists any.
    pub types: Vec<String>,
    /// Where it is declared.
    pub at: Position,
}

/// A `permissions:` block for the automatic `GITHUB_TOKEN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Permissions {
    /// No block: the token gets the repository's default, which may include write access.
    Unspecified,
    /// `read-all`.
    ReadAll,
    /// `write-all`.
    WriteAll,
    /// Explicit scopes, each `read`, `write` or `none`.
    Scopes(BTreeMap<String, String>),
}

impl Permissions {
    /// How much text it holds.
    fn size(&self) -> usize {
        match self {
            Self::Scopes(scopes) => scopes
                .iter()
                .map(|(key, value)| key.len() + value.len())
                .sum(),
            _ => 0,
        }
    }

    fn parse(node: Option<&Node>) -> Self {
        let Some(node) = node else {
            return Self::Unspecified;
        };
        match node.text().as_deref() {
            Some("read-all") => return Self::ReadAll,
            Some("write-all") => return Self::WriteAll,
            _ => {}
        }
        Self::Scopes(
            node.entries()
                .iter()
                .map(|entry| (entry.key.clone(), entry.value.text().unwrap_or_default()))
                .collect(),
        )
    }

    /// Scopes with write access (`all` for `write-all`).
    #[must_use]
    pub fn writes(&self) -> Vec<String> {
        match self {
            Self::WriteAll => vec!["all".to_owned()],
            Self::Scopes(scopes) => scopes
                .iter()
                .filter(|(_, level)| level.as_str() == "write")
                .map(|(scope, _)| scope.clone())
                .collect(),
            Self::Unspecified | Self::ReadAll => Vec::new(),
        }
    }

    /// Whether the token can post comments, which can trigger other workflows only through a
    /// different credential (events created with `GITHUB_TOKEN` do not start workflows).
    #[must_use]
    pub fn can_comment(&self) -> bool {
        let writes = self.writes();
        writes.iter().any(|scope| {
            matches!(
                scope.as_str(),
                "all" | "issues" | "pull-requests" | "discussions"
            )
        })
    }
}

/// One step of a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Position in the job, starting at 1.
    pub index: usize,
    /// `id:`.
    pub id: Option<String>,
    /// `name:`.
    pub name: Option<String>,
    /// `uses:`.
    pub uses: Option<String>,
    /// `run:`.
    pub run: Option<String>,
    /// `with:` inputs.
    pub with: Vec<Pair>,
    /// `env:`.
    pub env: Vec<Pair>,
    /// `if:`, after those of the calls that lead to it.
    pub conditions: Vec<String>,
    /// `shell:`.
    pub shell: Option<String>,
    /// `working-directory:`.
    pub directory: Option<String>,
    /// The directory of the local action the step belongs to, if it does.
    pub action: Option<String>,
    /// What `run:` starts, once followed.
    pub runs: Followed,
    /// Where the step starts.
    pub at: Position,
}

impl Step {
    /// A short label: the name, the action, or the step number.
    #[must_use]
    pub fn label(&self) -> String {
        self.name
            .clone()
            .or_else(|| self.uses.clone())
            .unwrap_or_else(|| format!("step {}", self.index))
    }

    /// The AI agent this step runs, if any. Of several, the one with the most shell access.
    #[must_use]
    pub fn agent(&self) -> Option<AgentUse> {
        let mut inputs = self
            .with
            .iter()
            .map(|pair| (pair.key.clone(), pair.value.clone()))
            .collect::<Vec<_>>();
        self.uses
            .as_deref()
            .and_then(|uses| {
                agents::action_agent(uses)
                    .map(ToOwned::to_owned)
                    .or_else(|| {
                        let (name, given) = self.wrapped_agent()?;
                        inputs = given;
                        Some(name)
                    })
                    .or_else(|| self.unlisted_agent(uses))
            })
            .map(|name| AgentUse {
                shell: agents::shell_of_action(&name, &inputs),
                name,
                file: None,
            })
            .into_iter()
            .chain(self.runs.agents.iter().cloned())
            .reduce(
                |best, next| {
                    if next.shell > best.shell { next } else { best }
                },
            )
    }

    /// The agent action that another action runs, such as one that retries: its name is an input,
    /// and its own inputs are text in another.
    fn wrapped_agent(&self) -> Option<(String, Vec<(String, String)>)> {
        let name = self.with.iter().find_map(|pair| {
            let value = pair.value.trim();
            (value.contains('/') && value.contains('@') && !value.contains(char::is_whitespace))
                .then(|| agents::action_agent(value))?
        })?;
        let inputs = self.wrapped_inputs().and_then(Result::ok);
        let inputs = pairs(inputs.as_ref()).into_iter();
        let inputs = inputs.map(|pair| (pair.key, pair.value));
        Some((name.to_owned(), inputs.collect()))
    }

    /// The inputs of the action that another action runs, or why they cannot be read.
    fn wrapped_inputs(&self) -> Option<Result<Node, String>> {
        let mut with = self.with.iter();
        let inputs = with.find(|pair| pair.key.eq_ignore_ascii_case("with"))?;
        Some(yaml::parse(&inputs.value))
    }

    /// Whether the step may leave the secrets it gets on the runner. Of an action that is not known
    /// to only use them, it is assumed.
    fn leaves_secrets(&self) -> bool {
        let Some(uses) = self.uses.as_deref().map(str::to_ascii_lowercase) else {
            let names = self
                .env
                .iter()
                .filter(|pair| pair.value.contains("${{"))
                .map(|pair| pair.key.as_str())
                .collect::<Vec<_>>();
            let run = self.run.as_deref().unwrap_or_default();
            return self.runs.keeps || reach::keeps_one_of(run, &names);
        };
        let input = |name: &str| self.with.iter().find(|pair| pair.key == name);
        if uses.starts_with("actions/checkout@") {
            return input("persist-credentials").is_none_or(|pair| pair.value != "false");
        }
        if uses.starts_with("actions/github-script@") {
            return self.runs.keeps || self.texts().any(|(text, _)| reach::keeps(text));
        }
        !["app-token", "slack", "discord", "notif", "comment"]
            .iter()
            .any(|word| uses.contains(word))
    }

    /// Whether the step makes something public, such as a comment.
    fn posts(&self) -> bool {
        self.uses
            .as_deref()
            .is_some_and(|uses| uses.contains("comment"))
            || self.runs.posts
            || self.texts().any(|(text, _)| reach::posts(text))
    }

    /// The input that lets accounts without write access start an agent action that otherwise
    /// refuses them, if there is one.
    #[must_use]
    pub fn opening_input(&self) -> Option<&str> {
        self.with
            .iter()
            .find(|pair| {
                !["", "false"].contains(&pair.value.trim())
                    && [
                        "allowed_non_write_users",
                        "allowed_bots",
                        "allow-users",
                        "allow-bots",
                        "allow-bot-users",
                    ]
                    .iter()
                    .any(|name| pair.key.eq_ignore_ascii_case(name))
            })
            .map(|pair| pair.key.as_str())
    }

    /// Whether the step is an action that checks that whoever caused `event` can write to the
    /// repository, before it starts its agent. A copy of one may not, and neither does Anthropic's
    /// base action.
    ///
    /// - Anthropic's: `docs/security.md` there. Older versions do not check `workflow_run`.
    /// - Codex: `action.yml` there runs `check-write-access` on every event, for `GITHUB_ACTOR`.
    ///   Who that is on `workflow_run` is not documented well enough to count on.
    /// - OpenCode: `assertPermissions` in `github.ts` there, for these events only, not for scheduled
    ///   and manual runs. The check exists only in version 1. The action installs the newest
    ///   version, and version 2 has no GitHub command that was found.
    #[must_use]
    pub fn checks_access(&self, event: &str) -> bool {
        const CLAUDE: &str = "anthropics/claude-code-action";
        const CODEX: &str = "openai/codex-action";
        const OPENCODE: [&str; 2] = ["anomalyco/opencode/github", "sst/opencode/github"];
        let checked = match event {
            "issues" | "issue_comment" | "pull_request_review_comment" => {
                self.uses_action(&[CLAUDE, CODEX, OPENCODE[0], OPENCODE[1]])
            }
            "pull_request_target" | "pull_request_review" => self.uses_action(&[CLAUDE, CODEX]),
            "discussion" | "discussion_comment" => self.uses_action(&[CODEX]),
            _ => false,
        };
        checked && self.runs.agents.is_empty()
    }

    /// An action this scanner has no name for, but which takes a prompt and a model provider's
    /// key: whatever it is called, it hands the prompt to a model.
    fn unlisted_agent(&self, uses: &str) -> Option<String> {
        let prompt = self.with.iter().any(|pair| {
            pair.key
                .to_ascii_lowercase()
                .replace('-', "_")
                .contains("prompt")
        });
        let model_key = self
            .texts()
            .any(|(text, _)| secrets_in(text).iter().any(|name| is_model_secret(name)));
        (!uses.starts_with("./") && prompt && model_key)
            .then(|| format!("The AI action `{}`", uses.split('@').next().unwrap_or(uses)))
    }

    /// The shell access the step grants its agent.
    #[must_use]
    pub fn agent_shell(&self) -> Shell {
        self.agent().map_or(Shell::None, |agent| agent.shell)
    }

    /// Every text of the step that an expression can appear in.
    pub fn texts(&self) -> impl Iterator<Item = (&str, Position)> {
        self.with
            .iter()
            .chain(self.env.iter())
            .map(|pair| (pair.value.as_str(), pair.at))
            .chain(self.run.as_deref().map(|run| (run, self.at)))
    }

    fn uses_action(&self, prefixes: &[&str]) -> bool {
        self.uses.as_deref().is_some_and(|uses| {
            let action = uses.split('@').next().unwrap_or(uses).to_ascii_lowercase();
            prefixes.iter().any(|prefix| action == *prefix)
        })
    }

    /// Whether the step restores something from the Actions cache.
    #[must_use]
    pub fn restores_cache(&self) -> bool {
        if self.uses_action(&[
            "actions/cache",
            "actions/cache/restore",
            "swatinem/rust-cache",
        ]) {
            return true;
        }
        let input = |key: &str| {
            self.with
                .iter()
                .find(|pair| pair.key == key)
                .map(|pair| pair.value.trim().to_ascii_lowercase())
        };
        let setup = self
            .uses
            .as_deref()
            .is_some_and(|uses| uses.to_ascii_lowercase().starts_with("actions/setup-"));
        (setup && input("cache").is_some_and(|value| !value.is_empty() && value != "false"))
            || (self.uses_action(&["astral-sh/setup-uv"])
                && input("enable-cache").is_some_and(|value| value == "true"))
            || self.with.iter().any(|pair| pair.value.contains("type=gha"))
    }

    /// The publishing command the step runs, if it publishes a package.
    #[must_use]
    pub fn publishes(&self) -> Option<String> {
        if self.uses_action(&["pypa/gh-action-pypi-publish"]) {
            return Some("pypa/gh-action-pypi-publish".to_owned());
        }
        let run = self.run.as_deref()?;
        PUBLISH.find(run).map(|hit| hit.as_str().trim().to_owned())
    }
}

/// A job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// The job's key.
    pub id: String,
    /// `permissions:`, if the job sets its own.
    pub permissions: Option<Permissions>,
    /// `env:`.
    pub env: Vec<Pair>,
    /// `if:`, after those of the calls that lead to it.
    pub conditions: Vec<String>,
    /// `needs:`, the jobs that have to succeed for this one to start. There are none if its `if:`
    /// asks how they ended, since it then starts whatever became of them.
    pub needs: Vec<String>,
    /// Steps, in order. Those of the local actions a step uses come right after it.
    pub steps: Vec<Step>,
    /// `uses:` for a call to a reusable workflow.
    pub uses: Option<String>,
    /// `with:` inputs of that call.
    pub with: Vec<Pair>,
    /// `secrets:` of that call.
    pub secrets: Vec<Pair>,
    /// `strategy.matrix`: the values of each key.
    pub matrix: Vec<(String, Vec<String>)>,
    /// `defaults.run.working-directory`.
    pub directory: Option<String>,
    /// `defaults.run.shell`.
    pub shell: Option<String>,
    /// The shell that `runs-on:` implies, if it is known.
    pub runner: Option<Dialect>,
    /// Where the job starts.
    pub at: Position,
}

/// A parsed workflow file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workflow {
    /// Path relative to the scanned root, with forward slashes.
    pub path: String,
    /// `name:`.
    pub name: Option<String>,
    /// Triggers, in order.
    pub triggers: Vec<Trigger>,
    /// Workflow-level `permissions:`.
    pub permissions: Permissions,
    /// Workflow-level `env:`.
    pub env: Vec<Pair>,
    /// Jobs, in order. Those of the local reusable workflows a job calls come right after it.
    pub jobs: Vec<Job>,
    /// Defaults of its `workflow_call` inputs, if it can be called.
    pub inputs: BTreeMap<String, String>,
    /// `defaults.run.working-directory`.
    pub directory: Option<String>,
    /// `defaults.run.shell`.
    pub shell: Option<String>,
    /// How long the file is.
    pub size: usize,
    /// What it calls that is not in the repository or was not followed: where, and what.
    pub not_followed: Vec<(Position, String)>,
    /// Scripts it runs that could not be read to their end: the file, and why.
    pub unread: BTreeSet<(String, String)>,
}

fn at(node: &Node) -> Position {
    Position {
        line: node.line,
        column: node.column,
    }
}

fn pairs(node: Option<&Node>) -> Vec<Pair> {
    node.map(|node| {
        node.entries()
            .iter()
            .map(|entry| Pair {
                key: entry.key.clone(),
                value: entry.value.text().unwrap_or_default(),
                at: Position {
                    line: entry.line,
                    column: entry.column,
                },
            })
            .collect()
    })
    .unwrap_or_default()
}

fn text(node: &Node, key: &str) -> Option<String> {
    node.get(key).and_then(Node::text)
}

/// The scalars of a sequence, or a lone scalar.
fn list(node: &Node) -> Vec<String> {
    match node.text() {
        Some(text) => vec![text],
        None => node.items().iter().filter_map(Node::text).collect(),
    }
}

/// `defaults.run.<key>` of a workflow or a job.
fn run_default(node: &Node, key: &str) -> Option<String> {
    text(node.get("defaults")?.get("run")?, key)
}

/// The values each `matrix` key can take, those under `include` too.
fn needs(job: &Node) -> Vec<String> {
    let condition = text(job, "if").unwrap_or_default().to_ascii_lowercase();
    let condition = condition.split_whitespace().collect::<String>();
    let asks = ["always(", "failure(", "cancelled("]
        .iter()
        .any(|status| condition.contains(status));
    match job.get("needs") {
        Some(needs) if !asks => needs.text().map_or_else(|| list(needs), |need| vec![need]),
        _ => Vec::new(),
    }
}

fn matrix(job: &Node) -> Vec<(String, Vec<String>)> {
    let Some(matrix) = job.get("strategy").and_then(|node| node.get("matrix")) else {
        return Vec::new();
    };
    let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in matrix.entries() {
        if entry.key == "include" {
            for item in entry.value.items().iter().flat_map(Node::entries) {
                values
                    .entry(item.key.clone())
                    .or_default()
                    .extend(item.value.text());
            }
        } else if entry.key != "exclude" {
            values
                .entry(entry.key.clone())
                .or_default()
                .extend(list(&entry.value));
        }
    }
    values.into_iter().collect()
}

/// The `default:` of each input of an action or a reusable workflow.
fn defaults(inputs: Option<&Node>) -> BTreeMap<String, String> {
    inputs
        .map(Node::entries)
        .unwrap_or_default()
        .iter()
        .map(|entry| {
            (
                entry.key.to_ascii_lowercase(),
                text(&entry.value, "default").unwrap_or_default(),
            )
        })
        .collect()
}

fn steps(node: &Node) -> Vec<Step> {
    node.items()
        .iter()
        .enumerate()
        .map(|(index, step)| Step {
            index: index + 1,
            id: text(step, "id"),
            name: text(step, "name"),
            uses: text(step, "uses"),
            run: text(step, "run"),
            with: pairs(step.get("with")),
            env: pairs(step.get("env")),
            conditions: text(step, "if").into_iter().collect(),
            shell: text(step, "shell"),
            directory: text(step, "working-directory"),
            action: None,
            runs: Followed::default(),
            at: at(step),
        })
        .collect()
}

/// What is left of `MAX_INCLUDED`, shared by everything one workflow includes.
struct Budget(Cell<usize>);

impl Budget {
    /// Takes `size` from what is left. Once something did not fit, nothing does.
    fn take(&self, size: usize) -> bool {
        let left = self.0.get().checked_sub(size);
        self.0.set(left.unwrap_or(0));
        left.is_some()
    }

    fn is_spent(&self) -> bool {
        self.0.get() == 0
    }
}

fn size(pairs: &[Pair], conditions: &[String]) -> usize {
    let pairs = pairs.iter().map(|pair| pair.key.len() + pair.value.len());
    pairs.chain(conditions.iter().map(String::len)).sum()
}

/// `text` with every `<context>.NAME` in its expressions replaced by the caller's value. GitHub
/// ignores the case of both names; `values` has lowercase keys.
fn fill(text: &str, context: &str, values: &BTreeMap<String, String>, budget: &Budget) -> String {
    if !text.contains("${{") || values.is_empty() {
        return text.to_owned();
    }
    EXPRESSION
        .replace_all(text, |captures: &regex::Captures<'_>| {
            let inner = captures[1].trim();
            if let Some(value) = inner
                .split_once('.')
                .filter(|(name, _)| name.eq_ignore_ascii_case(context))
                .and_then(|(_, name)| values.get(&name.to_ascii_lowercase()))
            {
                return if budget.take(value.len()) {
                    value.clone()
                } else {
                    captures[0].to_owned()
                };
            }
            format!("${{{{ {} }}}}", fill_bare(inner, context, values, budget))
        })
        .into_owned()
}

/// The same inside an expression, where the value has to be an expression too.
fn fill_bare(
    inner: &str,
    context: &str,
    values: &BTreeMap<String, String>,
    budget: &Budget,
) -> String {
    REFERENCE
        .replace_all(inner, |captures: &regex::Captures<'_>| {
            let value = values
                .get(&captures[2].to_ascii_lowercase())
                .filter(|_| captures[1].eq_ignore_ascii_case(context))
                // Quoting can double it.
                .filter(|value| budget.take(2 * value.len()));
            match value {
                Some(value) => {
                    let trimmed = value.trim();
                    match trimmed
                        .strip_prefix("${{")
                        .and_then(|rest| rest.strip_suffix("}}"))
                        .filter(|expression| !expression.contains("}}"))
                    {
                        Some(expression) => format!("({})", expression.trim()),
                        None if matches!(trimmed, "true" | "false") => trimmed.to_owned(),
                        None => format!("'{}'", value.replace('\'', "''")),
                    }
                }
                None => captures[0].to_owned(),
            }
        })
        .into_owned()
}

/// An `if:` with the caller's inputs in place. It is an expression with or without `${{ }}`.
fn fill_condition(text: &str, inputs: &BTreeMap<String, String>, budget: &Budget) -> String {
    if gate::always_true(text) {
        // Filled in, it could look like an expression.
        text.to_owned()
    } else if text.contains("${{") {
        fill(text, "inputs", inputs, budget)
    } else {
        fill_bare(text, "inputs", inputs, budget)
    }
}

impl Pair {
    fn filled(&self, fill: &impl Fn(&str) -> String, at: Option<Position>) -> Self {
        Self {
            key: self.key.clone(),
            value: fill(&self.value),
            at: at.unwrap_or(self.at),
        }
    }
}

impl Step {
    /// Puts a caller's values in place, and moves the step to where the caller is.
    fn fill(
        &mut self,
        fill: &impl Fn(&str) -> String,
        inputs: &BTreeMap<String, String>,
        budget: &Budget,
        at: Position,
    ) {
        for pair in self.with.iter_mut().chain(&mut self.env) {
            *pair = pair.filled(fill, Some(at));
        }
        for text in [&mut self.run, &mut self.directory].into_iter().flatten() {
            *text = fill(text);
        }
        for condition in &mut self.conditions {
            *condition = fill_condition(condition, inputs, budget);
        }
        self.at = at;
    }

    /// Works out what `run:` starts, trying the values a matrix gives.
    fn follow<'p>(
        &mut self,
        repo: &Repo,
        env: impl Iterator<Item = &'p Pair>,
        matrix: &[(String, Vec<String>)],
        shell: Option<&str>,
        runner: Option<Dialect>,
        directory: Option<&str>,
    ) {
        let script = |pair: &&Pair| pair.key == "script";
        let is_script_action = self.uses_action(&["actions/github-script"]);
        let mut handed_over = false;
        let (source, code) = match (&self.run, self.with.iter().find(script)) {
            (Some(run), _) => (run.clone(), false),
            (None, Some(script)) if is_script_action => (script.value.clone(), true),
            _ if self.hands_over_commands() => {
                handed_over = true;
                let commands = self.with.iter().filter(|pair| holds_command(&pair.key));
                let commands = commands.map(|pair| pair.value.as_str()).collect::<Vec<_>>();
                (commands.join("\n"), false)
            }
            _ => match self
                .uses
                .as_deref()
                .and_then(|uses| uses.strip_prefix("docker://"))
            {
                // A step that is a container runs what `docker run` would.
                Some(image) => {
                    let input = |name: &str| {
                        self.with
                            .iter()
                            .find(|pair| pair.key == name)
                            .map_or("", |pair| pair.value.as_str())
                    };
                    let command = [input("entrypoint"), input("args")].join(" ");
                    (format!("docker run {image} {command}"), false)
                }
                None => return,
            },
        };
        self.runs = Followed::default();
        let named = self.shell.as_deref().or(shell);
        let shell = named.unwrap_or("bash");
        let language = if code && self.id.is_none() {
            Language::GitHubScript
        } else if code
            || ["python", "node", "perl", "ruby"]
                .iter()
                .any(|name| shell.contains(name))
        {
            Language::Code
        } else {
            Language::Shell(match named {
                Some(name) if name.contains("pwsh") || name.contains("powershell") => {
                    Some(Dialect::PowerShell)
                }
                Some(name) if name.contains("cmd") => Some(Dialect::Cmd),
                Some(_) => Some(Dialect::Posix),
                None => runner,
            })
        };
        let directory = self
            .directory
            .as_deref()
            .or(directory)
            .unwrap_or_default()
            .replace("${{ github.workspace }}", ".");
        // Each combination of the matrix goes through all of its keys.
        if !repo.spend(matrix.len() * (64 + source.len() / 16)) {
            return;
        }
        let entry = |pair: &Pair| (pair.key.clone(), vec![pair.value.clone()]);
        let mut vars: Vars = env.map(entry).chain(self.env.iter().map(entry)).collect();
        for name in ["GITHUB_WORKSPACE", "github.workspace"] {
            vars.insert(name.to_owned(), vec![".".to_owned()]);
        }
        if let Some(action) = &self.action {
            for name in ["GITHUB_ACTION_PATH", "github.action_path"] {
                vars.insert(name.to_owned(), vec![format!("./{action}")]);
            }
        }
        let used = |name: &str| source.contains(&format!("matrix.{name}"));
        let combinations = matrix
            .iter()
            .filter(|(name, values)| used(name) && !values.is_empty())
            .fold(1, |all: usize, (_, values)| {
                all.saturating_mul(values.len())
            });
        if combinations > MAX_MATRIX {
            self.runs.not_followed.insert(format!(
                "its matrix makes {combinations} different commands, and only {MAX_MATRIX} were \
                 tried"
            ));
        }
        for round in 0..combinations.min(MAX_MATRIX) {
            // Every combination if there are few. Otherwise as many values of each key as fit.
            let mut place = 1;
            for (name, values) in matrix.iter().filter(|(_, values)| !values.is_empty()) {
                let at = if combinations > MAX_MATRIX {
                    round
                } else {
                    round / place
                };
                if used(name) {
                    place *= values.len();
                }
                vars.insert(
                    format!("matrix.{name}"),
                    vec![values[at % values.len()].clone()],
                );
            }
            self.runs
                .merge(follow::follow(repo, &source, language, &vars, &directory));
        }
        if handed_over {
            self.runs.merge(self.agents_in_inputs(repo));
            // The action decides what language its input is in, so this need not be a shell script.
            for (_, why) in std::mem::take(&mut self.runs.unread) {
                self.runs.merge(follow::follow(
                    repo,
                    &source,
                    Language::Code,
                    &vars,
                    &directory,
                ));
                self.runs.not_followed.insert(format!(
                    "the command given to `{}` could not be read as a shell script ({why})",
                    self.uses.as_deref().unwrap_or_default()
                ));
            }
        }
    }

    /// Whether the step uses an action from elsewhere that this scanner knows nothing about. It
    /// may run the commands it is given.
    fn hands_over_commands(&self) -> bool {
        self.uses.as_deref().is_some_and(|uses| {
            !uses.starts_with("./")
                && !uses.starts_with("docker://")
                && agents::action_agent(uses).is_none()
        })
    }

    /// Agents that single lines of the other inputs seem to start. Text for people is left out.
    fn agents_in_inputs(&self, repo: &Repo) -> Followed {
        let mut found = Followed::default();
        for pair in &self.with {
            let words = key_words(&pair.key);
            if !holds_command(&pair.key) && !words.iter().any(|word| PROSE.contains(&word.as_str()))
            {
                found
                    .agents
                    .extend(follow::agents_in_lines(repo, &pair.value));
            }
        }
        found
    }
}

/// Words in the names of inputs that hold text for people or models.
const PROSE: &[&str] = &[
    "body",
    "changelog",
    "comment",
    "description",
    "instructions",
    "message",
    "notes",
    "prompt",
    "summary",
    "text",
    "title",
];

/// The words of an input's name, in lowercase: `runCmd` and `run-cmd` are `run` and `cmd`.
fn key_words(key: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut lower = false;
    for c in key.chars() {
        if !c.is_ascii_alphanumeric() || (lower && c.is_ascii_uppercase()) {
            words.push(String::new());
        }
        lower = c.is_ascii_lowercase();
        if let Some(word) = words.last_mut()
            && c.is_ascii_alphanumeric()
        {
            word.push(c.to_ascii_lowercase());
        }
    }
    words
}

/// The default shell of the runner that `runs-on:` names, if the name tells.
fn runner_shell(node: &Node) -> Option<Dialect> {
    let labels = node
        .strings()
        .iter()
        .map(|(label, _)| label.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    if labels.contains("${{") {
        None
    } else if labels.contains("windows") {
        Some(Dialect::PowerShell)
    } else {
        ["ubuntu", "macos", "linux"]
            .iter()
            .any(|name| labels.contains(name))
            .then_some(Dialect::Posix)
    }
}

/// Whether an action's input holds a command, going by its name: `command`, `runCmd`, `script`,
/// `on_retry_command`, `inlineScript`.
fn holds_command(key: &str) -> bool {
    key_words(key).iter().any(|word| {
        matches!(
            word.as_str(),
            "run" | "exec" | "execute" | "commands" | "scripts"
        ) || ["command", "cmd", "script"]
            .iter()
            .any(|end| word.ends_with(end))
            && !["typescript", "javascript", "transcript"].contains(&word.as_str())
    })
}

/// Adds `step`, and the steps of the local action it uses with its inputs in place.
fn include_step(
    step: Step,
    repo: &Repo,
    depth: usize,
    total: &mut usize,
    budget: &Budget,
    out: &mut Vec<Step>,
    not_followed: &mut Vec<(Position, String)>,
) {
    *total += 1;
    let Some(path) = step
        .uses
        .as_deref()
        .filter(|uses| agents::action_agent(uses).is_none())
        .and_then(|uses| uses.strip_prefix("./"))
        .map(|path| path.trim_end_matches('/').to_owned())
    else {
        out.push(step);
        return;
    };
    let uses = format!("`./{path}`");
    let at = step.at;
    let mut skip = |why: &str| not_followed.push((at, format!("{uses}: {why}")));
    if depth >= MAX_CALLS || *total > MAX_STEPS || budget.is_spent() {
        skip("local actions use each other too deeply or too often");
        out.push(step);
        return;
    }
    let source = ["action.yml", "action.yaml"]
        .iter()
        .find_map(|name| repo.read(&format!("{path}/{name}")).ok());
    if !budget.take(source.as_ref().map_or(0, |source| source.len())) {
        skip("it includes too much to read all of it");
        out.push(step);
        return;
    }
    let action = match source.as_deref().map(yaml::parse) {
        Some(Ok(action)) => action,
        Some(Err(why)) => {
            skip(&format!("its action.yml could not be read ({why})"));
            out.push(step);
            return;
        }
        None => {
            skip("that action is not in this repository");
            out.push(step);
            return;
        }
    };
    let mut inputs = defaults(action.get("inputs"));
    inputs.extend(
        step.with
            .iter()
            .map(|pair| (pair.key.to_ascii_lowercase(), pair.value.clone())),
    );
    let runs = action.get("runs");
    let using = runs
        .and_then(|runs| text(runs, "using"))
        .unwrap_or_default();
    if using.starts_with("node") {
        let mut step = step;
        for key in ["pre", "main", "post"] {
            if let Some(file) = runs.and_then(|runs| text(runs, key)) {
                step.runs.merge(follow::follow_file(repo, &file, &path));
            }
        }
        out.push(step);
        return;
    }
    if using != "composite" {
        skip("it runs in a container");
        out.push(step);
        return;
    }
    let outer = step.clone();
    // An action's inputs are text, and the text `false` counts as true.
    let texts = inputs
        .iter()
        .map(|(name, value)| {
            let value = match value.as_str() {
                "true" | "false" => format!("${{{{ '{value}' }}}}"),
                _ => value.clone(),
            };
            (name.clone(), value)
        })
        .collect();
    // Everything each inner step gets a copy of.
    let inherited = size(&outer.env, &outer.conditions) + outer.label().len() + path.len();
    out.push(step);
    for mut inner in runs
        .and_then(|runs| runs.get("steps"))
        .map(steps)
        .unwrap_or_default()
    {
        if *total > MAX_STEPS || !budget.take(inherited) {
            not_followed.push((
                at,
                format!("{uses}: it includes too much to read all of it"),
            ));
            return;
        }
        let fill = |text: &str| fill(text, "inputs", &inputs, budget);
        inner.fill(&fill, &texts, budget, outer.at);
        inner.name = Some(format!("{} › {}", outer.label(), inner.label()));
        inner.index = outer.index;
        inner.action = Some(path.clone());
        inner.env = outer.env.iter().chain(&inner.env).cloned().collect();
        inner.conditions = outer
            .conditions
            .iter()
            .chain(&inner.conditions)
            .cloned()
            .collect();
        include_step(inner, repo, depth + 1, total, budget, out, not_followed);
    }
}

impl Job {
    /// Counts the agents in scripts that one step writes and a later one may run.
    fn start_written(&mut self, repo: &Repo) {
        for at in 0..self.steps.len() {
            let written = std::mem::take(&mut self.steps[at].runs.written);
            for (files, agent) in written {
                let started = self.steps[at + 1..].iter().any(|step| {
                    let texts = step.texts().map(|(text, _)| text);
                    let texts = texts.chain(step.uses.as_deref()).collect::<Vec<_>>();
                    let text = texts.join("\n");
                    // Past the limit nobody can tell.
                    !repo.spend(files.len() * (64 + text.len()))
                        || (!step.uses_action(&["actions/upload-artifact"])
                            && follow::may_run(&files, &text))
                });
                if started {
                    self.steps[at].runs.agents.push(agent);
                }
            }
        }
    }

    /// About how much work it is to look for its secrets, in units of [`Repo::spend`].
    #[must_use]
    pub fn work(&self) -> usize {
        let texts = self.steps.iter().flat_map(Step::texts);
        let size = texts.map(|(text, _)| text.len()).sum::<usize>();
        (64 + size / 32) * (32 + self.steps.len())
    }
}

impl Workflow {
    /// Parses a workflow file, and works out what its own text starts.
    ///
    /// # Errors
    /// Returns a message if the file is not valid YAML or not a workflow.
    pub fn parse(path: &str, source: &str) -> Result<Self, String> {
        let mut workflow = Self::read(path, &yaml::parse(source)?, source.len())?;
        workflow.follow_steps(&Repo::default());
        Ok(workflow)
    }

    /// Reads a workflow file of `size` bytes. [`Workflow::follow`] works out what it starts.
    ///
    /// # Errors
    /// Returns a message if the file is not a workflow.
    pub fn read(path: &str, root: &Node, size: usize) -> Result<Self, String> {
        let on = root
            .entries()
            .iter()
            .find(|entry| entry.key == "on" || entry.key == "true")
            .ok_or_else(|| "no `on:` trigger".to_owned())?;
        let triggers = match &on.value.value {
            yaml::Value::Str(event) => vec![Trigger {
                event: event.clone(),
                types: Vec::new(),
                at: at(&on.value),
            }],
            yaml::Value::Seq(items) => items
                .iter()
                .filter_map(|item| {
                    item.text().map(|event| Trigger {
                        event,
                        types: Vec::new(),
                        at: at(item),
                    })
                })
                .collect(),
            yaml::Value::Map(entries) => entries
                .iter()
                .map(|entry| Trigger {
                    event: entry.key.clone(),
                    types: entry.value.get("types").map(list).unwrap_or_default(),
                    at: Position {
                        line: entry.line,
                        column: entry.column,
                    },
                })
                .collect(),
            yaml::Value::Null | yaml::Value::Bool(_) => Vec::new(),
        };
        let jobs = root
            .get("jobs")
            .map(|jobs| {
                jobs.entries()
                    .iter()
                    .map(|entry| {
                        let job = &entry.value;
                        Job {
                            id: entry.key.clone(),
                            permissions: job
                                .get("permissions")
                                .map(|_| Permissions::parse(job.get("permissions"))),
                            env: pairs(job.get("env")),
                            conditions: text(job, "if").into_iter().collect(),
                            needs: needs(job),
                            uses: text(job, "uses"),
                            with: pairs(job.get("with")),
                            secrets: pairs(job.get("secrets")),
                            matrix: matrix(job),
                            runner: job.get("runs-on").and_then(runner_shell),
                            directory: run_default(job, "working-directory"),
                            shell: run_default(job, "shell"),
                            steps: job.get("steps").map(steps).unwrap_or_default(),
                            at: Position {
                                line: entry.line,
                                column: entry.column,
                            },
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            path: path.to_owned(),
            name: text(root, "name"),
            triggers,
            permissions: Permissions::parse(root.get("permissions")),
            env: pairs(root.get("env")),
            jobs,
            inputs: defaults(
                on.value
                    .get("workflow_call")
                    .and_then(|call| call.get("inputs")),
            ),
            directory: run_default(root, "working-directory"),
            shell: run_default(root, "shell"),
            size,
            not_followed: Vec::new(),
            unread: BTreeSet::new(),
        })
    }

    /// Includes what the workflow calls in the repository: the jobs of its reusable workflows
    /// (from `workflows`, by path), the steps of its local actions, and the scripts its steps run.
    pub fn follow(&mut self, repo: &Repo, workflows: &BTreeMap<String, Self>) {
        self.not_followed.clear();
        self.unread.clear();
        if repo.is_spent() {
            return;
        }
        let budget = Budget(Cell::new(MAX_INCLUDED));
        let mut jobs = Vec::new();
        for job in std::mem::take(&mut self.jobs) {
            self.include_job(job, workflows, 0, &budget, &mut jobs);
        }
        let mut total = 0;
        for job in &mut jobs {
            let mut included = Vec::new();
            for step in std::mem::take(&mut job.steps) {
                include_step(
                    step,
                    repo,
                    0,
                    &mut total,
                    &budget,
                    &mut included,
                    &mut self.not_followed,
                );
            }
            job.steps = included;
        }
        self.jobs = jobs;
        self.inherit_conditions(&budget);
        repo.spend(8 * (MAX_INCLUDED - budget.0.get()));
        if budget.is_spent() {
            // Values that no longer fit stay as `${{ inputs.NAME }}`, which may hide a command.
            let start = Position { line: 1, column: 1 };
            let what = "what this workflow includes is too large to read all of it";
            self.not_followed.push((start, what.to_owned()));
        }
        self.follow_steps(repo);
    }

    /// Adds `job`, and the jobs of the workflow it calls with its inputs and secrets in place.
    fn include_job(
        &mut self,
        job: Job,
        workflows: &BTreeMap<String, Self>,
        depth: usize,
        budget: &Budget,
        out: &mut Vec<Job>,
    ) {
        let Some(uses) = job.uses.clone() else {
            out.push(job);
            return;
        };
        let local = uses.strip_prefix("./").and_then(|path| workflows.get(path));
        let steps = out.iter().map(|job| job.steps.len()).sum::<usize>();
        let Some(called) = local
            .filter(|_| depth < MAX_CALLS && steps < MAX_STEPS && out.len() < MAX_JOBS)
            .filter(|called| {
                // Everything each of its jobs gets a copy of.
                let inherited = size(&called.env, &job.conditions)
                    + job.id.len()
                    + called.path.len()
                    + job.permissions.as_ref().map_or(0, Permissions::size)
                    + called.permissions.size()
                    + called.directory.as_ref().map_or(0, String::len)
                    + called.shell.as_ref().map_or(0, String::len);
                budget.take(called.size + called.jobs.len() * inherited)
            })
        else {
            let why = if local.is_some() {
                "reusable workflows call each other too deeply or too often"
            } else if uses.starts_with("./") {
                "that reusable workflow is not in this repository"
            } else {
                "a reusable workflow in another repository"
            };
            self.not_followed.push((job.at, format!("`{uses}`: {why}")));
            out.push(job);
            return;
        };
        let mut inputs = called.inputs.clone();
        inputs.extend(
            job.with
                .iter()
                .map(|pair| (pair.key.to_ascii_lowercase(), pair.value.clone())),
        );
        let secrets = job
            .secrets
            .iter()
            .map(|pair| (pair.key.to_ascii_lowercase(), pair.value.clone()))
            .collect::<BTreeMap<_, _>>();
        let fill = |text: &str| {
            let text = fill(text, "inputs", &inputs, budget);
            fill(&text, "secrets", &secrets, budget)
        };
        let filled = called
            .jobs
            .iter()
            .map(|inner| {
                let mut inner = inner.clone();
                inner.id = format!("{} › {} › {}", job.id, called.path, inner.id);
                inner.at = job.at;
                // It also waits for what its caller waits for.
                let siblings = inner.needs.iter();
                inner.needs = siblings
                    .map(|need| format!("{} › {} › {need}", job.id, called.path))
                    .chain(job.needs.iter().cloned())
                    .collect();
                inner.permissions = inner.permissions.or_else(|| match called.permissions {
                    Permissions::Unspecified => job.permissions.clone(),
                    ref own => Some(own.clone()),
                });
                inner.env = called
                    .env
                    .iter()
                    .chain(&inner.env)
                    .map(|pair| pair.filled(&fill, Some(job.at)))
                    .collect();
                inner.with = inner
                    .with
                    .iter()
                    .map(|pair| pair.filled(&fill, Some(job.at)))
                    .collect();
                inner.secrets = inner
                    .secrets
                    .iter()
                    .map(|pair| pair.filled(&fill, Some(job.at)))
                    .collect();
                inner.conditions = job
                    .conditions
                    .iter()
                    .cloned()
                    .chain(
                        inner
                            .conditions
                            .iter()
                            .map(|text| fill_condition(text, &inputs, budget)),
                    )
                    .collect();
                inner.directory = inner.directory.or_else(|| called.directory.clone());
                inner.shell = inner.shell.or_else(|| called.shell.clone());
                for step in &mut inner.steps {
                    step.fill(&fill, &inputs, budget, job.at);
                }
                inner
            })
            .collect::<Vec<_>>();
        out.push(job);
        for inner in filled {
            self.include_job(inner, workflows, depth + 1, budget, out);
        }
    }

    /// Adds to each job the conditions of the jobs it needs: where one does not hold, that job is
    /// skipped, and so is this one.
    fn inherit_conditions(&mut self, budget: &Budget) {
        let own = self
            .jobs
            .iter()
            .map(|job| (job.id.clone(), (job.needs.clone(), job.conditions.clone())))
            .collect::<BTreeMap<_, _>>();
        for job in &mut self.jobs {
            let mut seen = BTreeSet::new();
            let mut waiting = job.needs.iter().collect::<Vec<_>>();
            while let Some(need) = waiting.pop() {
                let Some((needs, conditions)) = own.get(need).filter(|_| seen.insert(need)) else {
                    continue;
                };
                // Without them the job only counts as easier to start.
                if !budget.take(size(&[], conditions) + 64 * needs.len() + 64) {
                    return;
                }
                job.conditions.extend(conditions.iter().cloned());
                waiting.extend(needs);
            }
        }
    }

    /// Works out what every step's `run:` starts.
    fn follow_steps(&mut self, repo: &Repo) {
        let workflow_env = self.env.clone();
        for job in &mut self.jobs {
            let shell = job.shell.clone().or_else(|| self.shell.clone());
            let directory = job.directory.clone().or_else(|| self.directory.clone());
            for step in &mut job.steps {
                if repo.is_spent() {
                    return;
                }
                step.follow(
                    repo,
                    workflow_env.iter().chain(&job.env),
                    &job.matrix,
                    shell.as_deref(),
                    job.runner,
                    directory.as_deref(),
                );
                for (file, why) in &step.runs.unread {
                    let (file, what) = match file {
                        Some(file) => (file.clone(), "this script".to_owned()),
                        None => (
                            self.path.clone(),
                            format!(
                                "the script of {} › {}, line {}",
                                job.id,
                                step.label(),
                                step.at.line
                            ),
                        ),
                    };
                    self.unread
                        .insert((file, format!("{what} was not read to the end: {why}")));
                }
                for problem in &step.runs.not_followed {
                    self.not_followed.push((step.at, problem.clone()));
                }
                let inputs = step.wrapped_agent().and(step.wrapped_inputs());
                if let Some(Err(why)) = inputs {
                    let place = format!("{} › {}, line {}", job.id, step.label(), step.at.line);
                    let problem =
                        format!("the agent's inputs in {place}, could not be read: {why}");
                    self.unread.insert((self.path.clone(), problem));
                }
            }
            job.start_written(repo);
        }
        self.not_followed.sort();
        self.not_followed.dedup();
    }

    /// The local reusable workflows this one calls.
    pub fn calls(&self) -> impl Iterator<Item = &str> {
        self.jobs
            .iter()
            .filter_map(|job| job.uses.as_deref()?.strip_prefix("./"))
    }

    /// Triggers any GitHub user can cause.
    #[must_use]
    pub fn untrusted_triggers(&self) -> Vec<&Trigger> {
        self.triggers
            .iter()
            .filter(|trigger| UNTRUSTED_TRIGGERS.contains(&trigger.event.as_str()))
            .collect()
    }

    /// The permissions a job's token actually gets.
    #[must_use]
    pub fn permissions_of<'a>(&'a self, job: &'a Job) -> &'a Permissions {
        job.permissions.as_ref().unwrap_or(&self.permissions)
    }

    /// Every secret a job references, anywhere: once a step runs arbitrary code it can read the
    /// runner's memory, which holds every secret of the job.
    #[must_use]
    pub fn job_secrets(&self, job: &Job) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for pair in self.env.iter().chain(job.env.iter()) {
            found.extend(secrets_in(&pair.value));
        }
        for step in &job.steps {
            for (text, _) in step.texts() {
                found.extend(secrets_in(text));
            }
        }
        found
    }

    /// The secrets one step receives directly, through its own inputs and environment.
    #[must_use]
    pub fn step_secrets(&self, job: &Job, step: &Step) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for pair in self.env.iter().chain(job.env.iter()) {
            found.extend(secrets_in(&pair.value));
        }
        for (text, _) in step.texts() {
            found.extend(secrets_in(text));
        }
        found
    }

    /// Credentials that earlier steps of the job made and this one receives, such as the token of
    /// a GitHub App. They stand as they are written: `steps.app.outputs.token`.
    #[must_use]
    pub fn made_credentials(job: &Job, step: &Step) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for (text, _) in step.texts() {
            for hit in STEP_OUTPUT.captures_iter(text) {
                let output = hit[2].to_ascii_lowercase();
                let certain = output.ends_with("token")
                    || ["password", "secret", "credential"]
                        .iter()
                        .any(|word| output.contains(word));
                let maker = job.steps.iter().find(|step| {
                    let id = step.id.as_deref();
                    id.is_some_and(|id| id.eq_ignore_ascii_case(&hit[1]))
                });
                // A script's `token` may be anything, unless it had a secret to make it from.
                let made = maker.is_some_and(|maker| {
                    (certain && maker.uses.is_some())
                        || ((certain || output.contains("key"))
                            && maker.texts().any(|(text, _)| {
                                secrets_in(text)
                                    .iter()
                                    .any(|name| name != "GITHUB_TOKEN" && !is_model_secret(name))
                            }))
                });
                if made && !is_model_secret(&output) {
                    found.insert(hit[0].to_owned());
                }
            }
        }
        found
    }

    /// Secrets that the steps before `step` may have left in a file or in `$GITHUB_ENV`, where
    /// anything that reads files on the runner finds them.
    #[must_use]
    pub fn left_secrets(job: &Job, step: &Step) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for earlier in job
            .steps
            .iter()
            .take_while(|other| !std::ptr::eq(*other, step))
        {
            if earlier.leaves_secrets() {
                for (text, _) in earlier.texts() {
                    found.extend(secrets_in(text));
                }
                found.extend(Self::made_credentials(job, earlier));
            }
        }
        found
    }

    /// Whether the agent that `step` starts can read a file and send it out: with a tool of its
    /// own, or because its answer becomes a comment.
    #[must_use]
    pub fn sends_files(job: &Job, step: &Step, agent: &AgentUse) -> bool {
        // GitHub Models only answers a prompt.
        if agent.name == "GitHub Models" {
            return false;
        }
        // Without a prompt, or when it tracks its progress, Anthropic's action answers in a comment.
        let input = |name| {
            step.with
                .iter()
                .find(|pair| pair.key.eq_ignore_ascii_case(name))
        };
        let given =
            |name| input(name).is_some_and(|pair| !["", "false"].contains(&pair.value.trim()));
        let answers = step.uses_action(&["anthropics/claude-code-action"])
            && (!given("prompt") || given("track_progress"));
        answers
            || step.runs.posts
            || step
                .with
                .iter()
                .filter(|pair| !pair.key.to_ascii_lowercase().contains("disallowed"))
                .map(|pair| pair.value.as_str())
                .chain(step.run.as_deref())
                .any(reach::sends)
            || job
                .steps
                .iter()
                .skip_while(|other| !std::ptr::eq(*other, step))
                .skip(1)
                .any(Step::posts)
    }

    /// Environment variable names (workflow, job or step level) whose values carry untrusted text.
    #[must_use]
    pub fn tainted_env(&self, job: &Job, step: &Step) -> BTreeMap<String, String> {
        self.env
            .iter()
            .chain(job.env.iter())
            .chain(step.env.iter())
            .filter_map(|pair| {
                untrusted_expressions(&pair.value)
                    .into_iter()
                    .next()
                    .map(|context| (pair.key.clone(), context))
            })
            .collect()
    }

    /// Untrusted text that reaches a step's agent: interpolated directly into its inputs or
    /// command line, or passed through an environment variable it uses. Returns each context and
    /// where it appears.
    #[must_use]
    pub fn untrusted_inputs(&self, job: &Job, step: &Step) -> Vec<(String, Position)> {
        let mut found = Vec::new();
        for pair in &step.with {
            for context in untrusted_expressions(&pair.value) {
                found.push((context, pair.at));
            }
        }
        if let Some(run) = &step.run {
            for context in untrusted_expressions(run) {
                found.push((context, step.at));
            }
        }
        let tainted = self.tainted_env(job, step);
        let used = step
            .with
            .iter()
            .map(|pair| pair.value.as_str())
            .chain(step.run.as_deref())
            .flat_map(follow::variables)
            .chain(step.runs.variables.iter().map(String::as_str))
            .collect::<BTreeSet<_>>();
        for (name, context) in tainted {
            if used.contains(name.as_str()) {
                let position = step
                    .env
                    .iter()
                    .chain(job.env.iter())
                    .chain(self.env.iter())
                    .find(|pair| pair.key == name)
                    .map_or(step.at, |pair| pair.at);
                found.push((format!("{context} (via ${name})"), position));
            }
        }
        found.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
        found.dedup();
        found
    }
}

#[allow(clippy::expect_used)]
static SECRET_REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)secrets\.([A-Z_][A-Z0-9_]*)|secrets\[\s*['"]([^'"]+)['"]\s*\]"#)
        .expect("valid pattern")
});

/// References that may be to any secret: all of them at once, or one that is named at run time.
#[allow(clippy::expect_used)]
static ANY_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)tojson\(\s*secrets\s*\)|\bsecrets\.\*|\bsecrets\[\s*[^'"\]\s][^\]\n]*\]"#)
        .expect("valid pattern")
});

/// `steps.ID.outputs.NAME` inside an expression.
#[allow(clippy::expect_used)]
static STEP_OUTPUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bsteps\.([A-Z_][A-Z0-9_-]*)\.outputs\.([A-Z_][A-Z0-9_-]*)")
        .expect("valid pattern")
});

#[allow(clippy::expect_used)]
static EXPRESSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)\$\{\{(.*?)\}\}").expect("valid pattern"));

/// `inputs.NAME` or `secrets.NAME` inside an expression.
#[allow(clippy::expect_used)]
static REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(inputs|secrets)\.([A-Za-z_][A-Za-z0-9_-]*)").expect("valid pattern")
});

/// Event fields an attacker controls, after GitHub Security Lab's list of untrusted inputs.
#[allow(clippy::expect_used)]
static UNTRUSTED_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)github\.event\.(?:",
        r"issue\.(?:title|body)",
        r"|pull_request\.(?:title|body|head\.(?:ref|label|repo\.default_branch))",
        r"|comment\.body|review\.body|review_comment\.body",
        r"|discussion\.(?:title|body)",
        r"|pages\.[^.\s]+\.page_name",
        r"|commits\.[^.\s]+\.(?:message|author\.(?:email|name))",
        r"|head_commit\.(?:message|author\.(?:email|name))",
        r"|workflow_run\.(?:head_branch|head_commit\.(?:message|author\.(?:email|name)))",
        r")|github\.head_ref|tojson\(\s*github\.event(?:\.[a-z_]+)?\s*\)",
    ))
    .expect("valid pattern")
});

#[allow(clippy::expect_used)]
static PUBLISH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:npm|pnpm|yarn(?:\s+npm)?)\s+publish\b|\btwine\s+upload\b|\buv\s+publish\b",
        r"|\bpoetry\s+publish\b|\bcargo\s+publish\b|\bgem\s+push\b|\bdotnet\s+nuget\s+push\b",
    ))
    .expect("valid pattern")
});

/// Names of the secrets a text references, in uppercase, since GitHub ignores their case. A
/// reference that may be to any secret stands for itself.
#[must_use]
pub fn secrets_in(text: &str) -> BTreeSet<String> {
    SECRET_REFERENCE
        .captures_iter(text)
        .filter_map(|captures| captures.get(1).or_else(|| captures.get(2)))
        .map(|name| name.as_str().to_ascii_uppercase())
        .chain(
            ANY_SECRET
                .find_iter(text)
                .map(|hit| hit.as_str().to_owned()),
        )
        .collect()
}

/// Untrusted event fields interpolated with `${{ }}` in a text.
#[must_use]
pub fn untrusted_expressions(text: &str) -> Vec<String> {
    EXPRESSION
        .captures_iter(text)
        .filter_map(|captures| captures.get(1))
        .flat_map(|inner| {
            UNTRUSTED_CONTEXT
                .find_iter(inner.as_str())
                .map(|hit| hit.as_str().to_owned())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Whether a secret is a model-provider key: needed by the agent itself, so leaking it costs
/// money but grants no authority over the repository or its releases.
#[must_use]
pub fn is_model_secret(name: &str) -> bool {
    if ANY_SECRET.is_match(name) {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    [
        "ANTHROPIC",
        "CLAUDE",
        "OPENAI",
        "GEMINI",
        "GOOGLE_API",
        "GOOGLE_GENERATIVE",
        "MISTRAL",
        "GROQ",
        "DEEPSEEK",
        "OPENROUTER",
        "XAI",
        "AZURE_OPENAI",
        "COHERE",
        "PERPLEXITY",
    ]
    .iter()
    .any(|provider| upper.contains(provider))
}

/// Whether a secret looks like a GitHub credential other than the automatic token: a personal
/// access token or an app key that can act as a real account.
#[must_use]
pub fn is_github_credential(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ANY_SECRET.is_match(name)
        || upper != "GITHUB_TOKEN"
            && (upper.contains("PAT")
                || upper.contains("GH_")
                || upper.starts_with("GH")
                || upper.contains("GITHUB")
                || upper.contains("BOT")
                || upper.contains("APP_PRIVATE_KEY"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const TRIAGE: &str = r#"
name: Triage
on:
  issues:
    types: [opened]
permissions:
  contents: read
  issues: write
jobs:
  triage:
    runs-on: ubuntu-latest
    env:
      TITLE: ${{ github.event.issue.title }}
    steps:
      - uses: actions/checkout@v4
      - name: Ask Claude
        uses: anthropics/claude-code-action@v1
        with:
          prompt: "Label this issue: ${{ github.event.issue.title }} (also $TITLE)"
          allowed_tools: "Bash,Read"
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
"#;

    #[test]
    fn models_a_triage_workflow() {
        let workflow = Workflow::parse(".github/workflows/triage.yml", TRIAGE).unwrap();
        assert_eq!(workflow.untrusted_triggers()[0].event, "issues");
        assert_eq!(workflow.untrusted_triggers()[0].at.line, 4);
        assert_eq!(workflow.permissions.writes(), vec!["issues".to_owned()]);
        let job = &workflow.jobs[0];
        let step = &job.steps[1];
        assert_eq!(step.agent().unwrap().name, "Claude Code");
        assert!(matches!(step.agent_shell(), Shell::Unrestricted(_)));
        let inputs = workflow.untrusted_inputs(job, step);
        assert!(
            inputs
                .iter()
                .any(|(context, _)| context == "github.event.issue.title")
        );
        assert!(
            inputs
                .iter()
                .any(|(context, _)| context.contains("via $TITLE"))
        );
        // Sorted by position: the job's `env:` comes before the step's prompt.
        assert!(inputs.windows(2).all(|pair| pair[0].1 <= pair[1].1));
        assert_eq!(
            workflow.job_secrets(job).into_iter().collect::<Vec<_>>(),
            vec!["ANTHROPIC_API_KEY".to_owned()]
        );
        assert!(is_model_secret("ANTHROPIC_API_KEY"));
    }

    #[test]
    fn recognizes_caches_and_publishing() {
        let source = r"
on: [push]
jobs:
  release:
    steps:
      - uses: actions/setup-node@v4
        with:
          cache: npm
      - run: npm publish --access public
        env:
          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
";
        let workflow = Workflow::parse("release.yml", source).unwrap();
        let steps = &workflow.jobs[0].steps;
        assert!(steps[0].restores_cache());
        assert_eq!(steps[1].publishes().as_deref(), Some("npm publish"));
        assert!(workflow.untrusted_triggers().is_empty());
    }
}
