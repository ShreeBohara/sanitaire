//! A model of a GitHub Actions workflow: triggers, permissions, jobs and steps, with positions.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use regex::Regex;

use crate::{
    agents::{self, Shell},
    yaml::{self, Node},
};

/// Events any GitHub user can cause, which run with the repository's secrets and in the context
/// of the default branch (so code they run can also write the default branch's Actions cache).
pub const UNTRUSTED_TRIGGERS: &[&str] = &[
    "issues",
    "issue_comment",
    "discussion",
    "discussion_comment",
    "pull_request_target",
    "workflow_run",
];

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
    /// `if:`.
    pub condition: Option<String>,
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

    /// The AI agent this step runs, if any.
    #[must_use]
    pub fn agent(&self) -> Option<&'static str> {
        self.uses
            .as_deref()
            .and_then(agents::action_agent)
            .or_else(|| self.run.as_deref().and_then(agents::cli_agent))
    }

    /// The shell access the step grants its agent.
    #[must_use]
    pub fn shell(&self) -> Shell {
        let inputs = self
            .with
            .iter()
            .map(|pair| (pair.key.clone(), pair.value.clone()))
            .collect::<Vec<_>>();
        agents::shell_access(&inputs, self.run.as_deref())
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

    /// Whether the step reads or writes the Actions cache.
    #[must_use]
    pub fn uses_cache(&self) -> bool {
        if self.uses_action(&[
            "actions/cache",
            "actions/cache/restore",
            "actions/cache/save",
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
    /// `if:`.
    pub condition: Option<String>,
    /// Steps, in order.
    pub steps: Vec<Step>,
    /// `uses:` for a call to a reusable workflow.
    pub uses: Option<String>,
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
    /// Jobs, in order.
    pub jobs: Vec<Job>,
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

impl Workflow {
    /// Parses a workflow file.
    ///
    /// # Errors
    /// Returns a message if the file is not valid YAML or not a workflow.
    pub fn parse(path: &str, source: &str) -> Result<Self, String> {
        let root = yaml::parse(source)?;
        let on = root
            .entries()
            .iter()
            .find(|entry| entry.key == "on" || entry.key == "true")
            .ok_or_else(|| "no `on:` trigger".to_owned())?;
        let triggers = match &on.value.value {
            yaml::Value::Str(event) => vec![Trigger {
                event: event.clone(),
                at: at(&on.value),
            }],
            yaml::Value::Seq(items) => items
                .iter()
                .filter_map(|item| {
                    item.text().map(|event| Trigger {
                        event,
                        at: at(item),
                    })
                })
                .collect(),
            yaml::Value::Map(entries) => entries
                .iter()
                .map(|entry| Trigger {
                    event: entry.key.clone(),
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
                            condition: text(job, "if"),
                            uses: text(job, "uses"),
                            steps: job
                                .get("steps")
                                .map(|steps| {
                                    steps
                                        .items()
                                        .iter()
                                        .enumerate()
                                        .map(|(index, step)| Step {
                                            index: index + 1,
                                            name: text(step, "name"),
                                            uses: text(step, "uses"),
                                            run: text(step, "run"),
                                            with: pairs(step.get("with")),
                                            env: pairs(step.get("env")),
                                            condition: text(step, "if"),
                                            at: at(step),
                                        })
                                        .collect()
                                })
                                .unwrap_or_default(),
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
            name: text(&root, "name"),
            triggers,
            permissions: Permissions::parse(root.get("permissions")),
            env: pairs(root.get("env")),
            jobs,
        })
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
        let uses_variable = |name: &str| {
            let mentions = |text: &str| {
                text.contains(&format!("env.{name}"))
                    || text.contains(&format!("${name}"))
                    || text.contains(&format!("${{{name}}}"))
            };
            step.with.iter().any(|pair| mentions(&pair.value))
                || step.run.as_deref().is_some_and(mentions)
        };
        for (name, context) in tainted {
            if uses_variable(&name) {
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
    Regex::new(r#"secrets\.([A-Za-z_][A-Za-z0-9_]*)|secrets\[\s*['"]([^'"]+)['"]\s*\]"#)
        .expect("valid pattern")
});

#[allow(clippy::expect_used)]
static EXPRESSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{\{(.*?)\}\}").expect("valid pattern"));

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

/// Names of the secrets a text references.
#[must_use]
pub fn secrets_in(text: &str) -> BTreeSet<String> {
    SECRET_REFERENCE
        .captures_iter(text)
        .filter_map(|captures| captures.get(1).or_else(|| captures.get(2)))
        .map(|name| name.as_str().to_owned())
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
    upper != "GITHUB_TOKEN"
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
        assert_eq!(step.agent(), Some("Claude Code"));
        assert!(matches!(step.shell(), Shell::Unrestricted(_)));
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
        assert!(steps[0].uses_cache());
        assert_eq!(steps[1].publishes().as_deref(), Some("npm publish"));
        assert!(workflow.untrusted_triggers().is_empty());
    }
}
