//! Attack paths through GitHub Actions: rules SAN101 to SAN107 and SAN203 for CI.

use std::{collections::BTreeSet, sync::LazyLock};

use regex::Regex;

use crate::{
    agents::Shell,
    report::{Finding, Hop, Location, Severity},
    workflow::{
        COMMENT_TRIGGERS, Job, Position, Step, Trigger, Workflow, is_github_credential,
        is_model_secret,
    },
};

/// Author associations GitHub gives to people with write access.
const TRUSTED_ASSOCIATIONS: &[&str] = &["OWNER", "MEMBER", "COLLABORATOR"];

#[allow(clippy::expect_used)]
static ASSOCIATION_LIST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)contains\(\s*fromjson\(\s*'(\[[^\]]*\])'\s*\)\s*,\s*github\.event\.[a-z_]+\.author_association\s*\)",
    )
    .expect("valid pattern")
});

#[allow(clippy::expect_used)]
static ASSOCIATION_EQUALS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)github\.event\.[a-z_]+\.author_association\s*==\s*'([a-z_]+)'",
        r"|'([a-z_]+)'\s*==\s*github\.event\.[a-z_]+\.author_association",
    ))
    .expect("valid pattern")
});

/// Whether an `if:` condition admits only accounts with write access. It must compare
/// `author_association` with an allowlist drawn from OWNER, MEMBER and COLLABORATOR, every mention
/// of `author_association` must be such a comparison, and it must contain no `||` (which could
/// admit anyone) and no negation. A looser condition makes the job count as exposed: for a
/// scanner, a false alarm is cheaper than a missed path.
fn trusted_only(condition: &str) -> bool {
    if condition.contains("||") || condition.contains('!') {
        return false;
    }
    let trusted = |role: &str| TRUSTED_ASSOCIATIONS.contains(&role.to_ascii_uppercase().as_str());
    let mut accepted = 0;
    for captures in ASSOCIATION_LIST.captures_iter(condition) {
        let roles = serde_json::from_str::<Vec<String>>(&captures[1]).unwrap_or_default();
        if roles.is_empty() || !roles.iter().all(|role| trusted(role)) {
            return false;
        }
        accepted += 1;
    }
    for captures in ASSOCIATION_EQUALS.captures_iter(condition) {
        let role = captures
            .get(1)
            .or_else(|| captures.get(2))
            .map_or("", |role| role.as_str());
        if !trusted(role) {
            return false;
        }
        accepted += 1;
    }
    let mentions = condition
        .to_ascii_lowercase()
        .matches("author_association")
        .count();
    accepted > 0 && accepted == mentions
}

/// An agent step that untrusted input reaches through its trigger.
struct Exposed<'a> {
    workflow: &'a Workflow,
    job: &'a Job,
    step: &'a Step,
    agent: &'static str,
    trigger: &'a Trigger,
}

fn location(workflow: &Workflow, at: Position) -> Location {
    Location {
        file: workflow.path.clone(),
        line: at.line,
        column: at.column,
    }
}

fn feed_hop(workflow: &Workflow, trigger: &Trigger) -> Hop {
    Hop {
        node: format!("feed://github/{}", trigger.event),
        kind: "feed",
        label: format!("`{}` event, which any GitHub user can cause", trigger.event),
        location: Some(location(workflow, trigger.at)),
    }
}

fn agent_hop(workflow: &Workflow, job: &Job, step: &Step, agent: &str) -> Hop {
    Hop {
        node: format!("agent://{}#{}/{}", workflow.path, job.id, step.index),
        kind: "agent",
        label: format!(
            "{agent} in {} › {} › {}",
            workflow.path,
            job.id,
            step.label()
        ),
        location: Some(location(workflow, step.at)),
    }
}

fn job_hop(workflow: &Workflow, job: &Job) -> Hop {
    Hop {
        node: format!("job://{}#{}", workflow.path, job.id),
        kind: "job",
        label: format!("{} › {}", workflow.path, job.id),
        location: Some(location(workflow, job.at)),
    }
}

fn secret_hop(name: &str) -> Hop {
    Hop {
        node: format!("credential://github/secrets/{name}"),
        kind: "credential",
        label: format!("secret {name}"),
        location: None,
    }
}

fn token_hop(scope: &str) -> Hop {
    Hop {
        node: format!("grant://github/token/{scope}:write"),
        kind: "grant",
        label: format!("GITHUB_TOKEN with {scope}: write"),
        location: None,
    }
}

fn authority_secrets(secrets: &BTreeSet<String>) -> Vec<String> {
    secrets
        .iter()
        .filter(|name| *name != "GITHUB_TOKEN" && !is_model_secret(name))
        .cloned()
        .collect()
}

/// Token scopes whose write access changes code, releases, packages or cloud access.
const HIGH_IMPACT_SCOPES: &[&str] = &[
    "all",
    "contents",
    "packages",
    "actions",
    "id-token",
    "deployments",
    "pages",
];

fn authority_hops(secrets: &[String], writes: &[String]) -> Vec<Hop> {
    secrets
        .iter()
        .map(|name| secret_hop(name))
        .chain(writes.iter().map(|scope| token_hop(scope)))
        .collect()
}

fn secrets_phrase(secrets: &[String]) -> String {
    format!(
        "{} {}",
        if secrets.len() == 1 {
            "secret"
        } else {
            "secrets"
        },
        list(secrets)
    )
}

fn list(names: &[String]) -> String {
    names
        .iter()
        .map(|name| format!("`{name}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Applies every CI rule across all workflows (some paths cross workflow files).
#[must_use]
pub fn analyze(workflows: &[Workflow]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut exposed = Vec::new();
    for workflow in workflows {
        let untrusted = workflow.untrusted_triggers();
        for job in &workflow.jobs {
            for step in &job.steps {
                let Some(agent) = step.agent() else {
                    continue;
                };
                // A job that only runs for trusted accounts is not directly exposed; whether a
                // trusted account can be steered is what SAN106 looks for.
                let gated = [job.condition.as_deref(), step.condition.as_deref()]
                    .into_iter()
                    .flatten()
                    .any(trusted_only);
                match untrusted.first().filter(|_| !gated) {
                    Some(trigger) => exposed.push(Exposed {
                        workflow,
                        job,
                        step,
                        agent,
                        trigger,
                    }),
                    None => trusted_agent(workflow, job, step, agent, &mut findings),
                }
            }
            long_lived_publish_tokens(workflow, job, &mut findings);
        }
    }
    for agent in &exposed {
        exposed_agent(agent, &mut findings);
        cache_poisoning(agent, workflows, &mut findings);
    }
    agent_to_agent(&exposed, workflows, &mut findings);
    findings
}

/// SAN102 and SAN203 for agents whose trigger is trusted.
fn trusted_agent(
    workflow: &Workflow,
    job: &Job,
    step: &Step,
    agent: &str,
    findings: &mut Vec<Finding>,
) {
    for (context, at) in workflow.untrusted_inputs(job, step) {
        findings.push(
            Finding::new(
                "SAN102",
                format!(
                    "`{context}` is interpolated into {agent}'s input. Whoever can write that \
                     text, including an agent posting as a trusted account, can steer the agent."
                ),
                location(workflow, at),
                vec![agent_hop(workflow, job, step, agent)],
            )
            .with_severity(Severity::Medium),
        );
    }
    if let Shell::Unrestricted(reason) = step.shell() {
        findings.push(Finding::new(
            "SAN203",
            format!(
                "{agent} runs unattended with {reason}; anything it reads at runtime can make it \
                 run any command on the runner."
            ),
            location(workflow, step.at),
            vec![agent_hop(workflow, job, step, agent)],
        ));
    }
}

/// SAN101 to SAN104 for one exposed agent.
fn exposed_agent(exposed: &Exposed<'_>, findings: &mut Vec<Finding>) {
    let Exposed {
        workflow,
        job,
        step,
        agent,
        trigger,
    } = exposed;
    let feed = feed_hop(workflow, trigger);
    let me = agent_hop(workflow, job, step, agent);
    let at = location(workflow, step.at);

    findings.push(Finding::new(
        "SAN101",
        format!(
            "{agent} runs on `{}`, which any GitHub user can cause. Everything the agent reads \
             from the event is attacker-controlled.",
            trigger.event
        ),
        at.clone(),
        vec![feed.clone(), me.clone()],
    ));

    for (context, position) in workflow.untrusted_inputs(job, step) {
        findings.push(Finding::new(
            "SAN102",
            format!("`{context}` is interpolated into {agent}'s prompt or command line."),
            location(workflow, position),
            vec![feed.clone(), me.clone()],
        ));
    }

    let shell = step.shell();
    match &shell {
        Shell::Unrestricted(reason) => findings.push(Finding::new(
            "SAN104",
            format!(
                "{agent} may run any shell command ({reason}). An injected instruction becomes \
                 code execution on the runner, which can read every secret of the job from the \
                 runner's memory."
            ),
            at.clone(),
            vec![feed.clone(), me.clone()],
        )),
        Shell::Limited(reason) => findings.push(
            Finding::new(
                "SAN104",
                format!(
                    "{agent} may run {reason}. Package installs and build scripts run code the \
                     attacker can choose."
                ),
                at.clone(),
                vec![feed.clone(), me.clone()],
            )
            .with_severity(Severity::Medium),
        ),
        Shell::None => {}
    }

    // Secrets the agent can reach: its own step's always, the whole job's once it has a shell.
    let reachable = if shell == Shell::None {
        workflow.step_secrets(job, step)
    } else {
        workflow.job_secrets(job)
    };
    let secrets = authority_secrets(&reachable);
    let permissions = workflow.permissions_of(job);
    let writes = permissions.writes();
    let unspecified = matches!(permissions, crate::workflow::Permissions::Unspecified);
    if !secrets.is_empty() || !writes.is_empty() || unspecified {
        let mut parts = Vec::new();
        if !secrets.is_empty() {
            parts.push(secrets_phrase(&secrets));
        }
        if !writes.is_empty() {
            parts.push(format!("a GITHUB_TOKEN that can write {}", list(&writes)));
        }
        if unspecified {
            parts.push(
                "a GITHUB_TOKEN with the repository's default permissions, which may include \
                 write access"
                    .to_owned(),
            );
        }
        let high_impact = writes
            .iter()
            .any(|scope| HIGH_IMPACT_SCOPES.contains(&scope.as_str()));
        let severity = if shell != Shell::None && (!secrets.is_empty() || high_impact) {
            Severity::Critical
        } else {
            Severity::High
        };
        findings.push(
            Finding::new(
                "SAN103",
                format!(
                    "{agent}, exposed to `{}`, can reach {}.",
                    trigger.event,
                    parts.join(" and ")
                ),
                at,
                vec![feed, me],
            )
            .with_severity(severity)
            .reaching(authority_hops(&secrets, &writes)),
        );
    }
}

/// SAN105: an exposed agent with a shell can poison caches that a privileged job restores.
fn cache_poisoning(exposed: &Exposed<'_>, workflows: &[Workflow], findings: &mut Vec<Finding>) {
    if exposed.step.shell() == Shell::None {
        return;
    }
    for victim_workflow in workflows {
        for victim in &victim_workflow.jobs {
            if !victim.steps.iter().any(Step::uses_cache) {
                continue;
            }
            let secrets = authority_secrets(&victim_workflow.job_secrets(victim));
            let writes = victim_workflow.permissions_of(victim).writes();
            if secrets.is_empty() && writes.is_empty() {
                continue;
            }
            let held = if secrets.is_empty() {
                format!("a GITHUB_TOKEN that can write {}", list(&writes))
            } else {
                list(&secrets)
            };
            let path = vec![
                feed_hop(exposed.workflow, exposed.trigger),
                agent_hop(exposed.workflow, exposed.job, exposed.step, exposed.agent),
                Hop {
                    node: "ci_cache://github/actions-cache/default-branch".to_owned(),
                    kind: "ci_cache",
                    label: "Actions cache, default-branch scope".to_owned(),
                    location: None,
                },
                job_hop(victim_workflow, victim),
            ];
            findings.push(
                Finding::new(
                    "SAN105",
                    format!(
                        "{} runs on `{}` with a shell, in the default branch's cache scope. It can \
                     poison the Actions cache that {} › {} restores while holding {held}. This is \
                     the Clinejection chain.",
                        exposed.agent, exposed.trigger.event, victim_workflow.path, victim.id
                    ),
                    location(exposed.workflow, exposed.step.at),
                    path,
                )
                .reaching(authority_hops(&secrets, &writes)),
            );
        }
    }
}

/// SAN106: a privileged agent obeys comments from trusted accounts, and an exposed agent can
/// comment as one.
fn agent_to_agent(exposed: &[Exposed<'_>], workflows: &[Workflow], findings: &mut Vec<Finding>) {
    let speakers = exposed
        .iter()
        .filter_map(|speaker| {
            let credentials = speaker
                .workflow
                .job_secrets(speaker.job)
                .into_iter()
                .filter(|name| is_github_credential(name))
                .collect::<Vec<_>>();
            let app_token = speaker.job.steps.iter().any(|step| {
                step.uses.as_deref().is_some_and(|uses| {
                    let uses = uses.to_ascii_lowercase();
                    uses.starts_with("actions/create-github-app-token")
                        || uses.starts_with("tibdex/github-app-token")
                })
            });
            let account = credentials
                .first()
                .map(|name| format!("the account behind `{name}`"))
                .or_else(|| app_token.then(|| "a GitHub App".to_owned()))?;
            Some((speaker, account))
        })
        .collect::<Vec<_>>();
    if speakers.is_empty() {
        return;
    }
    for workflow in workflows {
        let Some(trigger) = workflow
            .triggers
            .iter()
            .find(|trigger| COMMENT_TRIGGERS.contains(&trigger.event.as_str()))
        else {
            continue;
        };
        for job in &workflow.jobs {
            for step in &job.steps {
                let Some(agent) = step.agent() else {
                    continue;
                };
                let gate = [job.condition.as_deref(), step.condition.as_deref()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" ");
                let trusts_comments = gate.contains("author_association")
                    || (gate.contains("comment.body") && gate.contains('@'));
                if !trusts_comments {
                    continue;
                }
                let secrets = authority_secrets(&workflow.job_secrets(job));
                let writes = workflow.permissions_of(job).writes();
                if secrets.is_empty() && writes.is_empty() {
                    continue;
                }
                for (speaker, account) in &speakers {
                    if std::ptr::eq(speaker.job, job) {
                        continue;
                    }
                    let path = vec![
                        feed_hop(speaker.workflow, speaker.trigger),
                        agent_hop(speaker.workflow, speaker.job, speaker.step, speaker.agent),
                        Hop {
                            node: "channel://github/comments".to_owned(),
                            kind: "channel",
                            label: format!("a comment posted as {account}"),
                            location: None,
                        },
                        agent_hop(workflow, job, step, agent),
                    ];
                    findings.push(Finding::new(
                        "SAN106",
                        format!(
                            "{agent} in {} › {} runs when a trusted account comments (`{}`), with \
                             {}. {} is exposed to `{}` and can comment as {account}, so an \
                             injection there becomes a command here. This is the Google ADK \
                             chain.",
                            workflow.path,
                            job.id,
                            trigger.event,
                            if secrets.is_empty() {
                                format!("a GITHUB_TOKEN that can write {}", list(&writes))
                            } else {
                                secrets_phrase(&secrets)
                            },
                            speaker.agent,
                            speaker.trigger.event,
                        ),
                        location(workflow, trigger.at),
                        path,
                    )
                    .reaching(authority_hops(&secrets, &writes)));
                }
            }
        }
    }
}

/// SAN107: publishing with a long-lived token where OIDC trusted publishing would do.
fn long_lived_publish_tokens(workflow: &Workflow, job: &Job, findings: &mut Vec<Finding>) {
    let oidc = workflow
        .permissions_of(job)
        .writes()
        .iter()
        .any(|scope| scope == "id-token" || scope == "all");
    for step in &job.steps {
        let Some(command) = step.publishes() else {
            continue;
        };
        let secrets = authority_secrets(&workflow.step_secrets(job, step));
        if secrets.is_empty() || (oidc && step.uses.is_some()) {
            continue;
        }
        findings.push(Finding::new(
            "SAN107",
            format!(
                "`{command}` publishes with the long-lived {}. A stolen copy keeps working until \
                 that exact token is revoked.",
                secrets_phrase(&secrets)
            ),
            location(workflow, step.at),
            Vec::new(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::trusted_only;

    #[test]
    fn only_strict_allowlists_count_as_trusted_only() {
        assert!(trusted_only(
            "contains(github.event.comment.body, '@bot') && \
             contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.comment.author_association)"
        ));
        assert!(trusted_only(
            "github.event.comment.author_association == 'member'"
        ));
        assert!(trusted_only(
            "'OWNER' == github.event.comment.author_association"
        ));

        for loose in [
            "github.event.comment.author_association != 'NONE'",
            "github.event.comment.author_association == 'OWNER' || true",
            "contains(fromJSON('[\"OWNER\",\"CONTRIBUTOR\"]'), github.event.comment.author_association)",
            "!contains(fromJSON('[\"OWNER\"]'), github.event.comment.author_association)",
            "github.event.comment.author_association",
            "github.event.comment.author_association == 'OWNER' && github.event.review.author_association",
            "contains(github.event.comment.body, '@bot')",
        ] {
            assert!(!trusted_only(loose), "{loose}");
        }
    }
}
