//! Attack paths through GitHub Actions: rules SAN101 to SAN107 and SAN203 for CI.

use std::{collections::BTreeSet, fmt::Write as _};

use crate::{
    agents::{self, AgentUse, Shell},
    follow::Repo,
    gate::{self, TemplateLabels},
    report::{Finding, Hop, Location, Note, Severity},
    workflow::{
        COMMENT_TRIGGERS, Job, PULL_REQUEST_CACHE_TRIGGERS, Position, Step, Trigger, Workflow,
        is_github_credential, is_model_secret,
    },
};

/// An agent step that untrusted input reaches through its trigger.
struct Exposed<'a> {
    workflow: &'a Workflow,
    job: &'a Job,
    step: &'a Step,
    agent: AgentUse,
    /// The first trigger that anyone can cause.
    trigger: &'a Trigger,
    /// The first of those that runs in the default branch's cache scope.
    cache_trigger: Option<&'a Trigger>,
}

/// Every condition a step runs under: its job's and its own.
fn conditions<'a>(job: &'a Job, step: &'a Step) -> impl Iterator<Item = &'a str> {
    job.conditions
        .iter()
        .chain(&step.conditions)
        .map(String::as_str)
}

/// The agent as a message names it, with the script that starts it.
fn describe(agent: &AgentUse) -> String {
    match &agent.file {
        Some(file) => format!("{} (started by {file})", agent.name),
        None => agent.name.clone(),
    }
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

fn agent_hop(workflow: &Workflow, job: &Job, step: &Step, agent: &AgentUse) -> Hop {
    Hop {
        node: format!("agent://{}#{}/{}", workflow.path, job.id, step.index),
        kind: "agent",
        label: format!(
            "{} in {} › {} › {}",
            describe(agent),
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

/// The work of a finding about two jobs.
const PAIR: usize = 4096;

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

/// Applies every CI rule across all workflows (some paths cross workflow files). `labels` are the
/// ones issue templates apply, which are no gate. The work counts towards the limit of `repo`. The
/// notes are about agents that someone with write access has to start.
#[must_use]
pub fn analyze(
    workflows: &[Workflow],
    labels: &TemplateLabels,
    repo: &Repo,
) -> (Vec<Finding>, Vec<Note>) {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let mut exposed = Vec::new();
    // A workflow that only runs when another calls it is analyzed as part of each caller, with
    // the caller's triggers.
    let called = workflows
        .iter()
        .flat_map(Workflow::calls)
        .collect::<BTreeSet<_>>();
    let workflows = workflows
        .iter()
        .filter(|workflow| {
            !(called.contains(workflow.path.as_str())
                && workflow
                    .triggers
                    .iter()
                    .all(|trigger| trigger.event == "workflow_call"))
        })
        .collect::<Vec<_>>();
    'all: for workflow in &workflows {
        let untrusted = workflow.untrusted_triggers();
        for job in &workflow.jobs {
            for step in &job.steps {
                let Some(agent) = step.agent() else {
                    continue;
                };
                // Each trigger evaluates every condition, here and for SAN106.
                let size = conditions(job, step).map(|condition| condition.len() + 64);
                if !repo.spend(untrusted.len() * size.sum::<usize>() / 8) {
                    break 'all;
                }
                // A job that only runs for trusted accounts is not directly exposed; whether a
                // trusted account can be steered is what SAN106 looks for.
                let open = untrusted
                    .iter()
                    .copied()
                    .filter(|trigger| {
                        gate::anyone_can_start(trigger, conditions(job, step), labels)
                            && !(step.checks_access(&trigger.event)
                                && step.opening_input().is_none())
                    })
                    .collect::<Vec<_>>();
                match open.first().copied() {
                    Some(trigger) => exposed.push(Exposed {
                        workflow,
                        job,
                        step,
                        agent,
                        trigger,
                        cache_trigger: open.into_iter().find(|trigger| {
                            !PULL_REQUEST_CACHE_TRIGGERS.contains(&trigger.event.as_str())
                        }),
                    }),
                    None => {
                        trusted_agent(workflow, job, step, &agent, &mut findings);
                        notes.extend(maintainer_note(workflow, step, &agent, &untrusted));
                    }
                }
            }
            long_lived_publish_tokens(workflow, job, &mut findings);
        }
    }
    for agent in &exposed {
        if !repo.spend(agent.job.work()) {
            break;
        }
        exposed_agent(agent, &mut findings);
        cache_poisoning(agent, &workflows, repo, &mut findings);
    }
    agent_to_agent(&exposed, &workflows, labels, repo, &mut findings);
    (findings, notes)
}

/// Says that an agent runs here although nothing is wrong with who can start it, so that no
/// findings do not read as no agents.
fn maintainer_note(
    workflow: &Workflow,
    step: &Step,
    agent: &AgentUse,
    untrusted: &[&Trigger],
) -> Option<Note> {
    let events = untrusted.iter().map(|trigger| trigger.event.clone());
    let events = Vec::from_iter(events.collect::<BTreeSet<_>>());
    (!events.is_empty()).then(|| Note {
        location: location(workflow, step.at),
        message: format!(
            "{} runs here when a maintainer asks for it ({}), and it may read text that outsiders \
             wrote",
            describe(agent),
            list(&events)
        ),
    })
}

/// SAN102 and SAN203 for agents whose trigger is trusted.
fn trusted_agent(
    workflow: &Workflow,
    job: &Job,
    step: &Step,
    agent: &AgentUse,
    findings: &mut Vec<Finding>,
) {
    let name = describe(agent);
    for (context, at) in workflow.untrusted_inputs(job, step) {
        findings.push(
            Finding::new(
                "SAN102",
                format!(
                    "`{context}` is interpolated into {name}'s input. A gate decides who starts the \
                     agent, not whose text it obeys: whoever can write that text can steer it."
                ),
                location(workflow, at),
                vec![agent_hop(workflow, job, step, agent)],
            )
            .with_severity(Severity::Medium),
        );
    }
    if let Shell::Unrestricted(reason) = &agent.shell {
        findings.push(Finding::new(
            "SAN203",
            format!(
                "{name} runs unattended with {reason}; anything it reads at runtime can make it \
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
        cache_trigger: _,
    } = exposed;
    let feed = feed_hop(workflow, trigger);
    let me = agent_hop(workflow, job, step, agent);
    let at = location(workflow, step.at);
    let shell = &agent.shell;
    let written = agent.file.as_deref() == Some(agents::WRITTEN);
    let sends = Workflow::sends_files(job, step, agent);
    let agent = describe(agent);
    let label_checked = conditions(job, step).any(|condition| condition.contains("label"));
    let mut why = String::new();
    if conditions(job, step).any(gate::always_true) {
        why.push_str(
            " Its `if:` is always true: with anything outside `${{ }}`, even a space or a line \
             break, it is text and not a condition.",
        );
    } else if label_checked {
        why.push_str(
            " The label check does not stop them: once the label is there, or if a template puts \
             it there, anyone's next edit, comment or push starts the agent.",
        );
    }
    if let Some(input) = step
        .opening_input()
        .filter(|_| step.checks_access(&trigger.event))
    {
        let _ = write!(
            why,
            " This action refuses accounts without write access, but `{input}` lets some in."
        );
    }

    findings.push(Finding::new(
        "SAN101",
        format!(
            "{agent} runs on `{}`, which any GitHub user can cause. Everything the agent reads \
             from the event is attacker-controlled.{why}",
            trigger.event,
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

    match shell {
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
        Shell::ReadOnly(_) | Shell::None => {}
    }

    // Secrets the agent can reach: its own step's always, the whole job's once it can run code. A
    // script that a step writes may run in any later one.
    let reachable = if shell.runs_code() || written {
        workflow.job_secrets(job)
    } else {
        workflow.step_secrets(job, step)
    };
    let mut secrets = authority_secrets(&reachable);
    secrets.extend(Workflow::made_credentials(job, step));
    // It can read files without a shell, so what earlier steps left there counts once it can also
    // send something out.
    let mut left = Vec::new();
    if sends || shell.runs_code() {
        left = authority_secrets(&Workflow::left_secrets(job, step));
        left.retain(|name| !secrets.contains(name));
        secrets.extend(left.iter().cloned());
    }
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
        let read = if left.is_empty() {
            String::new()
        } else {
            format!(
                " It can read files and send something out, and earlier steps may have left {} \
                 in a file or in `$GITHUB_ENV`.",
                list(&left)
            )
        };
        let high_impact = writes
            .iter()
            .any(|scope| HIGH_IMPACT_SCOPES.contains(&scope.as_str()));
        let severity = if shell.runs_code() && (!secrets.is_empty() || high_impact) {
            Severity::Critical
        } else {
            Severity::High
        };
        findings.push(
            Finding::new(
                "SAN103",
                format!(
                    "{agent}, exposed to `{}`, can reach {}.{read}",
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

/// SAN105: an exposed agent that can run code can poison caches that a privileged job restores.
/// Writing the cache takes code on the runner, so reading commands are not enough.
fn cache_poisoning(
    exposed: &Exposed<'_>,
    workflows: &[&Workflow],
    repo: &Repo,
    findings: &mut Vec<Finding>,
) {
    let Some(trigger) = exposed.cache_trigger else {
        return;
    };
    let (means, verdict, severity) = match &exposed.agent.shell {
        Shell::Unrestricted(_) => (
            "with a shell".to_owned(),
            "It can poison",
            Severity::Critical,
        ),
        Shell::Limited(commands) => (
            format!("and may run {commands}"),
            "If one of those commands can be made to run the attacker's code, it can poison",
            Severity::High,
        ),
        Shell::ReadOnly(_) | Shell::None => return,
    };
    for victim_workflow in workflows {
        for victim in &victim_workflow.jobs {
            if !repo.spend(PAIR + victim.work()) {
                return;
            }
            if !victim.steps.iter().any(Step::restores_cache) {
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
                feed_hop(exposed.workflow, trigger),
                agent_hop(exposed.workflow, exposed.job, exposed.step, &exposed.agent),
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
                        "{} runs on `{}` {means}, in the default branch's cache scope. {verdict} \
                         the Actions cache that {} › {} restores while holding {held}{}.",
                        describe(&exposed.agent),
                        trigger.event,
                        victim_workflow.path,
                        victim.id,
                        if severity == Severity::Critical {
                            ", as in the Clinejection attack"
                        } else {
                            ""
                        }
                    ),
                    location(exposed.workflow, exposed.step.at),
                    path,
                )
                .with_severity(severity)
                .reaching(authority_hops(&secrets, &writes)),
            );
        }
    }
}

/// What a privileged agent takes as a command from a trusted account.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Signal {
    Comment,
    Label,
}

/// The signal that starts a gated agent, and the trigger that carries it.
fn trusted_signal<'a>(
    workflow: &'a Workflow,
    job: &Job,
    step: &Step,
    labels: &TemplateLabels,
) -> Option<(Signal, &'a Trigger)> {
    let gate = conditions(job, step).collect::<Vec<_>>().join(" ");
    let comment = workflow
        .triggers
        .iter()
        .find(|trigger| COMMENT_TRIGGERS.contains(&trigger.event.as_str()));
    if let Some(trigger) = comment
        && (gate.contains("author_association")
            || (gate.contains("comment.body") && gate.contains('@')))
    {
        return Some((Signal::Comment, trigger));
    }
    workflow
        .untrusted_triggers()
        .into_iter()
        .find(|trigger| {
            (gate.contains("label") || trigger.types.iter().any(|name| name == "labeled"))
                && !gate::anyone_can_start(trigger, conditions(job, step), labels)
        })
        .map(|trigger| (Signal::Label, trigger))
}

/// SAN106: a privileged agent obeys comments or labels from trusted accounts, and an exposed
/// agent can post them as one.
fn agent_to_agent(
    exposed: &[Exposed<'_>],
    workflows: &[&Workflow],
    labels: &TemplateLabels,
    repo: &Repo,
    findings: &mut Vec<Finding>,
) {
    let speakers = exposed
        .iter()
        .take_while(|speaker| repo.spend(speaker.job.work()))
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
        for job in &workflow.jobs {
            for step in &job.steps {
                let Some(agent) = step.agent() else {
                    continue;
                };
                let Some((signal, trigger)) = trusted_signal(workflow, job, step, labels) else {
                    continue;
                };
                if !repo.spend(job.work()) {
                    return;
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
                    if !repo.spend(PAIR) {
                        return;
                    }
                    let path = vec![
                        feed_hop(speaker.workflow, speaker.trigger),
                        agent_hop(speaker.workflow, speaker.job, speaker.step, &speaker.agent),
                        Hop {
                            node: match signal {
                                Signal::Comment => "channel://github/comments".to_owned(),
                                Signal::Label => "channel://github/labels".to_owned(),
                            },
                            kind: "channel",
                            label: match signal {
                                Signal::Comment => format!("a comment posted as {account}"),
                                Signal::Label => format!("a label added as {account}"),
                            },
                            location: None,
                        },
                        agent_hop(workflow, job, step, &agent),
                    ];
                    findings.push(Finding::new(
                        "SAN106",
                        format!(
                            "{} in {} › {} runs when a trusted account {} (`{}`), with {}. {} is \
                             exposed to `{}` and can {} as {account}, so an injection there \
                             becomes a command here{}.",
                            describe(&agent),
                            workflow.path,
                            job.id,
                            match signal {
                                Signal::Comment => "comments",
                                Signal::Label => "adds a label",
                            },
                            trigger.event,
                            if secrets.is_empty() {
                                format!("a GITHUB_TOKEN that can write {}", list(&writes))
                            } else {
                                secrets_phrase(&secrets)
                            },
                            describe(&speaker.agent),
                            speaker.trigger.event,
                            match signal {
                                Signal::Comment => "comment",
                                Signal::Label => "add labels",
                            },
                            match signal {
                                Signal::Comment => ", as in the Google ADK attack",
                                Signal::Label => "",
                            },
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
