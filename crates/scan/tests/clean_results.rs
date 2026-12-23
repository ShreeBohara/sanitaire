//! A clean result has to be earned. Each test builds a small repository for one way a scan used to
//! say "nothing found" (or something untrue) and checks what it says now.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{fs, path::PathBuf};

use sanitaire_scan::{Options, Report, Severity, sarif, scan, text};
use serde_json::{Value, json};

/// Scans a repository made of `files`. `name` has to be unique among the tests.
fn repository(name: &str, files: &[(&str, &str)]) -> Report {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("clean_results")
        .join(name);
    if root.exists() {
        fs::remove_dir_all(&root).unwrap();
    }
    fs::create_dir_all(&root).unwrap();
    for (path, content) in files {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    scan(&root, &Options::default()).unwrap()
}

/// A workflow anyone can start by opening an issue, with a publishing token next to `run`.
fn issue_workflow(run: &str) -> String {
    let run = run.replace('\n', "\n          ");
    format!(
        "on:
  issues:
    types: [opened]
permissions: {{}}
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - env:
          TITLE: ${{{{ github.event.issue.title }}}}
          NPM_TOKEN: ${{{{ secrets.NPM_TOKEN }}}}
        run: |
          {run}
"
    )
}

fn with_workflow(name: &str, workflow: &str) -> Report {
    repository(name, &[(".github/workflows/agent.yml", workflow)])
}

fn severity(report: &Report, rule: &str) -> Option<Severity> {
    report
        .findings
        .iter()
        .filter(|finding| finding.rule == rule)
        .map(|finding| finding.severity)
        .max()
}

fn rules(report: &Report) -> Vec<&'static str> {
    report.findings.iter().map(|finding| finding.rule).collect()
}

const PROMPT: &str = "\"Triage: ${{ github.event.issue.title }}\"";

// Defect 1: the agent was recognized in one spelling only.

#[test]
fn an_agent_is_found_however_it_is_started() {
    for (index, run) in [
        "claude -p PROMPT --dangerously-skip-permissions",
        "npx @anthropic-ai/claude-code -p PROMPT --dangerously-skip-permissions",
        "npx -y @anthropic-ai/claude-code@latest -p PROMPT --dangerously-skip-permissions",
        "copilot -p PROMPT --allow-all-tools",
        "claude \\\n  -p PROMPT \\\n  --dangerously-skip-permissions",
        "bunx @anthropic-ai/claude-code -p PROMPT --dangerously-skip-permissions",
        "pnpm dlx @openai/codex exec PROMPT --dangerously-bypass-approvals-and-sandbox",
        "yarn dlx @google/gemini-cli --yolo -p PROMPT",
        "uvx --from openhands-ai openhands --headless -t PROMPT",
        "./node_modules/.bin/claude -p PROMPT --dangerously-skip-permissions",
        "\"$HOME/.local/bin/claude\" -p PROMPT --dangerously-skip-permissions",
        "CI=1 DEBUG=0 claude -p PROMPT --dangerously-skip-permissions",
        "env -u X CI=1 claude -p PROMPT --dangerously-skip-permissions",
        "timeout --signal=KILL 10m claude -p PROMPT --dangerously-skip-permissions",
        "bash -c 'claude -p \"$TITLE\" --dangerously-skip-permissions'",
        "echo PROMPT | claude --print --dangerously-skip-permissions",
        "OUT=$(claude -p PROMPT --dangerously-skip-permissions)",
        "if true; then claude -p PROMPT --dangerously-skip-permissions; fi",
        "claude --dangerously-skip-permissions --print <<EOF\n${{ github.event.issue.title }}\nEOF",
        "CMD='npx @anthropic-ai/claude-code'\n$CMD -p PROMPT --dangerously-skip-permissions",
        "nohup nice -n 5 claude -p PROMPT --dangerously-skip-permissions &",
        "retry 3 claude -p PROMPT --dangerously-skip-permissions",
    ]
    .iter()
    .enumerate()
    {
        let run = run.replace("PROMPT", PROMPT);
        let report = with_workflow(&format!("started-{index}"), &issue_workflow(&run));
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::Critical),
            "{run}: {:?}",
            rules(&report)
        );
        assert_eq!(report.worst(), Some(Severity::Critical), "{run}");
    }
    // Aider asks before it runs a command even with `--yes-always`, so this is one level lower.
    let run = format!("uvx --from aider-chat aider --yes-always --message {PROMPT}");
    let report = with_workflow("started-aider", &issue_workflow(&run));
    assert_eq!(severity(&report, "SAN103"), Some(Severity::High));
}

#[test]
fn an_agent_in_a_file_the_workflow_runs_is_found() {
    let agent = "claude -p \"$TITLE\" --dangerously-skip-permissions\n";
    let script = format!("#!/bin/bash\n{agent}");
    let package = json!({"scripts": {"triage": "bash scripts/triage.sh"}}).to_string();
    let makefile = format!("triage:\n\t{agent}");
    let python = "import subprocess\nsubprocess.run([\"claude\", \"-p\", title, \
                  \"--dangerously-skip-permissions\"])\n";
    for (index, (run, path, content)) in [
        ("./scripts/triage.sh", "scripts/triage.sh", script.as_str()),
        ("bash scripts/triage.sh", "scripts/triage.sh", &script),
        ("cd scripts && ./triage.sh", "scripts/triage.sh", &script),
        ("source scripts/triage.sh", "scripts/triage.sh", &script),
        ("make triage", "Makefile", &makefile),
        ("python3 scripts/triage.py", "scripts/triage.py", python),
        ("npm run triage", "package.json", &package),
        ("pnpm --filter bot run triage", "README.md", ""),
        (
            "node scripts/start.js",
            "scripts/start.js",
            "require('child_process').spawnSync('bash', ['scripts/triage.sh'])",
        ),
    ]
    .iter()
    .enumerate()
    {
        let workflow = issue_workflow(run);
        let mut files = vec![(".github/workflows/agent.yml", workflow.as_str())];
        files.push((path, content));
        if *path == "package.json" || content.contains("triage.sh") {
            files.push(("scripts/triage.sh", &script));
        }
        // In a monorepo a script runs in its package's directory.
        files.push(("packages/bot/package.json", &package));
        files.push(("packages/bot/scripts/triage.sh", &script));
        let report = repository(&format!("file-{index}"), &files);
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::Critical),
            "{run}: {:?}",
            rules(&report)
        );
    }
}

#[test]
fn an_agent_in_an_import_or_a_container_step_is_found() {
    let workflow = |step: &str| {
        format!(
            "on: issues\npermissions: {{}}\njobs:\n  triage:\n    runs-on: ubuntu-latest\n    env: {{ \
             NPM_TOKEN: \"${{{{ secrets.NPM_TOKEN }}}}\" }}\n    steps:\n      - {step}\n"
        )
    };
    let module = "const { execSync } = require('child_process');\nmodule.exports = () => \
                  execSync('claude -p x --dangerously-skip-permissions');\n";
    let python = "import subprocess\ndef run():\n    subprocess.run(['claude', '-p', 'x', \
                  '--dangerously-skip-permissions'])\n";
    for (index, (step, files)) in [
        (
            "{ uses: actions/github-script@v8, with: { script: \"require('./ci/triage')()\" } }",
            &[("ci/triage.js", module)] as &[_],
        ),
        (
            "run: python ci/main.py",
            &[
                ("ci/main.py", "from helpers.agent import run\nrun()\n"),
                ("ci/helpers/agent.py", python),
            ],
        ),
        (
            "{ uses: \"docker://ghcr.io/acme/tools:1\", with: { args: claude -p x \
             --dangerously-skip-permissions } }",
            &[],
        ),
    ]
    .iter()
    .enumerate()
    {
        let workflow = workflow(step);
        let mut all = vec![(".github/workflows/agent.yml", workflow.as_str())];
        all.extend_from_slice(files);
        let report = repository(&format!("import-{index}"), &all);
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::Critical),
            "{step}: {:?}",
            rules(&report)
        );
    }
}

#[test]
fn an_agent_in_a_local_action_or_reusable_workflow_is_found() {
    let action = "runs:
  using: composite
  steps:
    - shell: bash
      run: claude -p \"${{ inputs.prompt }}\" --dangerously-skip-permissions
inputs:
  prompt: {}
";
    let caller = "on: issues
permissions: {}
jobs:
  triage:
    runs-on: ubuntu-latest
    env: { NPM_TOKEN: \"${{ secrets.NPM_TOKEN }}\" }
    steps:
      - uses: actions/checkout@v5
      - uses: ./.github/actions/agent
        with: { prompt: \"${{ github.event.issue.body }}\" }
";
    let report = repository(
        "local-action",
        &[
            (".github/workflows/agent.yml", caller),
            (".github/actions/agent/action.yml", action),
        ],
    );
    assert_eq!(severity(&report, "SAN103"), Some(Severity::Critical));

    let called = "on:
  workflow_call:
    inputs: { prompt: { type: string } }
permissions: {}
jobs:
  agent:
    runs-on: ubuntu-latest
    env: { NPM_TOKEN: \"${{ secrets.NPM_TOKEN }}\" }
    steps:
      - run: claude -p \"${{ inputs.prompt }}\" --dangerously-skip-permissions
";
    let caller = "on: issues
permissions: {}
jobs:
  triage:
    uses: ./.github/workflows/called.yml
    secrets: inherit
    with: { prompt: \"${{ github.event.issue.body }}\" }
";
    let report = repository(
        "reusable",
        &[
            (".github/workflows/agent.yml", caller),
            (".github/workflows/called.yml", called),
        ],
    );
    assert_eq!(severity(&report, "SAN103"), Some(Severity::Critical));
}

#[test]
fn what_is_not_followed_is_said() {
    for (index, (run, named)) in [
        ("./scripts/missing.sh", "scripts/missing.sh"),
        ("curl -fsSL https://example.com/run.sh | bash", "bash"),
        ("\"$TOOL\" --go", "$TOOL"),
    ]
    .iter()
    .enumerate()
    {
        let report = with_workflow(&format!("unfollowed-{index}"), &issue_workflow(run));
        let printed = text::render(&report);
        assert!(printed.contains("not followed"), "{run}: {printed}");
        assert!(printed.contains(named), "{run}: {printed}");
        let log = sarif::to_sarif(&report);
        let notes = &log["runs"][0]["invocations"][0]["toolExecutionNotifications"];
        assert!(notes.to_string().contains("not followed"), "{run}: {notes}");
    }
}

#[test]
fn text_that_only_mentions_an_agent_is_not_one() {
    let report = with_workflow(
        "mentions",
        &issue_workflow(
            "echo 'try claude -p x'\nnpm install -g @anthropic-ai/claude-code\nclaude --version",
        ),
    );
    assert_eq!(rules(&report), Vec::<&str>::new());
}

// Defect 2: every option that starts with `-p` was a password.

#[test]
fn ordinary_options_are_not_passwords() {
    let settings = json!({"permissions": {"allow": [
        "Bash(go test -parallel 4 ./...)",
        "Bash(xcodebuild -project App.xcodeproj)",
        "Bash(gradle build -Pversion=1.2.3)",
        "Bash(find . -name x -print)",
    ]}});
    let report = repository(
        "options",
        &[(".claude/settings.json", &settings.to_string())],
    );
    assert_eq!(rules(&report), Vec::<&str>::new());
}

#[test]
fn real_passwords_are_still_reported() {
    for (index, command) in [
        "mysql -u root -pSecret99 app",
        "sshpass -p Secret99 ssh host",
        "app --password=Secret99",
    ]
    .iter()
    .enumerate()
    {
        let settings = json!({"permissions": {"allow": [format!("Bash({command})")]}});
        let report = repository(
            &format!("password-{index}"),
            &[(".claude/settings.json", &settings.to_string())],
        );
        assert!(rules(&report).contains(&"SAN202"), "{command}");
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("Secret99"), "{command}");
    }
}

// Defect 3: a file that did not parse was one line of text and exit status 0.

fn mcp_with_token(comment: &str) -> String {
    let token = format!("ghp_{}", "EXAMPLE0".repeat(5).split_at(36).0);
    format!(
        "{{\n  {comment}\n  \"servers\": {{\n    \"github\": {{\n      \"command\": \"server\",\n      \
         \"env\": {{ \"GITHUB_TOKEN\": \"{token}\" }},\n    }},\n  }}\n}}\n"
    )
}

#[test]
fn comments_do_not_hide_a_secret() {
    let report = repository(
        "commented",
        &[(".vscode/mcp.json", &mcp_with_token("// our servers"))],
    );
    assert_eq!(severity(&report, "SAN202"), Some(Severity::Critical));
    assert!(report.errors.is_empty(), "{:?}", report.errors);
}

#[test]
fn a_file_that_cannot_be_read_is_never_a_pass() {
    let broken = mcp_with_token("this is not JSON");
    let report = repository("broken-secret", &[(".vscode/mcp.json", &broken)]);
    assert_eq!(severity(&report, "SAN202"), Some(Severity::Critical));
    assert_eq!(report.errors.len(), 1);

    for (name, path) in [
        ("broken-config", ".mcp.json"),
        ("broken-workflow", ".github/workflows/agent.yml"),
    ] {
        let report = repository(name, &[(path, "{ \"a\": [ }")]);
        assert_eq!(rules(&report), ["SAN301"], "{name}");
        // Whatever level `--fail-on` names, this fails.
        assert_eq!(report.worst(), Some(Severity::Critical), "{name}");
        assert!(text::render(&report).contains("not a clean result"));
        let log = sarif::to_sarif(&report);
        let run = &log["runs"][0]["invocations"][0];
        assert_eq!(run["executionSuccessful"], json!(false), "{name}");
        assert_eq!(run["toolExecutionNotifications"][0]["level"], "error");
        assert_eq!(log["runs"][0]["results"][0]["ruleId"], "SAN301");
    }
}

/// The files that a report says it could not read.
fn unread(report: &Report) -> Vec<&str> {
    let findings = report.findings.iter();
    findings
        .filter(|finding| finding.rule == "SAN301")
        .map(|finding| finding.location.file.as_str())
        .collect()
}

#[test]
fn a_file_that_nests_too_deeply_is_not_a_pass() {
    type Shape = fn(usize) -> String;
    let agent = issue_workflow(&format!("claude -p {PROMPT}"));
    let shapes: [(&str, Shape); 6] = [
        ("lists", |levels| format!("\n  {}x", "- ".repeat(levels))),
        ("keys", |levels| format!("\n  {}x", "? ".repeat(levels))),
        ("lines", |levels| {
            let line = |level| format!("\n{}a:", " ".repeat(level));
            (1..=levels).map(line).collect()
        }),
        ("brackets", |levels| {
            format!("{}{}", "[".repeat(levels), "]".repeat(levels))
        }),
        ("mixed", |levels| {
            let brackets = "[".repeat(100) + &"]".repeat(100);
            format!("\n  {}{brackets}", "- ".repeat(levels - 100))
        }),
        // The text goes half as deep as what it stands for.
        ("alias", |levels| {
            let brackets = "[".repeat(100) + &"]".repeat(100);
            let (open, close) = ("[".repeat(levels - 101), "]".repeat(levels - 101));
            format!("\n  - &a {brackets}\n  - {open}*a {close}")
        }),
    ];
    for (name, shape) in shapes {
        // The workflow itself is the first level.
        for (levels, is_read) in [(255, true), (256, false), (2_000, false)] {
            let deep = format!("{agent}x: {}\n", shape(levels));
            let report = repository(
                &format!("deep-{name}-{levels}"),
                &[
                    (".github/workflows/agent.yml", agent.as_str()),
                    (".github/workflows/deep.yml", deep.as_str()),
                ],
            );
            let expected: &[&str] = if is_read {
                &[]
            } else {
                &[".github/workflows/deep.yml"]
            };
            assert_eq!(unread(&report), expected, "{name}, {levels}");
            // The other workflow is checked in any case.
            let found = rules(&report);
            let agents = found.iter().filter(|rule| **rule == "SAN101").count();
            assert_eq!(agents, 1 + usize::from(is_read), "{name}, {levels}");
        }
    }
}

#[test]
fn deep_nesting_is_said_in_every_file_that_is_yaml() {
    let deep = format!("x: \n  {}x\n", "- ".repeat(300));
    let agent = "anthropics/claude-code-action@v1";
    let steps = format!("runs:\n  using: composite\n  steps:\n    - uses: {agent}\n{deep}");
    let local = issue_steps(&["uses: ./.github/actions/triage"]);
    let given = format!("action: {agent}\nwith: |\n  x: {}x", "[".repeat(300));
    let wrapped = issue_action("acme/retry@v3", &given);
    let lock = format!("# {agent}\n{deep}");
    for (name, files, unread_file, note) in [
        (
            "action",
            vec![
                (".github/workflows/a.yml", local.as_str()),
                (".github/actions/triage/action.yml", steps.as_str()),
            ],
            Some(".github/actions/triage/action.yml"),
            Some("its action.yml could not be read (nested too deeply to read)"),
        ),
        (
            "wrapped",
            vec![(".github/workflows/a.yml", wrapped.as_str())],
            Some(".github/workflows/a.yml"),
            Some("the agent's inputs in triage › acme/retry@v3, line 9, could not be read: "),
        ),
        (
            "lock",
            vec![(".github/workflows/actions.lock", lock.as_str())],
            Some(".github/workflows/actions.lock"),
            None,
        ),
        (
            "accepted",
            vec![(".sanitaire-scan.yml", deep.as_str())],
            Some(".sanitaire-scan.yml"),
            None,
        ),
    ] {
        let report = repository(&format!("deep-{name}"), &files);
        assert_eq!(unread(&report), Vec::from_iter(unread_file), "{name}");
        let printed = text::render(&report);
        assert!(printed.contains(note.unwrap_or_default()), "{printed}");
    }
}

#[test]
fn a_file_that_copies_too_much_is_not_a_pass() {
    // Every anchor keeps a copy of all that is in it.
    let anchors = (0..200).map(|at| format!("&a{at} [")).collect::<String>();
    let nested = format!("{anchors}{}{}", "x, ".repeat(3_000), "]".repeat(200));
    let aliases = |count: usize| {
        let long = "x".repeat(100_000);
        format!("\n  - &a {long}\n{}", "  - *a\n".repeat(count))
    };
    // The parser writes out the prefix of a tag at every value.
    let prefix = format!("%TAG !e! tag:{}\n---\n", "x".repeat(100_000));
    let tags =
        |value: &str, count: usize| format!("\n{}", format!("  - !e!a {value}\n").repeat(count));
    let tag_and_aliases =
        |value: &str| format!("\n  - &a !e!a {value}\n{}", "  - *a\n".repeat(700));
    for (name, head, text, is_read) in [
        ("nested", "", nested, false),
        ("aliases", "", aliases(700), false),
        ("aliases-few", "", aliases(50), true),
        ("tags", &prefix, tags("b", 700), false),
        ("tags-list", &prefix, tags("[]", 700), false),
        ("tags-map", &prefix, tags("{}", 700), false),
        ("tags-few", &prefix, tags("b", 50), true),
        ("tags-alias", &prefix, tag_and_aliases("b"), false),
        ("tags-list-alias", &prefix, tag_and_aliases("[]"), false),
    ] {
        let workflow = format!("{head}{}x: {text}\n", issue_workflow("true"));
        let report = with_workflow(&format!("copies-{name}"), &workflow);
        assert_eq!(unread(&report).is_empty(), is_read, "{name}");
        let is_said = text::render(&report).contains("its anchors or tags copy too much to read");
        assert_eq!(is_said, !is_read, "{name}");
    }
}

#[cfg(unix)]
#[test]
fn a_link_out_of_the_repository_is_not_read_and_not_a_pass() {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("clean_results/linked");
    if root.exists() {
        fs::remove_dir_all(&root).unwrap();
    }
    fs::create_dir_all(root.join("repo/config")).unwrap();
    fs::write(root.join("outside.json"), mcp_with_token("")).unwrap();
    std::os::unix::fs::symlink("../outside.json", root.join("repo/.mcp.json")).unwrap();
    let report = scan(&root.join("repo"), &Options::default()).unwrap();
    assert_eq!(rules(&report), ["SAN301"]);

    // A link that stays inside is read like the file it leads to.
    fs::write(root.join("repo/config/servers.json"), mcp_with_token("")).unwrap();
    fs::remove_file(root.join("repo/.mcp.json")).unwrap();
    std::os::unix::fs::symlink("config/servers.json", root.join("repo/.mcp.json")).unwrap();
    let report = scan(&root.join("repo"), &Options::default()).unwrap();
    assert_eq!(rules(&report), ["SAN202"]);
}

// Defect 4: every agent with a tool list was "the Clinejection chain".

fn cached_agent(tools: &str) -> String {
    format!(
        "on:
  issues:
    types: [opened]
permissions: {{}}
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          prompt: ${{{{ github.event.issue.title }}}}
          claude_args: --allowedTools \"{tools}\"
          allowed_non_write_users: \"*\"
"
    )
}

const RELEASE: &str = "on:
  push:
    branches: [main]
permissions: {}
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@v4
        with: { path: ~/.npm, key: npm }
      - run: npm publish
        env: { NPM_TOKEN: \"${{ secrets.NPM_TOKEN }}\" }
";

#[test]
fn an_agent_that_cannot_run_code_is_not_told_as_clinejection() {
    let report = |name: &str, tools: &str| {
        repository(
            name,
            &[
                (".github/workflows/triage.yml", &cached_agent(tools)),
                (".github/workflows/release.yml", RELEASE),
            ],
        )
    };
    let limited = report("read-only", "Bash(gh issue view:*),Bash(gh label list:*)");
    assert!(!text::render(&limited).contains("Clinejection"));
    assert_eq!(severity(&limited, "SAN105"), None);
    assert_eq!(severity(&limited, "SAN104"), None);
    assert_eq!(severity(&limited, "SAN101"), Some(Severity::Medium));

    // One command that runs code is enough to reach the cache, but it is not a free shell.
    let some = report("some-commands", "Bash(gh issue view:*),Bash(npm test:*)");
    assert_eq!(severity(&some, "SAN105"), Some(Severity::High));

    let free = report("free-shell", "Bash,Read");
    assert_eq!(severity(&free, "SAN105"), Some(Severity::Critical));
    assert!(text::render(&free).contains("Clinejection"));
}

#[test]
fn a_pull_request_trigger_does_not_hide_the_cache_path() {
    // Reviews run in the pull request's own cache scope, issues in the default branch's. The order
    // they are written in must not matter.
    let agent = cached_agent("Bash").replace(
        "on:\n  issues:",
        "on:\n  pull_request_review: {}\n  issues:",
    );
    let report = repository(
        "trigger-order",
        &[
            (".github/workflows/triage.yml", &agent),
            (".github/workflows/release.yml", RELEASE),
        ],
    );
    assert_eq!(severity(&report, "SAN105"), Some(Severity::Critical));
}

#[test]
fn workflows_that_call_each_other_stay_bounded() {
    let calls = (0..12)
        .map(|index| format!("  j{index}: {{ uses: ./.github/workflows/a.yml }}\n"))
        .collect::<String>();
    let workflow = format!("on: [issues, workflow_call]\njobs:\n{calls}");
    let report = repository("recursive", &[(".github/workflows/a.yml", &workflow)]);
    assert!(text::render(&report).contains("too deeply or too often"));
}

#[test]
fn a_long_name_is_not_copied_into_every_step() {
    let name = "n".repeat(100_000);
    let workflow = format!(
        "on: issues\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - name: {name}\n        uses: ./act\n"
    );
    let steps = "    - { shell: bash, run: ls }\n".repeat(200);
    let action = format!("runs:\n  using: composite\n  steps:\n{steps}");
    let report = repository(
        "long-name",
        &[
            (".github/workflows/a.yml", &workflow),
            ("act/action.yml", &action),
        ],
    );
    assert!(text::render(&report).contains("too much to read all of it"));
}

#[test]
fn inputs_that_grow_too_large_are_noted() {
    // Each of 200 steps repeats a long input 100 times.
    let value = "x".repeat(20_000);
    let run = "${{ inputs.a }} ".repeat(100);
    let steps = format!("    - {{ shell: bash, run: \"{run}\" }}\n").repeat(200);
    let action = format!("inputs: {{ a: {{}} }}\nruns:\n  using: composite\n  steps:\n{steps}");
    let workflow = format!(
        "on: issues\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./act\n        with: {{ a: {value} }}\n"
    );
    let report = repository(
        "large-inputs",
        &[
            (".github/workflows/a.yml", &workflow),
            ("act/action.yml", &action),
        ],
    );
    assert!(text::render(&report).contains("too large to read all of it"));
}

// Defect 5: following the advice did not clear the finding, and nothing else did either.

#[test]
fn the_advised_gates_clear_the_finding() {
    let agent = "claude -p \\\"$TITLE\\\" --dangerously-skip-permissions";
    let workflow = |on: &str, condition: &str| {
        format!(
            "on:\n  {on}\npermissions: {{}}\njobs:\n  agent:\n    if: {condition}\n    \
             runs-on: ubuntu-latest\n    env: {{ NPM_TOKEN: \"${{{{ secrets.NPM_TOKEN }}}}\" }}\n    \
             steps:\n      - run: \"{agent}\"\n"
        )
    };
    for (index, (on, condition)) in [
        ("issues: { types: [labeled] }", "github.event.label.name == 'run-agent'"),
        ("pull_request_target: { types: [labeled] }", "${{ github.event.label.name == 'run-agent' }}"),
        ("workflow_dispatch: {}", "true"),
        (
            "issue_comment: { types: [created] }",
            "contains(fromJSON('[\"OWNER\", \"MEMBER\", \"COLLABORATOR\"]'), github.event.comment.author_association)",
        ),
    ]
    .iter()
    .enumerate()
    {
        let report = with_workflow(&format!("gated-{index}"), &workflow(on, condition));
        // What is left is that the agent may run anything, which no gate changes.
        assert_eq!(rules(&report), ["SAN203"], "{on} {condition}");
    }
    for (index, (on, condition)) in [
        // The label stays on the issue, so anyone's edit starts the agent again.
        (
            "issues: { types: [labeled, edited] }",
            "contains(github.event.issue.labels.*.name, 'run-agent')",
        ),
        (
            "issues: { types: [opened, labeled] }",
            "github.event.label.name != 'skip'",
        ),
        (
            "issue_comment: {}",
            "contains(github.event.comment.body, '@agent')",
        ),
        (
            "issues: { types: [opened, labeled] }",
            "github.event.label.name == 'run-agent' || github.event.action == 'opened'",
        ),
    ]
    .iter()
    .enumerate()
    {
        let report = with_workflow(&format!("ungated-{index}"), &workflow(on, condition));
        assert!(rules(&report).contains(&"SAN101"), "{on} {condition}");
    }
}

#[test]
fn a_label_that_an_issue_template_applies_is_no_gate() {
    let workflow = "on:\n  issues: { types: [labeled] }\npermissions: {}\njobs:\n  agent:\n    \
                    if: github.event.label.name == 'bug'\n    runs-on: ubuntu-latest\n    steps:\n      \
                    - run: claude -p x --dangerously-skip-permissions\n";
    let deep = format!("body: \n  {}x\n", "- ".repeat(300));
    let front = format!("---\n{deep}---\nHi\n");
    for (index, (path, template)) in [
        (
            ".github/ISSUE_TEMPLATE/bug.yml",
            "name: Bug\nlabels: [\"Bug\"]\nbody: []\n",
        ),
        (
            ".github/ISSUE_TEMPLATE/bug.md",
            "---\nname: Bug\nlabels: triage, bug\n---\nHi\n",
        ),
        (
            ".github/ISSUE_TEMPLATE/bom.yml",
            "\u{feff}name: Bug\nlabels: [bug]\nbody: []\n",
        ),
        // One that cannot be read may apply any label.
        (".github/ISSUE_TEMPLATE/broken.yml", "labels: [bug"),
        (".github/ISSUE_TEMPLATE/deep.yml", &deep),
        (".github/ISSUE_TEMPLATE/deep.md", &front),
    ]
    .iter()
    .enumerate()
    {
        let report = repository(
            &format!("template-{index}"),
            &[(".github/workflows/agent.yml", workflow), (path, template)],
        );
        assert!(rules(&report).contains(&"SAN101"), "{path}");
    }
}

#[test]
fn a_suppressed_finding_needs_a_reason_and_stays_in_the_counts() {
    let workflow = issue_workflow(&format!(
        "claude -p {PROMPT} --dangerously-skip-permissions"
    ));
    let files = |suppressions| {
        [
            (".github/workflows/agent.yml", workflow.as_str()),
            (".sanitaire-scan.yml", suppressions),
        ]
    };
    let before = with_workflow("suppress-before", &workflow);
    let accepted = "suppress:
  - rule: SAN103
    file: .github/workflows/agent.yml
    reason: The token can only publish to a test registry.
";
    let after = repository("suppress-after", &files(accepted));
    assert!(!rules(&after).contains(&"SAN103"));
    assert_eq!(after.findings.len() + 1, before.findings.len());
    let value = serde_json::to_value(&after).unwrap();
    assert_eq!(value["suppressed_summary"]["critical"], 1);
    assert_eq!(value["suppressed"][0]["rule"], "SAN103");
    let printed = text::render(&after);
    assert!(printed.contains("SUPPRESSED SAN103"), "{printed}");
    assert!(printed.contains("only publish to a test registry"));
    assert!(printed.contains("1 suppressed"), "{printed}");
    let log = sarif::to_sarif(&after);
    let suppressed = log["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|result| result["suppressions"][0]["justification"].is_string())
        .count();
    assert_eq!(suppressed, 1);

    // Without a reason nothing is suppressed, and the file is itself a finding.
    for (index, bad) in [
        "suppress:\n  - rule: SAN103\n    file: .github/workflows/agent.yml\n",
        "suppress:\n  - rule: SAN103\n    file: .github/workflows/agent.yml\n    reason: ' '\n",
        "suppress:\n  - {rule: SAN999, file: a, reason: no such rule at all}\n",
        "suppress: [",
    ]
    .iter()
    .enumerate()
    {
        let report = repository(&format!("suppress-bad-{index}"), &files(bad));
        let found = rules(&report);
        assert!(found.contains(&"SAN103"), "{bad}");
        assert!(found.contains(&"SAN301"), "{bad}");
    }

    // One that matches nothing is mentioned, so it does not outlive its finding unnoticed.
    let unused = accepted.replace("SAN103", "SAN107");
    let report = repository("suppress-unused", &files(&unused));
    assert!(text::render(&report).contains("matches no finding"));
}

#[test]
fn every_sarif_shape_validates() {
    let schema: Value = serde_json::from_str(
        &fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/schema/sarif-2.1.0.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let workflow = issue_workflow(&format!("./missing.sh\nclaude -p {PROMPT}"));
    let report = repository(
        "sarif",
        &[
            (".github/workflows/agent.yml", &workflow),
            (".mcp.json", "{"),
            (
                ".sanitaire-scan.yml",
                "suppress:\n  - {rule: SAN101, file: .github/workflows/agent.yml, reason: Only a test.}\n",
            ),
        ],
    );
    let log = sarif::to_sarif(&report);
    let errors = validator
        .iter_errors(&log)
        .map(|error| format!("{} at {}", error, error.instance_path()))
        .collect::<Vec<_>>();
    assert!(errors.is_empty(), "{errors:#?}");
}

// The next tests hold what an independent review of these changes got past them.

/// `issue_workflow` whose step says `with` in place of `run`: an action and its inputs.
fn issue_action(uses: &str, with: &str) -> String {
    let with = with.replace('\n', "\n          ");
    format!(
        "on:
  issues:
    types: [opened]
permissions: {{}}
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: {uses}
        with:
          {with}
        env:
          NPM_TOKEN: ${{{{ secrets.NPM_TOKEN }}}}
"
    )
}

#[test]
fn nothing_in_a_script_hides_the_agent_after_it() {
    let agent = "claude -p hi --dangerously-skip-permissions";
    for (index, run) in [
        "(( n = 1 << 2 ))\nAGENT",
        "n=$(( 1 << 2 ))\nAGENT",
        "for ((i = 1 << 1; i < 4; i++)); do\nAGENT\ndone",
        "x=${a:-\"}\"}\nAGENT",
        "x=\"${a:-it's}\"\nAGENT",
        "x=${a:-$(AGENT)}",
        "function ask { AGENT; }\nask",
        "coproc AGENT",
        "git bisect run AGENT",
        "git submodule foreach 'AGENT'",
        "git rebase main --exec 'AGENT'",
        "git config alias.ask '!AGENT'",
        "trap 'AGENT' EXIT",
        "Start-Process claude -ArgumentList '-p hi --dangerously-skip-permissions'",
        "alias ask='AGENT'",
        "list=(\n  one # it's a comment\n)\nAGENT",
        "cat issue.md | claude -p '' --dangerously-skip-permissions",
    ]
    .iter()
    .enumerate()
    {
        let run = run.replace("AGENT", agent);
        let report = with_workflow(&format!("hidden-{index}"), &issue_workflow(&run));
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::Critical),
            "{run}"
        );
        assert_eq!(report.errors.len(), 0, "{run}");
    }
}

#[test]
fn a_script_is_read_in_the_language_of_its_shell() {
    let agent = "claude -p hi --dangerously-skip-permissions";
    for (index, (shell, before)) in [
        ("cmd", "echo Don't panic"),
        ("cmd", "rem \"quoted\ncall"),
        ("pwsh", "$path = \"C:\\work\\\""),
        ("pwsh", "Write-Host \"a `\" quote\""),
        ("pwsh", "<# it's a comment #>"),
        ("pwsh", "$text = @'\nit's text\n'@"),
    ]
    .iter()
    .enumerate()
    {
        let run = if before.ends_with("call") {
            format!("{before} {agent}")
        } else {
            format!("{before}\n{agent}")
        };
        let workflow = issue_workflow(&run).replace(
            "        run: |",
            &format!("        shell: {shell}\n        run: |"),
        );
        let report = with_workflow(&format!("dialect-{index}"), &workflow);
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::Critical),
            "{before}"
        );
        assert_eq!(report.errors.len(), 0, "{before}");
    }
}

#[test]
fn the_runner_decides_the_language_when_the_step_does_not() {
    // PowerShell ends the first quote at the backslash, `sh` at the end of the next line.
    let run =
        "$path = \"C:\\work\\\"\nclaude `\n  -p hi --dangerously-skip-permissions\necho \"done\"";
    for (index, runner) in [
        "windows-latest",
        "[self-hosted, Windows]",
        "${{ matrix.os }}",
        "our-own-machine",
    ]
    .iter()
    .enumerate()
    {
        let workflow = issue_workflow(run).replace("ubuntu-latest", runner);
        let report = with_workflow(&format!("runner-{index}"), &workflow);
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::Critical),
            "{runner}"
        );
        assert_eq!(report.errors.len(), 0, "{runner}");
    }
}

#[test]
fn a_script_that_ends_inside_a_quote_is_not_a_pass() {
    for (index, run) in [
        "echo \"unfinished\nmake build",
        "echo 'unfinished\nmake build",
        "cat <<END\nmake build",
        "x=${a:-\nmake build",
        "x=$(make build",
    ]
    .iter()
    .enumerate()
    {
        let report = with_workflow(&format!("open-{index}"), &issue_workflow(run));
        assert_eq!(rules(&report), ["SAN301"], "{run}");
        assert!(text::render(&report).contains("INCOMPLETE"), "{run}");
    }
    // The file to look at is the script, not the workflow that runs it.
    let report = repository(
        "open-file",
        &[
            (".github/workflows/agent.yml", &issue_workflow("ci/a.sh")),
            ("ci/a.sh", "#!/bin/sh\necho \"unfinished\nmake build\n"),
        ],
    );
    assert_eq!(rules(&report), ["SAN301"]);
    assert_eq!(report.findings[0].location.file, "ci/a.sh");
}

#[test]
fn a_line_that_starts_an_agent_is_reported_even_if_the_script_is_misread() {
    let agent = "claude -p hi --dangerously-skip-permissions";
    for (index, run) in [
        "echo \"unfinished\nAGENT",
        "cat > run.sh <<'END'\nAGENT\nEND\nsh ./other/run.sh",
        "echo AGENT > run.sh\nsh run.sh",
        "echo AGENT | sh",
        // The reader finds the first one only.
        "claude -p hi --allowedTools Read\nfoo \"unfinished\nAGENT",
    ]
    .iter()
    .enumerate()
    {
        let run = run.replace("AGENT", agent);
        let report = with_workflow(&format!("line-{index}"), &issue_workflow(&run));
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::Critical),
            "{run}"
        );
    }
    // Text about an agent stays text.
    for (index, run) in [
        "echo \"Run claude -p to try it\"",
        "git commit -m \"docs: explain claude -p and codex exec\"",
        "# claude -p hi",
        "cat > notes.md <<'END'\nclaude -p hi\nEND",
        "echo \"Usage:\n  claude -p hi\n\"",
        "git commit -m \"docs: say more\n\nclaude -p works now\"",
    ]
    .iter()
    .enumerate()
    {
        let report = with_workflow(&format!("about-{index}"), &issue_workflow(run));
        assert_eq!(rules(&report), Vec::<&str>::new(), "{run}");
    }
}

#[test]
fn a_condition_that_is_always_true_is_no_gate() {
    let trusted = "github.event.comment.author_association == 'OWNER'";
    for (index, (condition, gated)) in [
        (format!("${{{{ {trusted} }}}}"), true),
        (format!("|-\n      ${{{{ {trusted} }}}}"), true),
        (format!("|\n      ${{{{ {trusted} }}}}"), false),
        (format!(">\n      ${{{{ {trusted} }}}}"), false),
        (format!("\"${{{{ {trusted} }}}} \""), false),
        // Without `${{ }}` the whole text is the expression.
        (format!("|\n      {trusted}"), true),
    ]
    .iter()
    .enumerate()
    {
        let workflow = issue_workflow("claude -p hi")
            .replace("issues:\n    types: [opened]", "issue_comment: {}")
            .replace("  triage:\n", &format!("  triage:\n    if: {condition}\n"));
        let report = with_workflow(&format!("always-{index}"), &workflow);
        assert_eq!(!rules(&report).contains(&"SAN101"), *gated, "{condition}");
        let explained = text::render(&report).contains("always true");
        assert_eq!(explained, !gated, "{condition}");
    }
}

#[test]
fn an_earlier_label_does_not_gate_later_comments() {
    for (index, (on, event)) in [
        (
            "pull_request_review_comment: { types: [created] }",
            "pull_request",
        ),
        (
            "pull_request_review: { types: [submitted] }",
            "pull_request",
        ),
        ("issue_comment: { types: [created] }", "issue"),
        ("discussion_comment: { types: [created] }", "discussion"),
    ]
    .iter()
    .enumerate()
    {
        let condition = format!("contains(github.event.{event}.labels.*.name, 'agent')");
        let workflow = issue_workflow("claude -p hi")
            .replace("issues:\n    types: [opened]", on)
            .replace("  triage:\n", &format!("  triage:\n    if: {condition}\n"));
        let report = with_workflow(&format!("stale-label-{index}"), &workflow);
        assert!(rules(&report).contains(&"SAN101"), "{on}");
    }
}

#[test]
fn a_command_given_to_another_action_is_read() {
    let agent = "claude -p hi --dangerously-skip-permissions";
    for (index, (uses, with)) in [
        ("nick-fields/retry@v3", "command: AGENT"),
        ("appleboy/ssh-action@v1", "script: |\n  cd app\n  AGENT"),
        ("someone/unknown@v1", "runCmd: AGENT"),
        ("someone/unknown@v1", "on-retry-command: AGENT"),
        // Any other input, unless it holds text for people.
        ("someone/unknown@v1", "options: |\n  AGENT"),
        (
            "someone/unknown@v1",
            "action: anthropics/claude-code-base-action@v1\nwith: |\n  claude_args: --dangerously-skip-permissions",
        ),
    ]
    .iter()
    .enumerate()
    {
        let with = with.replace("AGENT", agent);
        let report = with_workflow(&format!("handed-{index}"), &issue_action(uses, &with));
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::Critical),
            "{uses} {with}"
        );
    }
    let report = with_workflow(
        "handed-text",
        &issue_action("someone/comment@v1", "body: Run claude -p to try it"),
    );
    assert_eq!(rules(&report), Vec::<&str>::new());
}

#[test]
fn every_secret_an_agent_reaches_counts() {
    let workflow = |before: &str, value: &str| {
        issue_workflow("claude -p hi --dangerously-skip-permissions")
            .replace("${{ secrets.NPM_TOKEN }}", value)
            .replace("      - uses: actions/checkout@v5\n", before)
    };
    let app = "      - uses: actions/create-github-app-token@v2\n        id: app\n        \
               with: { app-id: 1, private-key: \"${{ vars.NOT_A_SECRET }}\" }\n";
    for (index, (before, value, named)) in [
        (
            app,
            "${{ steps.app.outputs.token }}",
            "steps.app.outputs.token",
        ),
        ("", "${{ toJSON(secrets) }}", "toJSON(secrets)"),
        ("", "${{ Secrets.npm_token }}", "NPM_TOKEN"),
        ("", "${{ SECRETS['NPM_TOKEN'] }}", "NPM_TOKEN"),
        ("", "${{ secrets[matrix.name] }}", "secrets[matrix.name]"),
        // It may be any of them, whatever stands in the brackets.
        (
            "",
            "${{ secrets[format('{0}', env.CLAUDE_KEY)] }}",
            "secrets[format(",
        ),
    ]
    .iter()
    .enumerate()
    {
        let report = with_workflow(&format!("reached-{index}"), &workflow(before, value));
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::Critical),
            "{value}"
        );
        assert!(text::render(&report).contains(named), "{value}");
    }
    // The workflow's own token is not a secret of someone's, whatever its case.
    let report = with_workflow("reached-own", &workflow("", "${{ secrets.github_token }}"));
    assert_eq!(severity(&report, "SAN103"), None);
}

#[test]
fn an_action_that_lets_its_agent_run_commands_says_so() {
    for (index, (uses, with, expected)) in [
        (
            "google-github-actions/run-gemini-cli@v0",
            "prompt: hi",
            Some(Severity::High),
        ),
        (
            "google-github-actions/run-gemini-cli@v0",
            "prompt: hi\nsettings: '{\"tools\": {\"core\": [\"read_file\"]}}'",
            None,
        ),
        (
            "openai/codex-action@v1",
            "allow-users: '*'\nprompt: hi",
            Some(Severity::Medium),
        ),
        (
            "openai/codex-action@v1",
            "allow-users: '*'\nprompt: hi\nsandbox: read-only",
            None,
        ),
        (
            "openai/codex-action@v1",
            "allow-users: '*'\nprompt: hi\ncodex-args: '[\"--sandbox\", \"read-only\"]'",
            None,
        ),
        // Naming the sandbox is not enough.
        (
            "openai/codex-action@v1",
            "allow-users: '*'\nprompt: hi\ncodex-args: --sandbox workspace-write",
            Some(Severity::Medium),
        ),
        (
            "sst/opencode/github@latest",
            "prompt: hi",
            Some(Severity::High),
        ),
    ]
    .iter()
    .enumerate()
    {
        // OpenCode's action checks who opened an issue, but knows nothing of this event.
        let workflow = issue_action(uses, with);
        let workflow = if uses.contains("opencode") {
            workflow.replace("issues:\n    types: [opened]", "pull_request_target:")
        } else {
            workflow
        };
        let report = with_workflow(&format!("default-{index}"), &workflow);
        assert_eq!(severity(&report, "SAN104"), *expected, "{uses} {with}");
    }
}

#[test]
fn an_action_that_checks_who_started_it_is_gated_until_that_is_turned_off() {
    let on = |event: &str, uses: &str, with: &str| {
        let workflow = issue_action(uses, with);
        with_workflow(
            "checks-access",
            &workflow.replace("issues:\n    types: [opened]", event),
        )
    };
    let codex = "openai/codex-action@v1";
    let opencode = "anomalyco/opencode/github@latest";
    for (event, uses, with) in [
        ("issues:", codex, "prompt: hi"),
        ("issues:", codex, "prompt: hi\nallow-bots: false"),
        ("pull_request_target:", codex, "prompt: hi"),
        ("issues:", opencode, "model: some/model"),
        ("issue_comment:", opencode, "model: some/model"),
    ] {
        let report = on(event, uses, with);
        assert_eq!(severity(&report, "SAN101"), None, "{event} {uses} {with}");
        // It is quiet, but no all-clear.
        assert!(
            text::render(&report).contains("runs here when a maintainer asks for it"),
            "{event} {uses} {with}"
        );
    }
    for (event, uses, with) in [
        ("issues:", codex, "prompt: hi\nallow-users: '*'"),
        ("issues:", codex, "prompt: hi\nallow-users: someone"),
        ("issues:", codex, "prompt: hi\nallow-bots: true"),
        ("issues:", codex, "prompt: hi\nallow-bot-users: 'some[bot]'"),
        ("issues:", "acme/codex-action@v1", "prompt: hi"),
        ("workflow_run:", codex, "prompt: hi"),
        ("discussion:", opencode, "model: some/model"),
    ] {
        let report = on(event, uses, with);
        assert_ne!(severity(&report, "SAN101"), None, "{event} {uses} {with}");
    }
}

#[test]
fn matrix_values_that_are_not_tried_are_said() {
    let workflow = |tools: &str| {
        issue_workflow("${{ matrix.tool }} ${{ matrix.flag }}").replace(
            "  triage:\n",
            &format!(
                "  triage:\n    strategy:\n      matrix:\n        tool: [{tools}]\n        \
                 flag: ['--version', '-p hi']\n"
            ),
        )
    };
    let many = (0..17).map(|n| format!("tool{n}")).collect::<Vec<_>>();
    let report = with_workflow("matrix-many", &workflow(&many.join(", ")));
    assert!(text::render(&report).contains("only 16 were"));
    // A few are all tried, in every combination.
    let report = with_workflow("matrix-few", &workflow("claude, make"));
    assert!(rules(&report).contains(&"SAN101"));
    assert!(!text::render(&report).contains("only 16 were"));
}

#[test]
fn the_action_that_checks_who_started_it_is_gated() {
    let workflow = |uses: &str, with: &str| {
        issue_action(uses, &format!("prompt: hi\n{with}"))
            .replace("issues:\n    types: [opened]", "issue_comment: {}")
    };
    let official = "anthropics/claude-code-action@v1";
    let report = with_workflow("checks", &workflow(official, ""));
    assert_eq!(rules(&report), Vec::<&str>::new());
    for (index, (uses, with)) in [
        (official, "allowed_non_write_users: \"*\""),
        (official, "allowed_bots: \"*\""),
        // These have no such check, or none that is known.
        ("anthropics/claude-code-base-action@v1", ""),
        ("anthropics/claude-code-action/base-action@v1", ""),
        ("someone/claude-code-action@v1", ""),
    ]
    .iter()
    .enumerate()
    {
        let report = with_workflow(&format!("checks-{index}"), &workflow(uses, with));
        assert!(rules(&report).contains(&"SAN101"), "{uses} {with}");
        if let Some((input, _)) = with.split_once(':') {
            assert!(text::render(&report).contains(input), "{with}");
        }
    }
}

#[test]
fn programs_that_share_an_agents_name_are_not_agents() {
    let report = with_workflow(
        "namesakes",
        &issue_workflow("copilot svc deploy --name api\nagent -p 8080\n./agent -p 127.0.0.1:80"),
    );
    assert!(!rules(&report).iter().any(|rule| rule.starts_with("SAN10")));
    let settings =
        |command: &str| json!({"permissions": {"allow": [format!("Bash({command})")]}}).to_string();
    let sentence = settings("git commit -m 'redis-cli -a replaced by a file'");
    let report = repository("sentence", &[(".claude/settings.json", &sentence)]);
    assert!(!rules(&report).contains(&"SAN202"));
    for (name, command) in [
        ("redis-word", "redis-cli -a hunter ping"),
        ("redis-file", "redis-cli -a hunter is-ready.lua"),
        ("redis-password", "redis-cli -a Secret99 ping"),
    ] {
        let report = repository(name, &[(".claude/settings.json", &settings(command))]);
        assert!(rules(&report).contains(&"SAN202"), "{command}");
    }
}

#[test]
fn accepting_an_unread_file_does_not_make_it_read() {
    let report = repository(
        "accepted-unread",
        &[
            (".mcp.json", "{ \"a\": [ }"),
            (
                ".sanitaire-scan.yml",
                "suppress:\n  - rule: SAN301\n    file: .mcp.json\n    reason: A template.\n",
            ),
        ],
    );
    assert_eq!(rules(&report), Vec::<&str>::new());
    assert_eq!(report.suppressed.len(), 1);
    assert!(text::render(&report).contains("INCOMPLETE"));
    let log = sarif::to_sarif(&report);
    let run = &log["runs"][0]["invocations"][0];
    assert_eq!(run["executionSuccessful"], json!(false));
}

#[test]
fn scripts_that_other_scripts_and_installs_run_are_followed() {
    let agent = "claude -p hi --dangerously-skip-permissions";
    let package = |hook: &str| json!({"scripts": {hook: agent}}).to_string();
    for (index, (run, files)) in [
        (
            "ci/a.sh",
            vec![
                ("ci/a.sh", "\"$(dirname \"$0\")/b.sh\"\n".to_owned()),
                ("ci/b.sh", agent.to_owned()),
            ],
        ),
        (
            "ci/a.sh",
            vec![
                (
                    "ci/a.sh",
                    "HERE=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\nsource \"$HERE/b.sh\"\n"
                        .to_owned(),
                ),
                ("ci/b.sh", agent.to_owned()),
            ],
        ),
        ("npm ci", vec![("package.json", package("postinstall"))]),
        ("npm install", vec![("package.json", package("prepare"))]),
    ]
    .iter()
    .enumerate()
    {
        let workflow = issue_workflow(run);
        let mut all = vec![(".github/workflows/agent.yml", workflow.as_str())];
        all.extend(files.iter().map(|(path, text)| (*path, text.as_str())));
        let report = repository(&format!("beside-{index}"), &all);
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::Critical),
            "{index} {run}"
        );
    }
}

/// A job on `issues` with these steps, each a YAML list item without its indentation.
fn issue_steps(steps: &[&str]) -> String {
    let steps = steps.iter().map(|step| step.replace('\n', "\n        "));
    let steps = steps.map(|step| format!("      - {step}\n"));
    format!(
        "on:\n  issues:\n    types: [opened]\npermissions: {{}}\njobs:\n  triage:\n    \
         runs-on: ubuntu-latest\n    steps:\n{}",
        steps.collect::<String>()
    )
}

#[test]
fn an_agent_in_a_script_that_an_earlier_step_wrote_is_found() {
    let agent = "claude -p hi --dangerously-skip-permissions";
    let document = |to: &str| format!("run: |\n  {to} <<'EOF'\n  #!/bin/sh\n  {agent}\n  EOF");
    for (index, (write, run)) in [
        (document("sudo tee /usr/local/bin/triage"), "triage"),
        (document("tee -a ci/run.sh > /dev/null"), "bash ci/run.sh"),
        (document("cat > ci/run.sh"), "./ci/run.sh"),
        (
            document("cat >> \"$RUNNER_TEMP/run\""),
            "\"$RUNNER_TEMP/run\"",
        ),
        (document("cat > run.txt"), "sh run.txt"),
        (format!("run: echo '{agent}' >> ci/run.sh"), "sh ci/run.sh"),
        (
            format!("run: |\n  {{\n    echo '#!/bin/sh'\n    echo \"{agent}\"\n  }} > go"),
            "./go",
        ),
        // Nothing says what this runs, so it may be the script.
        (document("cat > ci/run.sh"), "make all"),
    ]
    .iter()
    .enumerate()
    {
        for between in ["run: true", "uses: actions/setup-node@v4"] {
            let run = format!("run: {run}\nenv:\n  NPM_TOKEN: ${{{{ secrets.NPM_TOKEN }}}}");
            let report = with_workflow(
                &format!("written-{index}"),
                &issue_steps(&[write, between, &run]),
            );
            assert_eq!(
                severity(&report, "SAN103"),
                Some(Severity::Critical),
                "{write} {run}"
            );
        }
    }
    // Text for people, and a script that nothing after it can run.
    for (index, steps) in [
        vec![
            document("cat >> $GITHUB_STEP_SUMMARY"),
            "run: make".to_owned(),
        ],
        vec![document("cat > docs/usage.md"), "run: make docs".to_owned()],
        vec![document("cat > ci/run.sh")],
        vec![
            document("cat > ci/run.sh"),
            "uses: actions/upload-artifact@v4".to_owned(),
        ],
    ]
    .iter()
    .enumerate()
    {
        let steps = steps.iter().map(String::as_str).collect::<Vec<_>>();
        let report = with_workflow(&format!("written-text-{index}"), &issue_steps(&steps));
        assert_eq!(rules(&report), Vec::<&str>::new(), "{steps:?}");
    }
}

#[test]
fn secrets_that_earlier_steps_leave_count_when_the_agent_can_send_them() {
    let agent = |tools: &str| format!("run: claude -p hi {tools}");
    let sends = "--allowedTools \"Bash(cat:*),WebFetch\"";
    let login = "uses: docker/login-action@v3\nwith:\n  password: ${{ secrets.REGISTRY }}";
    let environment = "run: echo \"T=${{ secrets.REGISTRY }}\" >> $GITHUB_ENV";
    let file = "run: echo \"//r/:_authToken=$T\" > ~/.npmrc\nenv:\n  T: ${{ secrets.REGISTRY }}";
    let script = "uses: actions/github-script@v7\nenv:\n  T: ${{ secrets.REGISTRY }}\nwith:\n  \
                  script: core.exportVariable('T', process.env.T)";
    for left in [login, environment, file, script] {
        for tools in [
            sends,
            "--allowedTools Read,WebFetch",
            "--allowedTools \"Read,Bash(gh issue comment:*)\"",
        ] {
            let report = with_workflow("left", &issue_steps(&[left, &agent(tools)]));
            assert!(
                severity(&report, "SAN103") >= Some(Severity::High),
                "{left} {tools}"
            );
            assert!(text::render(&report).contains("REGISTRY"), "{left} {tools}");
        }
        // Its answer goes out in a later step, or in the action's own comment.
        let comment = "run: gh issue comment 1 --body-file answer";
        let steps = [left, &agent("--allowedTools Read"), comment];
        let report = with_workflow("left-comment", &issue_steps(&steps));
        assert_eq!(severity(&report, "SAN103"), Some(Severity::High), "{left}");
        for with in ["prompt: ''", "prompt: hi\n  track_progress: true"] {
            let action = format!(
                "uses: anthropics/claude-code-action@v1\nwith:\n  \
                 allowed_non_write_users: '*'\n  {with}"
            );
            let report = with_workflow("left-answer", &issue_steps(&[left, &action]));
            assert!(
                severity(&report, "SAN103") >= Some(Severity::High),
                "{left} {with}"
            );
        }
        // No way out.
        for tools in [
            "--allowedTools Read",
            "--allowedTools Read --disallowedTools WebFetch",
        ] {
            let report = with_workflow("left-only-read", &issue_steps(&[left, &agent(tools)]));
            assert_eq!(severity(&report, "SAN103"), None, "{left} {tools}");
        }
    }
    // Also when the script that stores it is a file of the repository.
    let script = "uses: actions/github-script@v7\nenv:\n  T: ${{ secrets.REGISTRY }}\nwith:\n  \
                  script: await require('./ci/store.js')()";
    let workflow = issue_steps(&[script, &agent(sends)]);
    let store = "module.exports = () => require('fs').createWriteStream('t').end(process.env.T)";
    let files = [
        (".github/workflows/a.yml", workflow.as_str()),
        ("ci/store.js", store),
    ];
    let report = repository("left-by-file", &files);
    assert!(severity(&report, "SAN103") >= Some(Severity::High));
    // Steps that only use a secret.
    for used in [
        "run: curl https://example.com -H \"A: $T\"\nenv:\n  T: ${{ secrets.REGISTRY }}",
        "uses: slackapi/slack-github-action@v2\nwith:\n  token: ${{ secrets.REGISTRY }}",
        "uses: actions/checkout@v5\nwith:\n  token: ${{ secrets.REGISTRY }}\n  \
         persist-credentials: false",
        "uses: actions/github-script@v7\nwith:\n  github-token: ${{ secrets.REGISTRY }}\n  \
         script: return 1",
    ] {
        let report = with_workflow("left-nothing", &issue_steps(&[used, &agent(sends)]));
        assert_eq!(severity(&report, "SAN103"), None, "{used}");
    }
}

#[test]
fn a_repository_that_takes_too_much_work_is_not_a_pass() {
    let agent = "run: claude -p hi";
    let report = with_workflow("work", &issue_steps(&vec![agent; 4000]));
    assert!(rules(&report).contains(&"SAN301"));
    assert_eq!(report.worst(), Some(Severity::Critical));
    let rendered = text::render(&report);
    assert!(rendered.contains("more work than one scan does"));
    assert!(rendered.contains("INCOMPLETE"));
    // Neither is one that only has long conditions, for agents that nobody outside can start.
    let long = "github.event.action == 'opened' || ".repeat(15_000);
    let workflow = |agents: usize| {
        format!(
            "on: [issues, issue_comment]\npermissions: {{}}\njobs:\n  check:\n    \
             if: {long}true\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n  \
             agent:\n    needs: check\n    if: github.actor == 'octocat'\n    \
             runs-on: ubuntu-latest\n    steps:\n{}",
            format!("      - {agent}\n").repeat(agents)
        )
    };
    let few = with_workflow("conditions-few", &workflow(10));
    assert_eq!(rules(&few), Vec::<&str>::new());
    let text = workflow(4000);
    let report = repository(
        "conditions",
        &[
            (".github/workflows/a.yml", text.as_str()),
            (".github/workflows/b.yml", text.as_str()),
            (".github/workflows/c.yml", text.as_str()),
        ],
    );
    assert_eq!(rules(&report), ["SAN301"]);
    assert_eq!(report.worst(), Some(Severity::Critical));
    // One command can hold any number of agents, and the flag of the last one.
    let many = format!("foo {}-p", "claude ".repeat(100_000));
    let report = with_workflow("many-names", &issue_steps(&[&format!("run: {many}")]));
    assert!(rules(&report).contains(&"SAN101"));
    // The same script over and over is no such work.
    let script = "true\n".repeat(20_000);
    let workflow = issue_steps(&vec!["run: bash ci/a.sh"; 2000]);
    let files = [
        (".github/workflows/a.yml", workflow.as_str()),
        ("ci/a.sh", script.as_str()),
    ];
    assert_eq!(severity(&repository("same-script", &files), "SAN301"), None);
}

#[test]
fn a_job_is_gated_by_the_jobs_it_needs() {
    let workflow = |condition: &str, between: &str| {
        format!(
            "on: issue_comment\npermissions: {{}}\njobs:\n  check:\n    \
             if: github.event.comment.author_association == 'OWNER'\n    \
             runs-on: ubuntu-latest\n    steps:\n      - run: true\n  \
             middle:\n    needs: check\n{between}    runs-on: ubuntu-latest\n    \
             steps:\n      - run: true\n  agent:\n    needs: [middle]\n{condition}    \
             runs-on: ubuntu-latest\n    steps:\n      - run: claude -p hi\n"
        )
    };
    for condition in ["", "    if: github.event.comment.body == '/go'\n"] {
        let report = with_workflow("needs", &workflow(condition, ""));
        assert_eq!(severity(&report, "SAN101"), None, "{condition}");
    }
    for status in [
        "always()",
        "failure()",
        "cancelled()",
        "${{ !Cancelled () }}",
    ] {
        let condition = format!("    if: \"{status}\"\n");
        for workflow in [workflow(&condition, ""), workflow("", &condition)] {
            let report = with_workflow("needs-always", &workflow);
            assert_ne!(severity(&report, "SAN101"), None, "{workflow}");
        }
    }
    // The jobs of a called workflow wait for what their caller waits for.
    let caller = workflow("", "").replace(
        "    runs-on: ubuntu-latest\n    steps:\n      - run: claude -p hi\n",
        "    uses: ./.github/workflows/called.yml\n",
    );
    let called = "on: workflow_call\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      \
                  - run: claude -p hi\n";
    for (caller, gated) in [
        (caller.clone(), true),
        (caller.replace("needs: [middle]", "name: x"), false),
    ] {
        let files = [
            (".github/workflows/a.yml", caller.as_str()),
            (".github/workflows/called.yml", called),
        ];
        let report = repository("needs-called", &files);
        assert_eq!(severity(&report, "SAN101").is_none(), gated, "{caller}");
    }
}

#[test]
fn an_agent_that_a_maintainer_starts_is_a_note() {
    let workflow = issue_action(
        "anthropics/claude-code-action@v1",
        "claude_args: --max-turns 5",
    );
    let report = with_workflow("maintainer", &workflow);
    // Notes are no findings, so they do not change the exit status.
    assert_eq!(report.worst(), None);
    let rendered = text::render(&report);
    assert!(rendered.contains("runs here when a maintainer asks for it"));
    assert!(rendered.contains("text that outsiders wrote"));
    // Nobody outside writes what this one reads from its event.
    let workflow = workflow.replace("issues:\n    types: [opened]", "workflow_dispatch:");
    let rendered = text::render(&with_workflow("maintainer-manual", &workflow));
    assert!(!rendered.contains("runs here when a maintainer"));
}

/// Opening a named pipe waits for a writer, so a repository could stop the scan for good.
#[cfg(unix)]
#[test]
fn a_named_pipe_is_reported_and_not_opened() {
    repository("named-pipe", &[]);
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("clean_results/named-pipe");
    let made = std::process::Command::new("mkfifo")
        .arg(root.join(".mcp.json"))
        .status()
        .unwrap();
    assert!(made.success());
    let report = scan(&root, &Options::default()).unwrap();
    assert_eq!(rules(&report), ["SAN301"]);
}

#[test]
fn a_secret_counts_as_left_whatever_command_puts_it_in_a_file() {
    let agent = "run: claude -p hi --allowedTools \"Bash(cat:*),WebFetch\"";
    let scan_step = |name: &str, script: &str| {
        let script = script.replace('\n', "\n  ");
        let step = format!("env:\n  PASS: ${{{{ secrets.REGISTRY }}}}\nrun: |\n  {script}");
        with_workflow(name, &issue_steps(&[&step, agent]))
    };
    for script in [
        "sed -i \"s/@pass@/$PASS/\" settings.xml",
        "sed -Ei.bak \"s/@pass@/${{ secrets.REGISTRY }}/\" settings.xml",
        "sudo sed --in-place \"s/@pass@/$PASS/\" /etc/app.conf",
        "perl -i -pe \"s/@pass@/$PASS/\" settings.xml",
        "yq -i '.auths.pass = strenv(PASS)' auth.yaml",
        "printf %s \"$PASS\" | dd of=pass",
        "printf %s \"$PASS\" | base64 -d | openssl pkcs12 -nokeys -out cert.pem",
        "install -m 600 /dev/stdin pass <<< \"$PASS\"",
        "sponge pass <<EOF\n$PASS\nEOF",
        "crudini --set app.ini main pass \"$PASS\"",
        "copy=$PASS\nprintf %s \"$copy\" > pass",
        "printf '%s' \"$PASS\" \\\n  > pass",
        "bash -c \"sed -i s/@pass@/$PASS/ settings.xml\"",
        "sed -i \"s/@pass@/${{ format('{0}', secrets.REGISTRY) }}/\" settings.xml",
        "sed -i 's/@pass@/${{ secrets['REGISTRY'] }}/' settings.xml",
        "helm template app --set \"pass=$PASS\" \\\n  > app.yaml",
        "printf %s \"$PASS\" > /dev/shm/pass",
        "python3 -m keyring set registry \"$PASS\"",
        "printf %s \"$PASS\" | python3 -m keyring_store",
        "sed -i \"s/@a@/${{ format('{{\\\"a\\\":{0}}}', secrets.REGISTRY) }}/\" auth.json",
    ] {
        let report = scan_step("left-by-command", script);
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::High),
            "{script}"
        );
    }
    // It is only sent or printed, or the command that changes a file does not have it.
    for script in [
        "curl -sS -H \"X-Key: $PASS\" \\\n  https://example.com/a.tgz | tar xz",
        "npm publish --otp \"$PASS\"",
        "TOKEN=$PASS ./node_modules/.bin/release",
        "twine upload -p \"$PASS\" dist/*",
        "python3 -m twine upload -p \"$PASS\" dist/*",
        "docker run -e \"PASS=$PASS\" app:test",
        "if [ -z \"$PASS\" ]; then echo missing >&2; exit 1; fi",
        "echo \"::add-mask::$PASS\"",
        "echo \"$PASS\" | sed 's/./& /g'",
        "sed -i 's/1.0/1.1/' version.txt",
        "sed -i \"s/@sha@/${{ github.sha }}/\" version.txt",
        "ssh deploy@example.com \"PASS=$PASS ./restart\"",
    ] {
        let report = scan_step("not-left-by-command", script);
        assert_eq!(severity(&report, "SAN103"), None, "{script}");
    }
    // The same in a script of the repository.
    let step = "run: ./ci/set.sh\nenv:\n  PASS: ${{ secrets.REGISTRY }}";
    let workflow = issue_steps(&[step, agent]);
    let files = [
        (".github/workflows/a.yml", workflow.as_str()),
        ("ci/set.sh", "sed -i \"s/@pass@/$PASS/\" settings.xml\n"),
    ];
    let report = repository("left-by-script", &files);
    assert_eq!(severity(&report, "SAN103"), Some(Severity::High));
}

#[test]
fn a_known_command_that_can_store_a_secret_is_not_trusted() {
    let agent = "run: claude -p hi --allowedTools \"Bash(cat:*),WebFetch\"";
    let scan_step = |script: &str| {
        let script = script.replace('\n', "\n  ");
        let step = format!("env:\n  PASS: ${{{{ secrets.REGISTRY }}}}\nrun: |\n  {script}");
        with_workflow("known-command", &issue_steps(&[&step, agent]))
    };
    for script in [
        "helm repo add own https://charts.example.com --username ci --password \"$PASS\"",
        "echo \"$PASS\" | base64 --decode -o key.p8",
        "echo \"$PASS\" | sort -uo pass",
        "echo \"$PASS\" | sed 'w pass'",
        "sed -n \"s/@pass@/$PASS/w pass\" settings.xml",
        "echo \"$PASS\" | yq --split-exp '.name'",
        "psql -h db -o pass -c \"select '$PASS'\"",
        "psql <<END\n\\o pass\nselect '$PASS';\nEND",
        "docker build --build-arg \"PASS=$PASS\" .",
        "docker run -v \"$PWD:/w\" alpine sh -c \"echo $PASS > /w/pass\"",
        "git submodule add \"https://u:$PASS@example.com/a/b\" b",
        "git commit --allow-empty -m \"$PASS\"",
        "vercel pull --yes --token \"$PASS\"",
        "gem sources --add \"https://u:$PASS@gems.example.com\"",
        "curl --libcurl a.c -H \"X-Key: $PASS\" https://example.com",
        "curl -sS --trace-ascii log -H \"X-Key: $PASS\" https://example.com",
        "npm install \"git+https://u:$PASS@example.com/a/b\"",
        "npm run deploy -- --token \"$PASS\"",
        "firebase deploy --token \"$PASS\"",
        "supabase link --project-ref a --password \"$PASS\"",
    ] {
        let report = scan_step(script);
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::High),
            "{script}"
        );
    }
    for script in [
        "helm upgrade app ./chart --install --set \"pass=$PASS\"",
        "echo \"$PASS\" | base64 --decode | wc -c",
        "echo \"$PASS\" | sed -e 's|a/b|w|g; s/ //' -e '/^$/d'",
        "psql \"postgres://ops:$PASS@db/app\" -Upostgres -tAc 'select 1'",
        "docker run --rm -v \"$PWD:/w\" -e \"PASS=$PASS\" app:test",
        "docker push --creds \"ci:$PASS\" app:1",
        "git -c \"http.extraheader=X-Key: $PASS\" submodule update --init",
        "git push \"https://u:$PASS@example.com/a/b\" HEAD:main",
        "curl -sSLo a.tgz -ucarl:x -H \"X-Key: $PASS\" https://example.com/a.tgz",
        "vercel deploy --prod --token \"$PASS\"",
        "gh secret set PASS --body \"$PASS\"",
        "kubectl create secret generic a --from-literal \"a=$PASS\"",
    ] {
        let report = scan_step(script);
        assert_eq!(severity(&report, "SAN103"), None, "{script}");
    }
}

#[test]
fn curl_stores_a_secret_only_at_the_address_of_a_file() {
    let agent = "run: claude -p hi --allowedTools \"Bash(cat:*),WebFetch\"";
    let scan_step = |script: &str| {
        let script = script.replace('\n', "\n  ");
        let step = format!("env:\n  PASS: ${{{{ secrets.REGISTRY }}}}\nrun: |\n  {script}");
        with_workflow("curl-address", &issue_steps(&[&step, agent]))
    };
    for script in [
        // Text that only mentions a file.
        "curl -X POST -d '{\"text\":\"Changed file: a.txt\"}' \"$PASS\"",
        "curl --data-raw \"Profile: prod\" -H \"X-Key: $PASS\" https://example.com",
        "curl -H 'X-Source: file:///a.txt' -H \"X-Key: $PASS\" https://example.com",
        "curl -d @- \"$PASS\" <<END\nSee file:///a.txt\nEND",
        "curl -sSd 'Changed file: a.txt' --form-string=note=file:///a.txt \"$PASS\"",
        "curl -d'Changed file: a.txt' -u \"file:$PASS\" https://example.com",
        "curl -d \"Changed file: a.txt in ${{ github.sha }}\" \"$PASS\"",
        // Options from the input.
        "curl -K - <<END\nurl = \"$PASS\"\ndata = \"Changed file: a.txt\"\nEND",
        "printf 'header = \"X-Key: %s\"\\n' \"$PASS\" | curl -sK - https://example.com",
        "curl -K <(printf 'header = \"X-Key: %s\"' \"$PASS\") https://example.com",
        "cat <<END | curl -K- https://example.com\n# file:\nheader = \"X-Key: $PASS\"\nEND",
        "printf '%s\\n' \"user = 100%:$PASS\" 'silent' | curl -K - https://example.com",
        "echo \"user = $PASS\" | curl --conf=- https://example.com",
        // Addresses that are not local.
        "curl -T a.txt -H \"X-Key: $PASS\" https://example.com",
        "curl --proto-default https -H \"X-Key: $PASS\" example.com",
    ] {
        let report = scan_step(script);
        assert_eq!(severity(&report, "SAN103"), None, "{script}");
    }
    for script in [
        "curl -T - file:///tmp/pass <<< \"$PASS\"",
        "printf %s \"$PASS\" | curl -sST - --url FILE:/tmp/pass",
        "printf %s \"$PASS\" | curl --upload-file - --url=file:///tmp/pass",
        "printf %s \"$PASS\" | curl -T - -bfoob file:///tmp/pass",
        "printf %s \"$PASS\" | curl -T - '{file:///tmp/pass,https://example.com}'",
        "printf %s \"$PASS\" | curl --proto-default file -T - /tmp/pass",
        "printf %s \"$PASS\" | curl -#T - file:///tmp/pass",
        "printf %s \"$PASS\" | curl --upload-f - file:///tmp/pass",
        "printf %s \"$PASS\" | curl -K settings file:///tmp/pass",
        "printf %s \"$PASS\" | curl file:///dev/stdin -o /tmp/pass",
        "curl -#c jar -b \"$PASS\" https://example.com",
        "to=file:///tmp/pass\nprintf %s \"$PASS\" | curl -T - \"$to\"",
        "to='-T - file:///tmp/${{ github.run_id }}'\nprintf %s \"$PASS\" | curl $to",
        "to='- file:///tmp/${{ github.run_id }}'\nprintf %s \"$PASS\" | curl -T $to",
        "to='a:b ${{ github.run_id }} -T - file:///tmp/a'\nprintf %s \"$PASS\" | curl -H $to",
        "to='file -T - /tmp/${{ github.run_id }}'\nprintf %s \"$PASS\" | curl --proto-default $to",
        "printf %s \"$PASS\" | curl --proto-def file -T - /tmp/pass",
        "curl -w '%output{/tmp/pass}'\"$PASS\" https://example.com",
        "curl --cookie-j jar -b \"$PASS\" https://example.com",
        "xargs curl -T a <<< \"file:///tmp/$PASS\"",
        "curl -H \"X-Key: $PASS\" --url @addresses",
        // Options from the input.
        "curl --conf - <<END\nupload-file = a\nurl = file:///tmp/$PASS\nEND",
        "curl -K - <<END\nupload-file = a\nurl:file:///tmp/$PASS\nEND",
        "curl -K - <<END\n  -T a\n  --url FILE:/tmp/$PASS\nEND",
        "curl -K - <<END\nurl = https://example.com\nuser = \"$PASS\"\ntrace-ascii = /tmp/log\nEND",
        "printf 'user = \"%s\"\\n-c jar' \"$PASS\" | curl -K - https://example.com",
        "curl -K <(printf 'user = \"%s\"\\nstderr:/tmp/log' \"$PASS\") https://example.com",
        "printf '%s = \"%s\"\\n' trace jar user \"$PASS\" | curl -K - https://example.com",
        "cat <<END | curl -K - https://example.com\nuser = \"$PASS\"\n-sc jar\nEND",
        "printf 'url = \"%s/%s\"' file:///tmp \"$PASS\" | curl -T a -K -",
        "curl -K <(echo 'trace = jar'; echo \"user = $PASS\") https://example.com",
        "curl -sK<(printf 'user = \"%s\"\ntrace = jar' \"$PASS\") https://example.com",
        "curl --config=<(printf 'user = \"%s\"\n-cjar' \"$PASS\") https://example.com",
        // Options that the script does not show.
        "curl -K settings -H \"X-Key: $PASS\" https://example.com",
        "(echo 'trace = jar'; echo \"user = $PASS\") | curl -K - https://example.com",
        "echo \"user = $PASS\" | tr -d x | curl -K - https://example.com",
        "curl -K <(cat settings; echo \"user = $PASS\") https://example.com",
        "curl -K <(echo \"user = $PASS\"\ncat settings) https://example.com",
        "curl -K - https://example.com <<END\nconfig = other\nuser = \"$PASS\"\nEND",
        "printf 'user = \"%s\"\\n\\164race = a' \"$PASS\" | curl -K - https://example.com",
        // A variable that holds the header.
        "auth='X-Key: ${{ secrets.REGISTRY }}'\nall=$auth\necho \"$all\" > /tmp/pass",
    ] {
        let report = scan_step(script);
        assert_eq!(
            severity(&report, "SAN103"),
            Some(Severity::High),
            "{script}"
        );
    }
}

#[test]
fn a_shell_that_sudo_opens_runs_its_input() {
    let step = |run: &str| format!("run: |\n  {}", run.replace('\n', "\n  "));
    for run in [
        "sudo -i <<'END'\nclaude -p hi\nEND",
        "sudo -s <<'END'\nclaude -p hi\nEND",
        "sudo -iu build <<'END'\nclaude -p hi\nEND",
        "su - build <<'END'\nclaude -p hi\nEND",
        "sudo su build <<'END'\nclaude -p hi\nEND",
    ] {
        let report = with_workflow("sudo-shell", &issue_steps(&[&step(run)]));
        assert!(rules(&report).contains(&"SAN101"), "{run}");
    }
    let text = step("sudo tee /etc/motd <<'END'\nRun `claude -p hi`.\nEND");
    let report = with_workflow("sudo-text", &issue_steps(&[&text]));
    assert_eq!(rules(&report), Vec::<&str>::new());
}

#[test]
fn exported_text_that_a_program_may_run_is_noted() {
    let store = "X=$(cat <<'END'\n  claude -p hi\n  END\n  )";
    for (run, noted) in [
        (format!("{store}\n  export X\n  node ci/run.js"), true),
        (format!("export {store}\n  python3 ci/run.py"), true),
        (format!("{store}\n  gh pr comment 1 -b \"$X\""), false),
    ] {
        let step = format!("run: |\n  {run}");
        let workflow = issue_steps(&[&step]);
        let files = [
            (".github/workflows/a.yml", workflow.as_str()),
            ("ci/run.js", "run(process.env.X)\n"),
            ("ci/run.py", "run(os.environ['X'])\n"),
        ];
        let report = repository("exported-text", &files);
        let found = report
            .notes
            .iter()
            .any(|note| format!("{note:?}").contains("may run it"));
        assert_eq!(found, noted, "{run}");
    }
}

#[test]
fn a_quoted_here_document_is_text_unless_something_runs_it() {
    let step = |run: &str| format!("run: |\n  {}", run.replace('\n', "\n  "));
    for (index, run) in [
        "cat > reply.md <<'END'\nComment `/gemini review` or run `claude -p fix`.\nEND\n\
         gh pr comment 1 --body-file reply.md",
        "cat <<\"END\" > reply.md\nRun $(claude -p fix) yourself.\nEND\ngh pr comment 1 -F reply.md",
        "TEXT=$(cat <<\\END\nMade with `claude -p`\nEND\n)\ngh pr create -t x --body \"$TEXT\"",
        "TEXT=$(cat <<'END'\nRun `claude -p fix`.\nEND\n)\ngh pr create -t x \\\n  --body \"$TEXT\"\nbash ./done.sh",
        "TEXT=$(cat <<'END'\nRun `claude -p fix`.\nEND\n)\necho \"$TEXT\" > a.md\ngh pr comment 1 -F a.md",
        "TEXT=$(cat <<'END'\nRun `claude -p fix`.\nEND\n)\nGH_REPO=a/b gh pr comment 1 --body \"$TEXT\"",
        "TEXT=$(cat <<'END'\nRun `claude -p fix`.\nEND\n)\nif [ -n \"$TEXT\" ]; then gh pr comment 1 --body \"$TEXT\"; fi",
        "TEXT=$(cat <<'END'\nRun `claude -p fix`.\nEND\n)\nset -e; gh pr comment 1 --body \"$TEXT\"",
        "gh pr create -t x --body \"$(cat <<'END'\nMade with `claude -p`\nEND\n)\"",
    ]
    .iter()
    .enumerate()
    {
        let report = with_workflow(&format!("quoted-text-{index}"), &issue_steps(&[&step(run)]));
        assert_eq!(rules(&report), Vec::<&str>::new(), "{run}");
    }
    for (index, run) in [
        "bash <<'END'\nx=$(claude -p hi)\nEND",
        "cat <<'END' | sh\nx=`claude -p hi`\nEND",
        "sudo -u ci bash -s <<'END'\nclaude -p hi\nEND",
        "bash -c \"$(cat <<'END'\nclaude -p hi\nEND\n)\"",
        "eval \"$(cat <<'END'\nx=$(claude -p hi)\nEND\n)\"",
        "cat > go.sh <<'END'\nx=`claude -p hi`\nEND\nbash go.sh",
        "tee go <<'END'\nx=$(claude -p hi)\nEND\nchmod +x go\n./go",
        "cat > list.txt <<'END'\nx=`claude -p hi`\nEND\nsh list.txt",
        "python3 <<'END'\nimport os\nos.system('claude -p hi')\nEND",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\neval \"$X\"",
        "X=\"$(cat <<'END'\ny=$(claude -p hi)\nEND\n)\"\necho \"$X\" | bash",
        "read -r -d '' X <<'END'\nclaude -p hi\nEND\nssh build@example.com \"$X\"",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\necho \"$X\" > go.sh\nbash go.sh",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\nY=$X\nbash -c \"$Y\"",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\nexport Y=\"$X\"\nbash -c \"$Y\"",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\n[ -n \"$X\" ] && export Y=\"$X\"\nbash -c \"$Y\"",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\necho ok; Y=$X\nbash -c \"$Y\"",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\nprintf -v Y %s \"$X\"\nbash -c \"$Y\"",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\necho ok && $X",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\necho ok && ${X:-true}",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\nfor Y in \"$X\"; do\nbash -c \"$Y\"\ndone",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\nset -- \"$X\"\nbash -c \"$1\"",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\nset -- \"${X}x\"\nbash -c \"$1\"",
        "X=$(cat <<'END'\nclaude -p hi\nEND\n)\n[ -n \"$X\" ] && export X\n./go.sh",
        // Without quotes the shell itself runs it.
        "cat > reply.md <<END\nRun `claude -p fix`.\nEND",
    ]
    .iter()
    .enumerate()
    {
        let report = with_workflow(&format!("quoted-run-{index}"), &issue_steps(&[&step(run)]));
        assert!(rules(&report).contains(&"SAN101"), "{run}");
    }
    // One step writes it and a later one runs it.
    let write = step("cat > go.sh <<'END'\nx=$(claude -p hi)\nEND");
    let report = with_workflow("quoted-later", &issue_steps(&[&write, "run: sh go.sh"]));
    assert!(rules(&report).contains(&"SAN101"));
}

#[test]
fn a_github_script_that_only_writes_about_an_agent_does_not_run_it() {
    let step = |code: &str| {
        let code = code.replace('\n', "\n    ");
        format!("uses: actions/github-script@v7\nwith:\n  script: |\n    {code}")
    };
    let comment = "await github.rest.issues.createComment({...context.repo, issue_number: 1, ";
    for (index, body) in [
        "body: 'Try `claude -p fix` on your machine.'})",
        "body: `Try \\`codex exec fix\\` on your machine.`})",
        "body: \"Or run gemini -p fix, or npx @anthropic-ai/claude-code\"})",
    ]
    .iter()
    .enumerate()
    {
        let code = format!("{comment}{body}");
        let report = with_workflow(&format!("js-text-{index}"), &issue_steps(&[&step(&code)]));
        assert_eq!(rules(&report), Vec::<&str>::new(), "{body}");
    }
    for (index, code) in [
        "await exec.exec('claude', ['-p', 'hi'])",
        "const { execSync } = require('child_process')\nexecSync('claude -p hi')",
        "require('node:child_process').spawnSync('claude', ['-p', 'hi'])",
        "const { $ } = await import('zx')\nawait $`claude -p hi`",
        "const sdk = require('@anthropic-ai/claude-agent-sdk')\nsdk.query({ prompt: 'hi' })",
        "require('fs').writeFileSync('go.sh', 'claude -p hi')",
        "require('fs').createWriteStream('go.sh').end('claude -p hi')",
        "const out = await exec.getExecOutput('claude', ['-p', 'hi'])",
        "const { query } = require('@anthropic-ai/claude-code')\nquery({ prompt: 'hi' })",
        "core.exportVariable('COMMAND', 'claude -p hi')",
        "const { run } = require('./ci/lib.js')\nawait run('claude -p hi')",
        "const lib = require(`${process.env.GITHUB_WORKSPACE}/ci/lib.js`)\nlib.run('claude -p hi')",
    ]
    .iter()
    .enumerate()
    {
        let report = with_workflow(&format!("js-run-{index}"), &issue_steps(&[&step(code)]));
        assert!(rules(&report).contains(&"SAN101"), "{code}");
    }
    // A later step can use the result of a step with an `id`.
    for code in [
        "core.setOutput('command', 'claude -p hi')",
        "const command = 'claude -p hi'\nreturn command",
    ] {
        let make = format!("id: make\n{}", step(code));
        let report = with_workflow("js-result", &issue_steps(&[&make]));
        assert!(rules(&report).contains(&"SAN101"), "{code}");
    }
}
