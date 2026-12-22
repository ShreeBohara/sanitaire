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
