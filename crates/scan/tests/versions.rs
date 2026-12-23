//! SAN108: which version of `anthropics/claude-code-action` runs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{collections::BTreeMap, fs, path::PathBuf};

use sanitaire_scan::{Options, Report, Severity, scan};

/// The commit of 1.0.297, the last release without the fix.
const OLD: &str = "a052a3efa871868d76f33efdaf97d0a367b6798d";
/// The tag object of the same release.
const OLD_TAG: &str = "6ba2f3004bed55b3aff90b2321740b3b33c84c17";
/// The commit of two releases, 1.0.285 and 1.0.286.
const TWICE: &str = "acfe7992852970efb4fee683d63d628e3e52df67";
/// The commit of 1.0.298, the first release with the fix.
const FIXED: &str = "bbf0250c9672175517039bce8e01e0ec1dfc7b23";
/// A commit of no release.
const OTHER: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c";

const LOCK: &str = ".github/workflows/actions.lock";

fn root(name: &str) -> PathBuf {
    let versions = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("versions");
    versions.join(name)
}

fn repository(name: &str, files: &[(&str, &str)]) -> Report {
    let root = root(name);
    let _ = fs::remove_dir_all(&root);
    for (path, content) in files {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    scan(&root, &Options::default()).unwrap()
}

fn workflow(uses: &str) -> String {
    format!(
        "on: workflow_dispatch\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: {uses}\n"
    )
}

/// The findings of SAN108 as `file:line:column`, severity and message.
fn found(report: &Report) -> Vec<(String, Severity, &str)> {
    let findings = report.findings.iter();
    findings
        .filter(|finding| finding.rule == "SAN108")
        .map(|finding| {
            let at = &finding.location;
            let place = format!("{}:{}:{}", at.file, at.line, at.column);
            (place, finding.severity, finding.message.as_str())
        })
        .collect()
}

/// What is said about each reference, in one workflow each: its severity or `None` for a note.
fn verdicts(name: &str, references: &[String]) -> Vec<Option<(Option<Severity>, String)>> {
    let files = references.iter().enumerate().map(|(index, uses)| {
        let path = format!(".github/workflows/{index}.yml");
        (path, workflow(uses))
    });
    let files = files.collect::<Vec<_>>();
    let files = files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()));
    let report = repository(name, &files.collect::<Vec<_>>());
    assert_eq!(report.errors, [], "every workflow is read");
    let mut said = BTreeMap::new();
    for (place, severity, message) in found(&report) {
        let file = place.split(':').next().unwrap().to_owned();
        let before = said.insert(file, (Some(severity), message.to_owned()));
        assert_eq!(before, None, "one finding for each reference");
    }
    for note in &report.notes {
        if note.message.contains("claude-code-action") {
            let before = said.insert(note.location.file.clone(), (None, note.message.clone()));
            assert_eq!(before, None, "a finding or a note, not both");
        }
    }
    (0..references.len())
        .map(|index| said.remove(&format!(".github/workflows/{index}.yml")))
        .collect()
}

fn official(references: &[&str]) -> Vec<String> {
    let references = references.iter();
    references
        .map(|name| format!("anthropics/claude-code-action{name}"))
        .collect()
}

#[test]
fn old_versions_are_found_however_they_are_named() {
    let cases = [
        ("@v1.0.297".to_owned(), "1.0.297."),
        ("@v1.0.0".to_owned(), "1.0.0."),
        ("@v0.0.63".to_owned(), "0.0.63."),
        ("@v0".to_owned(), "0.0.63."),
        ("@beta".to_owned(), "0.0.63."),
        ("@refs/tags/v1.0.5".to_owned(), "1.0.5."),
        ("/base-action@v1.0.5".to_owned(), "1.0.5."),
        (format!("@{OLD}"), "1.0.297."),
        (format!("@{OLD} # v1.0.297"), "1.0.297."),
        (format!("@{OLD} # v1"), "1.0.297."),
        (
            format!("@{OLD} # v1.0.298"),
            "1.0.297, although its comment says 1.0.298.",
        ),
        (format!("@{OLD_TAG} # v1.0.297"), "1.0.297."),
        (format!("@{TWICE}"), "1.0.286."),
        (format!("@{TWICE} # v1.0.285"), "1.0.285."),
        (format!("@{TWICE} # v1.0.286"), "1.0.286."),
        (
            format!("@{TWICE} # v1.0.287"),
            "1.0.286, although its comment says 1.0.287.",
        ),
        (format!("@{} # v1.0.297", OLD.to_uppercase()), "1.0.297."),
    ];
    let names = cases.iter().map(|(name, _)| name.as_str());
    let mut references = official(&names.collect::<Vec<_>>());
    let mut versions = cases
        .iter()
        .map(|(_, version)| *version)
        .collect::<Vec<_>>();
    for (reference, version) in [
        (
            "\"Anthropics/Claude-Code-Action@v1.0.5\"".to_owned(),
            "1.0.5.",
        ),
        // A copy has the same commits.
        (format!("someone/claude-code-action@{OLD}"), "1.0.297."),
        (
            "acme/retry@v3\n        with:\n          action: anthropics/claude-code-action@v1.0.5"
                .to_owned(),
            "1.0.5.",
        ),
        // GitHub takes no expression in `uses:`, but an action that runs another one does.
        (
            "acme/run@v1\n        env:\n          ACTION: anthropics/claude-code-action@v1.0.5"
                .to_owned(),
            "1.0.5.",
        ),
    ] {
        references.push(reference);
        versions.push(version);
    }
    let verdicts = verdicts("old", &references);
    for ((reference, version), verdict) in references.iter().zip(versions).zip(verdicts) {
        let (severity, message) = verdict.expect(reference);
        assert_eq!(severity, Some(Severity::High), "{message}");
        assert!(
            message.contains(&format!("` is version {version} Before 1.0.298, ")),
            "{message}"
        );
    }
}

#[test]
fn versions_with_the_fix_and_other_actions_are_quiet() {
    let mut references = official(&[
        "@v1",
        "@v1.0.298",
        "@v1.0.299",
        "@v1.1.0",
        "@v2",
        "@main",
        "@refs/heads/main",
        "@refs/tags/v1",
        &format!("@{FIXED}"),
        &format!("@{FIXED} # v1.0.298"),
        // The commit decides, not what somebody wrote behind it.
        &format!("@{FIXED} # v1.0.5"),
    ]);
    references.extend(
        [
            "anthropics/claude-code-base-action@v0.0.1",
            "anthropics/other@v0.0.1",
            "./.github/actions/claude-code-action",
            "acme/notify@v1\n        with:\n          text: See anthropics/claude-code-action@v1.0.5",
            "acme/notify@v1\n        env:\n          TEXT: anthropics/claude-code-action@v1.0.5 reviews every change",
            "anthropics/claude-code-action@v1\n        name: anthropics/claude-code-action@v1.0.5",
            "acme/notify@v1\n        if: contains(env.USED,'anthropics/claude-code-action@v1.0.5')",
        ]
        .map(ToOwned::to_owned),
    );
    for (reference, verdict) in references.iter().zip(verdicts("fixed", &references)) {
        let about_version = verdict.filter(|(_, message)| !message.contains("not followed"));
        assert_eq!(about_version, None, "{reference}");
    }
}

#[test]
fn a_version_that_cannot_be_told_is_said() {
    let no_comment = "that commit is no release up to 1.0.298, and no comment says its version";
    let neither = "it is neither a release nor `v1` or `main`";
    let copy = "it is a copy, not `anthropics/claude-code-action` itself";
    let expression = "an expression gives it";
    let cases = [
        (format!("anthropics/claude-code-action@{OTHER}"), no_comment),
        // `v1` may have been an old release when somebody copied its hash.
        (
            format!("anthropics/claude-code-action@{OTHER} # v1"),
            no_comment,
        ),
        // The version of another program, as in a real workflow.
        (
            format!("anthropics/claude-code-action@{OTHER} # Claude Code v2.1.20"),
            no_comment,
        ),
        (
            format!("anthropics/claude-code-action@{OTHER} # v1.0.5"),
            "its comment says 1.0.5, but that release is another commit",
        ),
        (
            format!("anthropics/claude-code-action@{OTHER} # v1.0.298"),
            "its comment says 1.0.298, but that release is another commit",
        ),
        (
            "anthropics/claude-code-action@some-branch".to_owned(),
            neither,
        ),
        (
            "anthropics/claude-code-action@refs/heads/v1".to_owned(),
            neither,
        ),
        ("anthropics/claude-code-action@1.0.298".to_owned(), neither),
        (
            format!("anthropics/claude-code-action@{}", &FIXED[..7]),
            neither,
        ),
        ("someone/claude-code-action@v1".to_owned(), copy),
        ("anthropic/claude-code-action@v1".to_owned(), copy),
        (
            format!("someone/claude-code-action@{OTHER} # v1.0.305"),
            copy,
        ),
        (
            "acme/run@v1\n        with:\n          uses: anthropics/claude-code-action@${{ matrix.v }}"
                .to_owned(),
            expression,
        ),
        (
            "acme/run@v1\n        with:\n          uses: ${{ env.A }}/claude-code-action@v1".to_owned(),
            expression,
        ),
    ];
    let references = cases.iter().map(|(reference, _)| reference.clone());
    let verdicts = verdicts("unknown", &references.collect::<Vec<_>>());
    for ((reference, why), verdict) in cases.iter().zip(verdicts) {
        let (severity, message) = verdict.expect(reference);
        assert_eq!(severity, Some(Severity::Medium), "{message}");
        assert!(
            message.starts_with("This scan cannot tell which version `"),
            "{message}"
        );
        assert!(
            message.contains(&format!("` is: {why}. Before 1.0.298, ")),
            "{message}"
        );
    }
}

#[test]
fn a_comment_is_believed_for_a_later_release() {
    let comments = [
        "# v1.0.305",
        "#v1.0.305",
        "# 1.0.305 (January 2027)",
        "# tag=v1.0.305",
        "# renovate: tag=v1.0.305",
        "# pin@v1.0.305",
        "# ratchet:anthropics/claude-code-action@v1.0.305",
        "# version v1.0.305",
    ];
    let references =
        comments.map(|comment| format!("anthropics/claude-code-action@{OTHER} {comment}"));
    for (comment, verdict) in comments.iter().zip(verdicts("believed", &references)) {
        let (severity, message) = verdict.expect(comment);
        assert_eq!(severity, None, "{message}");
        assert!(
            message.contains("because its comment says that it is version 1.0.305"),
            "{message}"
        );
    }
}

#[test]
fn a_comment_is_for_its_own_line() {
    let action = format!("anthropics/claude-code-action@{OTHER}");
    let steps = workflow(&format!("{action} # v1.0.305\n      - uses: {action}"));
    let report = repository("comments", &[(".github/workflows/a.yml", &steps)]);
    let places = found(&report).into_iter().map(|(place, ..)| place);
    assert_eq!(places.collect::<Vec<_>>(), [".github/workflows/a.yml:7:15"]);
    assert_eq!(report.notes[0].location.line, 6);
}

/// An `actions.lock` that lists `actions` for `a.yml`, each with a commit.
fn lock(actions: &[(&str, &str)]) -> String {
    let listed = actions
        .iter()
        .map(|(name, _)| format!("        - '{name}'\n"));
    let commits = actions.iter().map(|(name, commit)| {
        let version = name.split_once('@').unwrap().1;
        format!("    '{name}':\n        ref: '{version}'\n        commit: 'sha1-{commit}'\n")
    });
    format!(
        "version: 'v0.0.3'\nworkflows:\n    '.github/workflows/a.yml':\n{}dependencies:\n{}",
        listed.collect::<String>(),
        commits.collect::<String>()
    )
}

#[test]
fn a_lock_file_decides_which_version_runs() {
    let run = |name: &str, uses: &str, lock: &str| {
        let uses = workflow(uses);
        // `b.yml` uses the same action, but the lock file does not list it.
        let files = [
            (".github/workflows/a.yml", uses.as_str()),
            (".github/workflows/b.yml", uses.as_str()),
            (LOCK, lock),
        ];
        repository(name, &files)
    };
    let action = "anthropics/claude-code-action";
    let [v1, beta, branch] = ["v1", "beta", "main"].map(|name| format!("{action}@{name}"));

    // The tag has moved on, but the old commit runs.
    let report = run(
        "lock_old",
        &v1,
        &lock(&[("actions/checkout@v7", OTHER), (&v1, OLD)]),
    );
    let [(place, severity, message)] = &found(&report)[..] else {
        panic!("{:?}", report.findings);
    };
    assert_eq!(
        (place.as_str(), *severity),
        (&*format!("{LOCK}:10:5"), Severity::High)
    );
    assert!(
        message.contains(&format!("`{v1}` is locked to version 1.0.297. ")),
        "{message}"
    );

    // And the other way round. What the file does not list, it does not decide.
    let report = run("lock_new", &beta, &lock(&[(&beta, FIXED)]));
    let places = found(&report).into_iter().map(|(place, ..)| place);
    assert_eq!(places.collect::<Vec<_>>(), [".github/workflows/b.yml:6:15"]);

    // GitHub checks the commit against an exact tag. `v1` only ever points to releases.
    let exact = format!("{action}@v1.0.305");
    let report = run("lock_exact", &exact, &lock(&[(&exact, OTHER)]));
    assert_eq!((found(&report), report.notes.len()), (Vec::new(), 0));
    let report = run("lock_later", &v1, &lock(&[(&v1, OTHER)]));
    assert_eq!(
        (found(&report), report.notes.len()),
        (Vec::new(), 1),
        "{:?}",
        report.notes
    );
    let report = run("lock_branch", &branch, &lock(&[(&branch, OTHER)]));
    assert_eq!(found(&report)[0].1, Severity::Medium);

    // Nothing runs what no workflow lists.
    let listed = lock(&[("acme/review@v1", OTHER), (&v1, OLD)]);
    let unused = listed.replace(&format!("        - '{v1}'\n"), "");
    assert_eq!(found(&run("lock_unused", &v1, &unused)), []);
    // Except another action, whose entry says so. Two may use each other.
    let commit = format!("        commit: 'sha1-{OTHER}'\n");
    let uses =
        format!("{commit}        uses:\n            - '{v1}'\n            - 'acme/review@v1'\n");
    let inner = unused.replace(&commit, &uses);
    let report = run("lock_inner", "acme/review@v1", &inner);
    let places = found(&report).into_iter().map(|(place, ..)| place);
    assert_eq!(places.collect::<Vec<_>>(), [format!("{LOCK}:12:5")]);
    // Nor does an entry without a commit decide anything.
    let empty = lock(&[(&beta, OLD)]).replace("        commit:", "        other:");
    let report = run("lock_empty", &beta, &empty);
    let places = found(&report).into_iter().map(|(place, ..)| place);
    assert_eq!(
        places.collect::<Vec<_>>(),
        ["a", "b"].map(|name| format!(".github/workflows/{name}.yml:6:15"))
    );

    // An action here is locked for the workflows that the file lists. Another one that uses it gets
    // what the tag points to.
    let local = format!("runs:\n  using: composite\n  steps:\n    - uses: {beta}\n");
    let listed = lock(&[(&beta, FIXED)]);
    let calls = workflow("./review");
    let nothing = calls.replace("uses: ./review", "run: make");
    for (name, other, is_locked) in [
        ("lock_local", &nothing, true),
        ("lock_local_partial", &calls, false),
    ] {
        let files = [
            (".github/workflows/a.yml", calls.as_str()),
            (".github/workflows/b.yml", other),
            ("review/action.yml", &local),
            (LOCK, &listed),
        ];
        let report = repository(name, &files);
        let places = found(&report).into_iter().map(|(place, ..)| place);
        let places = places.collect::<Vec<_>>();
        assert_eq!(places.is_empty(), is_locked, "{name}: {places:?}");
    }

    // A lock file in a form that this scan does not know.
    for (name, text) in [
        ("lock_form", format!("{v1}: {OLD}\n")),
        ("lock_yaml", format!("- '{v1}")),
    ] {
        let report = run(name, &v1, &text);
        assert_eq!(report.errors[0].file, LOCK, "{:?}", report.errors);
    }
    let report = run("lock_other", &v1, "something: [else");
    assert_eq!((found(&report), report.errors.len()), (Vec::new(), 0));
}

#[test]
fn an_action_in_the_repository_is_checked_even_if_no_workflow_uses_it() {
    let action = |uses: &str| format!("runs:\n  using: composite\n  steps:\n    - uses: {uses}\n");
    let old = action("anthropics/claude-code-action@v1.0.5");
    let [v1, beta] = ["v1", "beta"].map(|name| format!("anthropics/claude-code-action@{name}"));
    let report = repository(
        "actions",
        &[
            ("action.yml", &old),
            ("review/action.yaml", &action(&v1)),
            // The names of directories that hold build output, but this is an action.
            (".github/actions/build/action.yml", &old),
            ("dist/action.yaml", &old),
            ("docs/example.yml", &old),
            ("node_modules/review/action.yml", &old),
            ("broken/action.yml", "runs: ["),
        ],
    );
    let places = found(&report).into_iter().map(|(place, ..)| place);
    assert_eq!(
        places.collect::<Vec<_>>(),
        [
            ".github/actions/build/action.yml:4:13",
            "action.yml:4:13",
            "dist/action.yaml:4:13"
        ]
    );
    assert_eq!(
        report.errors,
        [],
        "a file that does not name the action has no version"
    );

    let broken = format!("{old}  [");
    let report = repository("actions_broken", &[("review/action.yml", &broken)]);
    assert_eq!(report.errors[0].file, "review/action.yml");
    // Nothing is known about a file that cannot be read at all.
    #[cfg(unix)]
    {
        let root = root("actions_link");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", root.join("action.yml")).unwrap();
        let report = scan(&root, &Options::default()).unwrap();
        assert_eq!(report.errors[0].file, "action.yml");
    }

    // What a workflow uses is checked wherever it is, also what an action uses in turn.
    let files = [
        (
            ".github/workflows/a.yml",
            workflow("./vendor/acme/unused/../review"),
        ),
        (
            "vendor/acme/review/action.yml",
            action("./build/../build/claude"),
        ),
        ("build/claude/action.yaml", old.clone()),
        ("vendor/acme/unused/action.yml", old.clone()),
    ];
    let files = files.each_ref().map(|(path, text)| (*path, text.as_str()));
    let report = repository("actions_used", &files);
    let places = found(&report).into_iter().map(|(place, ..)| place);
    assert_eq!(
        places.collect::<Vec<_>>(),
        ["build/claude/action.yaml:4:13"]
    );

    // Unless somebody left it out.
    for (name, path) in [
        ("actions_used", "build/claude"),
        ("actions", "dist/action.yaml"),
    ] {
        let exclude = vec![path.to_owned()];
        let report = scan(&root(name), &Options { exclude }).unwrap();
        let places = found(&report).into_iter().map(|(place, ..)| place);
        assert!(places.into_iter().all(|place| !place.starts_with(path)));
    }

    // A workflow may have the name of an action. An action that a locked workflow uses is locked.
    let path = ".github/workflows/action.yml";
    let report = repository("actions_name", &[(path, &workflow(&beta))]);
    assert_eq!((found(&report).len(), report.files_scanned), (1, 1));
    let files = [
        (".github/workflows/a.yml", workflow("./review")),
        ("review/action.yml", action(&beta)),
        (LOCK, lock(&[(&beta, FIXED)])),
    ];
    let files = files.each_ref().map(|(path, text)| (*path, text.as_str()));
    assert_eq!(found(&repository("actions_locked", &files)), []);
}
