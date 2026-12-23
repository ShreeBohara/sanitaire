//! Which version of `anthropics/claude-code-action` runs (SAN108). Before 1.0.298, someone without
//! write access to the repository may be able to run commands in the job or reach its credentials
//! (GHSA-3p87-cmgv-85j2).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::LazyLock,
};

use regex::Regex;

use crate::{
    report::{Finding, Location, Note, Severity},
    shown,
    yaml::{self, Node, Value},
};

/// Where `gh actions-lock` records the commit of every action. For the workflows that the file
/// lists, that commit runs, wherever the tag in the workflow points by now.
pub const LOCK: &str = ".github/workflows/actions.lock";

const OWNER: &str = "anthropics";
const NAME: &str = "claude-code-action";

/// The first version with the fix.
const FIXED: [u64; 3] = [1, 0, 298];

/// The versions of all releases up to that one, by the hash of the commit and of the tag. A few
/// commits were released more than once.
static RELEASES: LazyLock<HashMap<&str, Vec<&str>>> = LazyLock::new(|| {
    let lines = include_str!("claude_code_action.txt").lines();
    let lines = lines.filter(|line| !line.starts_with('#'));
    let mut releases = HashMap::<_, Vec<_>>::new();
    for (version, hashes) in lines.filter_map(|line| line.split_once(' ')) {
        for hash in hashes.split(' ') {
            releases.entry(hash).or_default().push(version);
        }
    }
    releases
});

/// `owner/claude-code-action@version`, with or without a folder. An expression may stand for a part
/// of it, although GitHub takes none in `uses:`: some actions run another one that `with:` names.
#[allow(clippy::expect_used)]
static REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
    let part = |other: &str| format!(r"(?:\$\{{\{{.*?\}}\}}|{other})");
    let (owner, folder, version) = (part(r"[\w-]"), part(r"[^\s@]"), part(r"\S"));
    Regex::new(&format!(
        "(?i)^({owner}+)/{NAME}(?:/{folder}*)?@({version}+)$"
    ))
    .expect("valid pattern")
});

/// A comment that starts with a version, in the ways that people, Dependabot, Renovate and ratchet
/// write it. In `# Claude Code v2.1.20`, the version is another program's.
#[allow(clippy::expect_used)]
static COMMENT: LazyLock<Regex> = LazyLock::new(|| {
    let words = r"(?:renovate:\s*)?(?:(?:tag|version|release|pin)\b[:=@\s]*|\S*@)?";
    Regex::new(&format!(r"(?i)^[^#]*\s#+\s*{words}v?(\d+\.\d+\.\d+)\b")).expect("valid pattern")
});

/// What is known about the version of a reference.
enum Version {
    /// It has the fix.
    Fixed,
    /// It does not have the fix.
    Old(String),
    /// It is taken for one with the fix, for this reason.
    Believed(String),
    /// It cannot be told, for this reason.
    Unknown(String),
}

/// The owner and the version in a text that is a reference, and nothing else.
fn reference(text: &str) -> Option<(&str, &str)> {
    let found = REFERENCE.captures(text.trim())?;
    Some((found.get(1)?.as_str(), found.get(2)?.as_str()))
}

/// A reference as `actions.lock` writes it, without the folder.
fn locked_name(owner: &str, version: &str) -> String {
    format!("{}@{version}", owner.to_ascii_lowercase())
}

/// The numbers in `1.0.297`, or in a part of a version such as `1`.
fn numbers(version: &str) -> Option<Vec<u64>> {
    version.split('.').map(|part| part.parse().ok()).collect()
}

/// Whether a version has the fix. Tags such as `v1` move with every release, so they have it.
fn has_fix(numbers: &[u64]) -> bool {
    *numbers >= FIXED[..FIXED.len().min(numbers.len())]
}

/// The version of a commit with the releases `versions`, up to the first with the fix. If `comment`
/// names one of them, that is the one to show.
fn released(versions: &[&str], comment: Option<&str>) -> Version {
    let named = |version: &&&str| Some(**version) == comment;
    let known = versions.iter().find(named).or(versions.last());
    let version = known.copied().unwrap_or_default();
    if numbers(version).is_some_and(|numbers| has_fix(&numbers)) {
        return Version::Fixed;
    }
    Version::Old(match comment.filter(|comment| *comment != version) {
        Some(comment) => format!("{version}, although its comment says {comment}"),
        None => version.to_owned(),
    })
}

fn foreign() -> Version {
    Version::Unknown(format!("it is a copy, not `{OWNER}/{NAME}` itself"))
}

/// The version that `owner/claude-code-action@name` stands for. `comment` is the version that the
/// comment behind it names.
fn version(owner: &str, name: &str, comment: Option<&str>) -> Version {
    let name = name.strip_prefix("refs/tags/").unwrap_or(name);
    let is_commit = name.len() == 40 && name.bytes().all(|byte| byte.is_ascii_hexdigit());
    if let Some(known) = RELEASES.get(name.to_ascii_lowercase().as_str()) {
        return released(known, comment);
    }
    if [owner, name].iter().any(|part| part.contains("${{")) {
        return Version::Unknown("an expression gives it".to_owned());
    }
    if !owner.eq_ignore_ascii_case(OWNER) {
        return foreign();
    }
    if is_commit {
        let Some(comment) = comment else {
            return Version::Unknown(
                "that commit is no release up to 1.0.298, and no comment says its version".into(),
            );
        };
        return match numbers(comment) {
            Some(numbers) if *numbers > *FIXED.as_slice() => {
                Version::Believed(format!("its comment says that it is version {comment}"))
            }
            _ => Version::Unknown(format!(
                "its comment says {comment}, but that release is another commit"
            )),
        };
    }
    match name {
        // It holds the commit of 1.0.298.
        "main" | "refs/heads/main" => Version::Fixed,
        // The advisory says that these do not get the fix.
        "beta" | "v0" => Version::Old("0.0.63".to_owned()),
        _ => match name.strip_prefix('v').and_then(numbers) {
            Some(numbers) if has_fix(&numbers) => Version::Fixed,
            Some(_) => Version::Old(name[1..].to_owned()),
            None => Version::Unknown("it is neither a release nor `v1` or `main`".to_owned()),
        },
    }
}

/// The version of a reference whose commit is in `actions.lock`.
fn locked_version(owner: &str, name: &str, commit: &str) -> Version {
    if let Some(known) = RELEASES.get(commit) {
        return released(known, None);
    }
    if !owner.eq_ignore_ascii_case(OWNER) {
        return foreign();
    }
    match name.strip_prefix('v').and_then(numbers) {
        Some(numbers) if numbers == [1] => Version::Believed(
            "`v1` points to releases only, and its commit in `actions.lock` is none up to 1.0.298"
                .to_owned(),
        ),
        Some(numbers) if has_fix(&numbers) => Version::Fixed,
        _ => {
            Version::Unknown("its commit in `actions.lock` is no release up to 1.0.298".to_owned())
        }
    }
}

/// The texts below `node`, without names of steps and the like. An action that runs another one may
/// get its name from an input, a variable or a matrix, so `uses:` is not the only place to look at.
fn values<'n>(node: &'n Node, key: &str, found: &mut Vec<(&'n str, &'n Node)>) {
    match &node.value {
        Value::Str(text) if key != "name" => found.push((text, node)),
        Value::Seq(items) => items.iter().for_each(|item| values(item, key, found)),
        Value::Map(entries) => {
            for entry in entries {
                values(&entry.value, &entry.key, found);
            }
        }
        Value::Str(_) | Value::Null | Value::Bool(_) => {}
    }
}

/// Whether there is any `uses:` in a workflow.
fn uses_something(node: &Node) -> bool {
    match &node.value {
        Value::Seq(items) => items.iter().any(uses_something),
        Value::Map(entries) => {
            let mut entries = entries.iter();
            entries.any(|entry| entry.key == "uses" || uses_something(&entry.value))
        }
        Value::Str(_) | Value::Null | Value::Bool(_) => false,
    }
}

/// Whether `text` names the action at all.
#[must_use]
pub fn mentions(text: &str) -> bool {
    text.to_ascii_lowercase().contains(NAME)
}

/// Whether GitHub runs `file` as a workflow.
#[must_use]
pub fn is_workflow(file: &str) -> bool {
    file.strip_prefix(".github/workflows/")
        .is_some_and(|name| !name.contains('/'))
}

/// The texts in a list.
fn texts(list: Option<&Node>) -> impl Iterator<Item = &str> {
    let items = list.map(Node::items).unwrap_or_default().iter();
    items.filter_map(|item| match &item.value {
        Value::Str(text) => Some(text.as_str()),
        _ => None,
    })
}

/// Finds the versions of the action that a repository runs.
#[derive(Default)]
pub struct Versions {
    /// The references that `actions.lock` decides, by workflow.
    locked: BTreeMap<String, BTreeSet<String>>,
    /// The same for all workflows together.
    all_locked: BTreeSet<String>,
    /// Whether a workflow uses something and is not in `actions.lock`.
    is_partial: bool,
    /// Versions without the fix, and versions that cannot be told.
    pub findings: Vec<Finding>,
    /// Versions that were believed.
    pub notes: Vec<Note>,
}

impl Versions {
    /// Reads `actions.lock`. This has to come first.
    ///
    /// # Errors
    /// Returns a message if the file names the action and cannot be understood.
    pub fn lock(&mut self, text: &str) -> Result<(), String> {
        if !mentions(text) {
            return Ok(());
        }
        let root = yaml::parse(text)?;
        let (Some(workflows), Some(actions)) = (root.get("workflows"), root.get("dependencies"))
        else {
            return Err("it has no `workflows` or no `dependencies`".to_owned());
        };
        // An entry without a commit decides nothing.
        let actions = actions.entries().iter();
        let actions = actions.filter_map(|entry| {
            let commit = entry.value.get("commit")?.text()?;
            Some((entry.key.as_str(), (entry, commit)))
        });
        let actions = actions.collect::<HashMap<_, _>>();
        // A workflow lists what it uses itself, and an action what it uses in turn.
        let mut open = Vec::new();
        for workflow in workflows.entries() {
            let listed = open.len();
            open.extend(texts(Some(&workflow.value)).filter(|name| actions.contains_key(name)));
            let locked = open[listed..].iter().filter_map(|name| reference(name));
            let locked = locked.map(|(owner, version)| locked_name(owner, version));
            let locked = locked.collect::<BTreeSet<_>>();
            self.all_locked.extend(locked.iter().cloned());
            self.locked.insert(workflow.key.clone(), locked);
        }
        let mut seen = BTreeSet::new();
        while let Some(name) = open.pop() {
            let Some((entry, commit)) = actions.get(name).filter(|_| seen.insert(name)) else {
                continue;
            };
            open.extend(texts(entry.value.get("uses")));
            if let Some((owner, version)) = reference(name) {
                let version = locked_version(owner, version, commit.trim_start_matches("sha1-"));
                self.report(
                    LOCK,
                    name,
                    (entry.line, entry.column),
                    " locked to",
                    version,
                );
            }
        }
        Ok(())
    }

    /// Checks a workflow or an action. The workflows have to come first.
    pub fn analyze(&mut self, file: &str, text: &str, tree: &Node) {
        let is_workflow = is_workflow(file);
        self.is_partial |= is_workflow && !self.locked.contains_key(file) && uses_something(tree);
        let mut found = Vec::new();
        values(tree, "", &mut found);
        let lines = text.lines().collect::<Vec<_>>();
        // The last line with a reference, and the version in its comment.
        let mut comment = (0, None);
        for (uses, node) in found {
            let Some((owner, name)) = reference(uses) else {
                continue;
            };
            if comment.0 != node.line {
                let line = lines.get(node.line - 1).copied().unwrap_or_default();
                let rest = line.split_once(uses.trim()).map_or("", |(_, rest)| rest);
                let version = COMMENT.captures(rest).and_then(|found| found.get(1));
                comment = (node.line, version.map(|version| version.as_str()));
            }
            // What an action here uses is listed for the workflows that use the action. For one that
            // is not in the file, the tag still decides.
            let locked = if is_workflow {
                self.locked.get(file)
            } else {
                (!self.is_partial).then_some(&self.all_locked)
            };
            if locked.is_some_and(|locked| locked.contains(&locked_name(owner, name))) {
                continue;
            }
            let version = version(owner, name, comment.1);
            self.report(file, uses.trim(), (node.line, node.column), "", version);
        }
    }

    fn report(
        &mut self,
        file: &str,
        uses: &str,
        (line, column): (usize, usize),
        how: &str,
        version: Version,
    ) {
        let uses = shown::command(uses, false);
        let location = Location {
            file: file.to_owned(),
            line,
            column,
        };
        let risk = "Before 1.0.298, someone without write access to the repository may be able to \
                    run commands in the job or reach its credentials.";
        let (message, severity) = match version {
            Version::Fixed => return,
            Version::Old(version) => (
                format!("{uses} is{how} version {version}. {risk}"),
                Severity::High,
            ),
            Version::Unknown(why) => (
                format!("This scan cannot tell which version {uses} is: {why}. {risk}"),
                Severity::Medium,
            ),
            Version::Believed(why) => {
                self.notes.push(Note {
                    location,
                    message: format!(
                        "{uses} is taken for a version without known vulnerabilities, because \
                         {why}. This scan cannot check that"
                    ),
                });
                return;
            }
        };
        self.findings
            .push(Finding::new("SAN108", message, location, Vec::new()).with_severity(severity));
    }
}
