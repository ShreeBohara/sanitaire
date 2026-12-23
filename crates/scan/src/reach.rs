//! What text of a workflow step says about where secrets go: whether it may leave one on the
//! runner, and whether it can send one out.

use std::sync::LazyLock;

use regex::Regex;

/// Commands and functions that keep a credential for later: `docker login`, `npm config set`,
/// `git clone https://TOKEN@…`, `gpg --import`.
#[allow(clippy::expect_used)]
static KEEPS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b(?:login|config|configure|auth|clone|credentials?|ssh-add|npm set|tee)\b|--import\b",
        r"|\bset-url\b|\bremote add\b|\bwrite|\bcreateWriteStream\b|\bappendFile|\bexportVariable\b|Set-Content|Add-Content|Out-File|GITHUB_ENV",
    ))
    .expect("valid pattern")
});

/// Output that goes to a file of the runner, but not `=>`, `->`, `2>&1` or `/dev/null`.
#[allow(clippy::expect_used)]
static REDIRECT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[^=\->])>{1,2}\|?\s*["']?([\w.~$][^\s"'&|;]*|/[^\s"'&|;]*)"#)
        .expect("valid pattern")
});

/// Commands and calls that make something public.
#[allow(clippy::expect_used)]
static POSTS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\bgh (?:issue|pr|label|release|gist) (?:comment|create|edit|review|close|reopen|upload)",
        r"|\bcreate(?:Commit|Review)?Comment\b|\bcreateReview\b|/comments\b",
    ))
    .expect("valid pattern")
});

/// Tools of an agent that send what the model chooses to somewhere else.
#[allow(clippy::expect_used)]
static SENDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\bweb_?(?:fetch|search)\b|\bgoogle_web_search\b|\bmcp__[a-z0-9-]+(?:__\*|[^\w-]|$)",
        r"|\bmcp__\w*?(?:comment|create|update|add|post|send|fetch|write|push|edit|submit|request",
        r"|browse|navigate|search|open)",
    ))
    .expect("valid pattern")
});

/// Lists of the tools an agent may not use.
#[allow(clippy::expect_used)]
static DENIED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)--(?:disallowed-?tools|deny-tool)[=\s]+(?:"[^"]*"|'[^']*'|\S+)"#)
        .expect("valid pattern")
});

/// An expression with a secret: `${{ secrets.NAME }}`, the job's own token, or an output of an
/// earlier step that is named like one.
#[allow(clippy::expect_used)]
static SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\$\{\{(?:'[^']*'|[^}']|\}[^}'])*?(?:\bsecrets\b|\bgithub\.token\b",
        r"|\bsteps\.[\w-]+\.outputs\.[\w-]*(?:token|password|secret|credential|key))",
    ))
    .expect("valid pattern")
});

/// Whether a text holds a secret once GitHub has filled in its expressions.
#[must_use]
pub fn is_secret(text: &str) -> bool {
    SECRET.is_match(text)
}

/// Programs that print what they are given or pass it on, or only look at it. It reaches a file through a
/// redirection or the next command.
const PRINTS: &[&str] = &[
    "echo",
    "printf",
    "cat",
    "base64",
    "jq",
    "grep",
    "egrep",
    "rg",
    "cut",
    "tr",
    "head",
    "tail",
    "sort",
    "uniq",
    "wc",
    "sha256sum",
    "shasum",
    "md5sum",
    "diff",
    "test",
    "[",
    "[[",
    "case",
    "for",
    "read",
    "export",
    "declare",
    "local",
    "readonly",
    "typeset",
    "set",
    "unset",
    "return",
    "exit",
    "true",
    "false",
    ":",
    "sleep",
    "ls",
    "rm",
    "mkdir",
    "touch",
    "which",
    "type",
    "write-host",
    "write-output",
    "basename",
    "dirname",
    "realpath",
    "eval",
    "envsubst",
    // These send it, and may print it too: `helm template`, `docker run`.
    "uv",
    "docker",
    "podman",
    "kubectl",
    "helm",
    "ssh",
    "sshpass",
    "psql",
    "mysql",
];

/// Programs that print what they are given unless a flag has them change a file in place.
const EDITS: &[&str] = &["sed", "gsed", "yq", "sd"];

/// Programs that send what they are given to a service. What they print is its answer.
const SENDS_TO_SERVICE: &[&str] = &[
    "curl",
    "wget",
    "http",
    "https",
    "gh",
    "glab",
    "git",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "cargo",
    "twine",
    "poetry",
    "gem",
    "mvn",
    "gradle",
    "gradlew",
    "buildah",
    "skopeo",
    "cosign",
    "aws",
    "gcloud",
    "az",
    "vercel",
    "netlify",
    "wrangler",
    "flyctl",
    "fly",
    "firebase",
    "heroku",
    "railway",
    "supabase",
    "codecov",
    "sentry-cli",
    "redis-cli",
    "nc",
    "mail",
    "sendmail",
];

/// Where a secret goes that a command is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// Perhaps into a file, where it stays.
    Kept,
    /// Into what the command prints.
    Printed,
    /// To a service.
    Sent,
}

/// What `program` does with a secret in its arguments or its input. Of a program that is not known
/// to only print or send it, it is assumed that it can end up in a file.
#[must_use]
pub fn fate(program: &str, args: &[String], outputs: &[String]) -> Fate {
    let program = program.to_ascii_lowercase();
    let known = |list: &[&str]| list.contains(&program.as_str());
    let in_place = |word: &String| {
        word.starts_with("--in")
            || (word.starts_with('-')
                && !word.starts_with("--")
                && word.chars().take_while(|c| *c != '.').any(|c| c == 'i'))
    };
    if known(SENDS_TO_SERVICE) {
        Fate::Sent
    } else if outputs.iter().any(|file| is_kept_file(file))
        || !(known(PRINTS) || known(EDITS))
        || (known(EDITS) && (program == "sd" || args.iter().any(in_place)))
    {
        Fate::Kept
    } else {
        Fate::Printed
    }
}

/// Whether output to `file` stays on the runner, where other steps can read it.
fn is_kept_file(file: &str) -> bool {
    !["/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"].contains(&file)
        && !file.starts_with("/dev/fd/")
        // `>&2` and `>&-` name a stream.
        && !file.chars().all(|c| c.is_ascii_digit() || c == '-')
        && !file.contains("GITHUB_OUTPUT")
        && !file.contains("GITHUB_STEP_SUMMARY")
}

/// Whether a line writes to a file, other than those that only hold a step's output.
fn redirects(line: &str) -> bool {
    REDIRECT
        .captures_iter(line)
        .any(|hit| is_kept_file(&hit[1]))
}

/// Whether a script that some step runs may keep a secret in a file or in `$GITHUB_ENV`.
#[must_use]
pub fn keeps(text: &str) -> bool {
    KEEPS.is_match(text) || text.lines().any(redirects)
}

/// The same for a step's own script, which gets secrets as the variables `names`. Output counts if
/// a secret may be in it, so `gh issue view > issue.json` does not.
#[must_use]
pub fn keeps_one_of(script: &str, names: &[&str]) -> bool {
    let direct = script.contains("${{");
    KEEPS.is_match(script)
        || script.lines().any(|line| {
            redirects(line)
                && (direct
                    || line.contains("<<")
                    || line.contains("env")
                    || line.trim_start().starts_with(['}', ')'])
                    || names.iter().any(|name| line.contains(name)))
        })
}

/// Whether some text makes something public, such as a comment.
#[must_use]
pub fn posts(text: &str) -> bool {
    POSTS.is_match(text)
}

/// Whether the text that starts an agent gives it a way to send something out.
#[must_use]
pub fn sends(text: &str) -> bool {
    let allowed = DENIED.replace_all(text, "");
    SENDS.is_match(&allowed) || posts(&allowed)
}
