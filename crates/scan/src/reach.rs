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

/// Whether a line writes to a file, other than those that only hold a step's output.
fn redirects(line: &str) -> bool {
    REDIRECT.captures_iter(line).any(|hit| {
        !hit[1].starts_with("/dev/")
            && !hit[1].contains("GITHUB_OUTPUT")
            && !hit[1].contains("GITHUB_STEP_SUMMARY")
    })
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
