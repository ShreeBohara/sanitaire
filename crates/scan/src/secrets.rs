//! High-confidence secret detectors for agent configuration files.
//!
//! These look for credentials where they should never be: in the settings and MCP configurations
//! that coding agents read, and that infostealers now harvest. They are deliberately narrow; a
//! general secret scanner such as gitleaks belongs in pre-commit and CI as well.

use std::sync::LazyLock;

use regex::Regex;

struct Detector {
    kind: &'static str,
    pattern: Regex,
}

#[allow(clippy::expect_used)]
static DETECTORS: LazyLock<Vec<Detector>> = LazyLock::new(|| {
    [
        (
            "GitHub token",
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b",
        ),
        ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
        ("AWS access key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
        ("Slack token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
        ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
        (
            "OpenAI API key",
            r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}",
        ),
        ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
        ("Stripe live key", r"\b[sr]k_live_[0-9A-Za-z]{20,}"),
        (
            "private key",
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----",
        ),
        (
            "database URL with a password",
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:/\s@]+:[^@\s]{3,}@",
        ),
        (
            "password in a command",
            r#"(?i)(?:\bPGPASSWORD=|\bMYSQL_PWD=|--password[= ]|\s-p['"]?)[^\s'"$]{6,}"#,
        ),
    ]
    .into_iter()
    .map(|(kind, pattern)| Detector {
        kind,
        pattern: Regex::new(pattern).expect("secret patterns are valid"),
    })
    .collect()
});

/// A secret found in some text, redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    /// What kind of secret it looks like.
    pub kind: &'static str,
    /// A redacted preview: the first four characters, then asterisks.
    pub redacted: String,
    /// Byte offset of the match in the text.
    pub offset: usize,
    /// Byte length of the match.
    pub length: usize,
}

/// Substrings at least one of which every detector's pattern requires. Checking them first keeps
/// most texts from compiling the regular expressions at all, which matters to `sanitaire guard`:
/// it runs in a new process for every tool call.
const MARKERS: &[&str] = &[
    "gh",
    "github_pat_",
    "npm_",
    "AKIA",
    "ASIA",
    "xox",
    "sk-",
    "AIza",
    "k_live_",
    "PRIVATE KEY",
    "postgres",
    "mysql",
    "mongodb",
    "redis",
    "amqp",
];

/// Whether `text` might hold a secret a detector recognizes. False means it certainly holds none.
fn may_hold_secret(text: &str) -> bool {
    if MARKERS.iter().any(|marker| text.contains(marker)) {
        return true;
    }
    // The password detector ignores case, so its markers are compared in lowercase.
    let lower = text.to_ascii_lowercase();
    ["pgpassword=", "mysql_pwd=", "--password"]
        .iter()
        .any(|marker| lower.contains(marker))
        // `-pS3cret`: a password glued to `-p` or `-P`. A space after it cannot match.
        || lower
            .match_indices("-p")
            .any(|(at, _)| lower[at + 2..].chars().next().is_some_and(|c| !c.is_whitespace()))
}

/// Every secret in `text`, in order of appearance. Values that are references rather than
/// literals (`${VAR}`, `$VAR`, `${{ secrets.X }}`, `env:` lookups) never match.
#[must_use]
pub fn find(text: &str) -> Vec<Secret> {
    if !may_hold_secret(text) {
        return Vec::new();
    }
    let mut found = DETECTORS
        .iter()
        .flat_map(|detector| {
            detector.pattern.find_iter(text).map(|hit| Secret {
                kind: detector.kind,
                redacted: redact(hit.as_str()),
                offset: hit.start(),
                length: hit.len(),
            })
        })
        .collect::<Vec<_>>();
    found.sort_by_key(|secret| secret.offset);
    found.dedup_by_key(|secret| secret.offset);
    found
}

/// `text` with credentials masked, safe to print: the userinfo of any URL (`scheme://user:pass@`)
/// and anything a detector matches.
#[must_use]
pub fn mask(text: &str) -> String {
    let mut masked = URL_USERINFO.replace_all(text, "${scheme}***@").into_owned();
    let mut found = find(&masked);
    // Replace from the end so earlier offsets stay valid; skip overlapping matches.
    found.sort_by_key(|secret| std::cmp::Reverse(secret.offset));
    let mut limit = masked.len();
    for secret in found {
        let end = secret.offset + secret.length;
        if end <= limit {
            masked.replace_range(secret.offset..end, &secret.redacted);
            limit = secret.offset;
        }
    }
    masked
}

#[allow(clippy::expect_used)]
static URL_USERINFO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]+@").expect("valid pattern")
});

fn redact(secret: &str) -> String {
    let visible = secret.chars().take(4).collect::<String>();
    format!("{visible}{}", "*".repeat(8))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_prefilter_never_hides_a_match() {
        let samples = [
            format!("token ghp_{}", "a".repeat(36)),
            format!("github_pat_{}", "b".repeat(60)),
            format!("npm_{}", "c".repeat(36)),
            "AKIAABCDEFGHIJKLMNOP".to_owned(),
            "xoxb-1234567890-abc".to_owned(),
            format!("sk-ant-{}", "d".repeat(24)),
            format!("sk-proj-{}", "e".repeat(24)),
            format!("AIza{}", "f".repeat(35)),
            format!("sk_live_{}", "g".repeat(24)),
            "-----BEGIN OPENSSH PRIVATE KEY-----".to_owned(),
            "postgres://app:s3cretpass@db:5432/app".to_owned(),
            "PGPASSWORD=hunter2hunter psql".to_owned(),
            "mysql -pS3cretpw -h db".to_owned(),
            "--Password=hunter22".to_owned(),
            // The password detector ignores case; so must the prefilter.
            "pgpassword=hunter2hunter psql".to_owned(),
            "MySQL_PWD=hunter2hunter mysql".to_owned(),
            "mysql -PS3cretpw -h db".to_owned(),
            "--PASSWORD hunter22".to_owned(),
        ];
        for sample in samples {
            let unfiltered: Vec<_> = super::DETECTORS
                .iter()
                .filter(|detector| detector.pattern.is_match(&sample))
                .collect();
            assert!(!unfiltered.is_empty(), "no detector matches {sample}");
            assert!(
                super::may_hold_secret(&sample),
                "the prefilter hides {sample}"
            );
        }
        assert!(!super::may_hold_secret("mkdir -p build && cargo test"));
    }

    use super::*;

    #[test]
    fn finds_literals_and_ignores_references() {
        let token = format!("ghp_{}", "a".repeat(36));
        assert_eq!(find(&format!("token: {token}"))[0].kind, "GitHub token");
        assert!(find("token: ${GITHUB_TOKEN}").is_empty());
        assert!(find("password: ${{ secrets.DB_PASSWORD }}").is_empty());
        let hits = find("Bash(PGPASSWORD=hunter2hunter psql -h db)");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].redacted, "PGPA********");
        assert_eq!(
            find("postgres://app:s3cretpass@db:5432/app")[0].kind,
            "database URL with a password"
        );
    }

    #[test]
    fn masking_removes_url_credentials_and_detected_secrets() {
        let token = format!("ghp_{}", "b".repeat(36));
        let masked = mask(&format!(
            "git+https://bot:{token}@github.com/org/tool.git#v1 {token}"
        ));
        assert!(!masked.contains(&token));
        assert!(masked.starts_with("git+https://***@github.com/org/tool.git"));
        assert_eq!(mask("@scope/pkg@1.2.3"), "@scope/pkg@1.2.3");
    }
}
