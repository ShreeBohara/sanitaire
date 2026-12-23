//! High-confidence secret detectors for agent configuration files.
//!
//! These look for credentials where they should never be: in the settings and MCP configurations
//! that coding agents read, and that infostealers now harvest. They are deliberately narrow; a
//! general secret scanner such as gitleaks belongs in pre-commit and CI as well.

use std::{ops::Range, sync::LazyLock};

use regex::{Captures, Regex};

struct Detector {
    kind: &'static str,
    pattern: Regex,
    /// Whether a match is a secret, for patterns that cannot say so on their own.
    accept: Accept,
}

type Accept = fn(&str, &Captures<'_>) -> bool;

const PASSWORD: &str = "password in a command";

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
    ]
    .map(|(kind, pattern)| (kind, pattern, always as Accept))
    .into_iter()
    .chain([
        (
            "database URL with a password",
            // The user may be empty: `redis://:password@host` is Redis's usual form.
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)://[^:/\s@]*:(?P<value>[^@\s]{3,})@",
            literal as Accept,
        ),
        (
            PASSWORD,
            r#"(?i)(?P<flag>\bPGPASSWORD=|\bMYSQL_PWD=|--password[= ]|\B-password[= ])\\?['"]?(?P<value>[^\s'"$`]{6,})"#,
            named,
        ),
        // A short option is a password only after a program that reads it so: `-parallel`,
        // `-project` and `-print` are not. Case matters: `mysql -P` and `psql -p` take a port.
        (
            PASSWORD,
            r#"\b(?:mysql[a-z_-]*|mariadb[a-z_-]*|mycli)(?P<between>(?:(?:[ \t]|\\\r?\n)+[^\s;|&]+)*?)(?:[ \t]|\\\r?\n)+(?P<flag>-p)\\?['"]?(?P<value>[^\s'"$;|&]{6,})"#,
            after_program,
        ),
        (
            PASSWORD,
            r#"\bmongo(?:sh|dump|restore|export|import)?(?P<between>(?:(?:[ \t]|\\\r?\n)+[^\s;|&]+)*?)(?:[ \t]|\\\r?\n)+(?P<flag>-p) *\\?['"]?(?P<value>[^\s'"$;|&-][^\s'"$;|&]{5,})"#,
            after_program,
        ),
        (
            PASSWORD,
            r#"\b(?:docker|podman|nerdctl|buildah|skopeo|oras|helm registry|oc|az) login(?P<between>(?:(?:[ \t]|\\\r?\n)+[^\s;|&]+)*?)(?:[ \t]|\\\r?\n)+(?P<flag>-p)[ =]*\\?['"]?(?P<value>[^\s'"$;|&-][^\s'"$;|&]{5,})"#,
            after_program,
        ),
        (
            PASSWORD,
            r#"\b(?:sqlcmd|bcp|zip|unzip)(?P<between>(?:(?:[ \t]|\\\r?\n)+[^\s;|&]+)*?)(?:[ \t]|\\\r?\n)+(?P<flag>-P) *\\?['"]?(?P<value>[^\s'"$;|&-][^\s'"$;|&]{5,})"#,
            any_literal,
        ),
        (
            PASSWORD,
            r#"\b7z[a-z]?(?P<between>(?:(?:[ \t]|\\\r?\n)+[^\s;|&]+)*?)(?:[ \t]|\\\r?\n)+(?P<flag>-p)\\?['"]?(?P<value>[^\s'"$;|&]{6,})"#,
            any_literal,
        ),
        (
            PASSWORD,
            r#"\bredis-cli(?P<between>(?:(?:[ \t]|\\\r?\n)+[^\s;|&]+)*?)(?:[ \t]|\\\r?\n)+(?P<flag>-a) +\\?['"]?(?P<value>[^\s'"$;|&-][^\s'"$;|&]{5,})"#,
            no_sentence,
        ),
        (
            PASSWORD,
            r#"\bsshpass(?: +-[a-z]+)*? +(?P<flag>-[a-oq-z]*p) *\\?['"]?(?P<value>[^\s'"$;|&-][^\s'"$;|&]{3,})"#,
            any_literal,
        ),
    ])
    .map(|(kind, pattern, accept)| Detector {
        kind,
        pattern: Regex::new(pattern).expect("secret patterns are valid"),
        accept,
    })
    .collect()
});

fn value<'t>(hit: &Captures<'t>) -> &'t str {
    hit.name("value").map_or("", |value| value.as_str())
}

fn always(_: &str, _: &Captures<'_>) -> bool {
    true
}

/// A value and not a stand-in for one: `<password>`, `{password}`, `%PASSWORD%`, `*****`, `...`.
fn literal(_: &str, hit: &Captures<'_>) -> bool {
    let value = value(hit);
    let first = value.chars().next();
    !(value.starts_with(['<', '{', '$'])
        || value.starts_with("***")
        || value.starts_with("...")
        || (value.starts_with('[') && value.contains(']'))
        || (value.starts_with('%') && value[1..].contains(['%', '(']))
        || value.chars().all(|c| Some(c) == first))
}

/// Words that follow an option's name when a sentence is about the option.
fn is_prose(word: &str) -> bool {
    matches!(
        word.trim_end_matches(|c: char| c.is_ascii_punctuation()),
        "option"
            | "options"
            | "argument"
            | "arguments"
            | "parameter"
            | "parameters"
            | "switch"
            | "instead"
            | "support"
            | "because"
            | "without"
            | "with"
            | "from"
            | "flag"
            | "flags"
            | "when"
            | "which"
            | "that"
    )
}

fn any_literal(text: &str, hit: &Captures<'_>) -> bool {
    literal(text, hit) && !is_prose(value(hit))
}

/// The same after `redis-cli -a`, which is also written about.
fn no_sentence(text: &str, hit: &Captures<'_>) -> bool {
    any_literal(text, hit) && !goes_on(text, hit)
}

/// Whether a sentence goes on after a plain word: `redis-cli -a replaced by a file`.
fn goes_on(text: &str, hit: &Captures<'_>) -> bool {
    let end = hit.get(0).map_or(0, |all| all.end());
    let next = text[end..]
        .strip_prefix(' ')
        .map(|rest| rest.split_whitespace().next());
    value(hit).bytes().all(|byte| byte.is_ascii_lowercase())
        && next.flatten().is_some_and(|next| {
            matches!(
                next,
                "a" | "an"
                    | "and"
                    | "as"
                    | "at"
                    | "because"
                    | "but"
                    | "by"
                    | "for"
                    | "from"
                    | "if"
                    | "in"
                    | "instead"
                    | "into"
                    | "is"
                    | "it"
                    | "of"
                    | "on"
                    | "or"
                    | "since"
                    | "so"
                    | "that"
                    | "the"
                    | "to"
                    | "was"
                    | "when"
                    | "which"
                    | "with"
            )
        })
}

/// `--password=VALUE` and the like. With a space instead of `=`, a plain lowercase word may be the
/// next word of a sentence, so it has to end the command or have another option after it.
fn named(text: &str, hit: &Captures<'_>) -> bool {
    if !any_literal(text, hit) {
        return false;
    }
    let spaced = hit
        .name("flag")
        .is_some_and(|flag| flag.as_str().ends_with(' '));
    let end = hit.get(0).map_or(0, |all| all.end());
    !spaced
        || !value(hit).bytes().all(|byte| byte.is_ascii_lowercase())
        || text[end..]
            .trim_start_matches([' ', '\t'])
            .chars()
            .next()
            .is_none_or(|next| !next.is_alphanumeric())
}

/// `mysql -u root -pVALUE`: a password if the words before it are the program's own options, not a
/// sentence or another program's arguments (`docker run --name mysql -p3306:3306`).
fn after_program(text: &str, hit: &Captures<'_>) -> bool {
    let value = value(hit);
    let ports = value.contains(':')
        && value.split('/').next().is_some_and(|ports| {
            ports
                .bytes()
                .all(|byte| byte.is_ascii_digit() || b".:-".contains(&byte))
        });
    if ports || !any_literal(text, hit) {
        return false;
    }
    let mut operands = 0;
    let mut after_option = false;
    for word in hit
        .name("between")
        .map_or("", |words| words.as_str())
        .split_whitespace()
    {
        if word.starts_with('-') {
            after_option = !word.contains('=');
        } else if word != "\\" {
            operands += usize::from(!after_option);
            after_option = false;
        }
    }
    // A plain lowercase value could be another program's option, as in `npm install mysql
    // -production`, so the program has to be the one that runs.
    let plain = value.bytes().all(|byte| byte.is_ascii_lowercase());
    let start = hit.get(0).map_or(0, |all| all.start());
    // Only the nearest words matter, and a hostile text may have no separator for megabytes.
    let before = text[text.floor_char_boundary(start.saturating_sub(200))..start]
        .rsplit(['\n', ';', '|', '&', '(', '`', '"', '\''])
        .next()
        .unwrap_or_default();
    let runs = before
        .split_whitespace()
        .all(|word| word == "sudo" || word.contains('='))
        || before.ends_with('/')
        || before.contains(" exec ");
    if plain {
        operands == 0 && runs
    } else {
        operands <= 1
    }
}

/// A secret found in some text, redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    /// What kind of secret it looks like.
    pub kind: &'static str,
    /// A redacted preview: at most four characters, none of them from a password, then asterisks.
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
    // `--password` is matched in any case, so its markers are compared in lowercase.
    let lower = text.to_ascii_lowercase();
    ["pgpassword=", "mysql_pwd=", "-password"]
        .iter()
        .any(|marker| lower.contains(marker))
        || (["-p", "-a"].iter().any(|option| lower.contains(option))
            && PASSWORD_PROGRAMS.iter().any(|name| lower.contains(name)))
}

/// Programs whose `-p`, `-P` or `-a` is a password, besides those that [`MARKERS`] cover.
const PASSWORD_PROGRAMS: &[&str] = &[
    "sshpass", "mariadb", "mycli", "mongo", " login", "sqlcmd", "bcp", "zip", "7z",
];

/// Every secret in `text`, in order of appearance. Values that are references rather than
/// literals (`${VAR}`, `$VAR`, `${{ secrets.X }}`, `env:` lookups) never match.
#[must_use]
pub fn find(text: &str) -> Vec<Secret> {
    let found = matches(text).into_iter();
    found.map(|(secret, _)| secret).collect()
}

/// The same, with the place of each: without the name of the option before a password.
fn matches(text: &str) -> Vec<(Secret, Range<usize>)> {
    if !may_hold_secret(text) {
        return Vec::new();
    }
    let mut found = DETECTORS
        .iter()
        .flat_map(|detector| {
            detector
                .pattern
                .captures_iter(text)
                .filter(|hit| (detector.accept)(text, hit))
                .filter_map(|hit| {
                    let all = hit.get(0)?;
                    let start = hit.name("flag").map_or(all.start(), |flag| flag.start());
                    // Never show any of a password, only what stands before it.
                    let value = hit.name("value");
                    let shown = value.map_or(all.end(), |value| value.start());
                    let secret = Secret {
                        kind: detector.kind,
                        redacted: redact(
                            text[start..shown].trim_end_matches(['"', '\'', '\\', ' ']),
                        ),
                        offset: start,
                        length: all.end() - start,
                    };
                    Some((secret, value.unwrap_or(all).range()))
                })
        })
        .collect::<Vec<_>>();
    found.sort_by_key(|(secret, _)| secret.offset);
    found.dedup_by_key(|(secret, _)| secret.offset);
    found
}

/// The parts of `text` that [`mask`] hides.
pub(crate) fn hidden(text: &str) -> Vec<Range<usize>> {
    let users = URL_USERINFO.captures_iter(text).filter_map(user);
    let found = matches(text).into_iter().map(|(_, value)| value);
    users.chain(found).collect()
}

/// `text` with credentials masked, safe to print: the userinfo of any URL (`scheme://user:pass@`)
/// and anything a detector matches.
#[must_use]
pub fn mask(text: &str) -> String {
    mask_unless(text, |_| false, |_, _| false)
}

/// The same without what has to stay: a user or a password in a URL for which `is_code`, and the
/// other passwords that `keep` wants to see, given the text and their place.
pub(crate) fn mask_unless(
    text: &str,
    is_code: impl Fn(&str) -> bool,
    keep: impl Fn(&str, Range<usize>) -> bool,
) -> String {
    let mut masked = String::new();
    let mut end = 0;
    for user in URL_USERINFO.captures_iter(text).filter_map(user) {
        masked.push_str(&text[end..user.start]);
        end = user.end;
        let mut parts = text[user].splitn(2, ':').collect::<Vec<_>>();
        if parts.iter().any(|part| is_code(part)) {
            for part in parts.iter_mut().filter(|part| !is_code(part)) {
                *part = "***";
            }
            masked.push_str(&parts.join(":"));
        } else {
            masked.push_str("***");
        }
    }
    masked.push_str(&text[end..]);
    let found = matches(&masked).into_iter().filter(|(secret, value)| {
        let is_password = value.len() < secret.length;
        !(is_password && keep(&masked, value.clone()))
    });
    let mut found = found.map(|(secret, _)| secret).collect::<Vec<_>>();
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

/// Where the userinfo of a URL is.
fn user(hit: Captures<'_>) -> Option<Range<usize>> {
    Some(hit.name("scheme")?.end()..hit.get(0)?.end() - 1)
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
            "redis://:s3cretpass@cache:6379/0".to_owned(),
            "rediss://:s3cretpass@cache:6379".to_owned(),
            "PGPASSWORD=hunter2hunter psql".to_owned(),
            "mysql -pS3cretpw -h db".to_owned(),
            "--Password=hunter22".to_owned(),
            // The password detector ignores case; so must the prefilter.
            "pgpassword=hunter2hunter psql".to_owned(),
            "MySQL_PWD=hunter2hunter mysql".to_owned(),
            "--PASSWORD hunter22".to_owned(),
            "influx -username u -password hunter22".to_owned(),
            "sshpass -p S3cretpw ssh host".to_owned(),
            "mariadb-dump -pS3cretpw".to_owned(),
            "mycli -pS3cretpw".to_owned(),
            "mongosh -p S3cretpw".to_owned(),
            "docker login -u me -p S3cretpw".to_owned(),
            "sqlcmd -S db -P S3cretpw".to_owned(),
            "bcp t in f -P S3cretpw".to_owned(),
            "unzip -P S3cretpw a.zip".to_owned(),
            "7z x a.7z -pS3cretpw".to_owned(),
            "redis-cli -a S3cretpw".to_owned(),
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

    fn passwords(text: &str) -> Vec<String> {
        find(text)
            .into_iter()
            .filter(|secret| secret.kind == PASSWORD)
            .map(|secret| secret.redacted)
            .collect()
    }

    #[test]
    fn an_option_that_starts_with_p_is_no_password() {
        for text in [
            "gh pr create --body \"Run go test -parallel 4 in CI\"",
            "go test -parallel 4 ./...",
            "xcodebuild -project App.xcodeproj",
            "gradle build -Pversion=1.2.3 -PbuildType=Release",
            "find . -name x -print",
            "find . -print0 | xargs -0 rm",
            "gcc -pthread -pedantic main.c",
            "mvn -Pproduction -pl:module",
            "nmap -p1-65535 host",
            "ssh -p2222222 host",
            "tar -preserve-permissions",
            "docker run --name mysql -p3306:3306 -d mysql:8",
            "docker run --name mysql -p127.0.0.1:3306:3306/tcp mysql:8",
            "npm install mysql -production",
            "we moved the mysql tests to run with -parallel 8",
            "psql -p 543210 -h db",
            "mysql -P 3306 -h db -u app",
            "mysql -p$DB_PASSWORD app",
            "mysql -p\"$DB_PASSWORD\" app",
            "mysql -u root -p < dump.sql",
            "sshpass -p \"$PASS\" ssh host",
            "sshpass -e ssh host",
            "docker login --password-stdin -u me",
            "docker login -u me -p ${{ secrets.TOKEN }}",
            "unzip -p archive.zip file.txt",
            "Pass the --password option to log in",
            "use --password-file instead of --password when you can",
            "app --password=<password> --user=<user>",
            "app --password={password} --user=x",
            "app --password=%PASSWORD%",
            "app --password=********",
            "PGPASSWORD=$(cat secret) psql",
        ] {
            assert_eq!(passwords(text), Vec::<String>::new(), "{text}");
        }
        for url in [
            "postgres://<user>:<password>@host/db",
            "redis://app:${PASS}@host",
            "redis://:${PASS}@host",
            "redis://:<password>@host",
            "redis://cache:6379/0",
            "redis://:6379 and a@b",
        ] {
            assert_eq!(find(url), Vec::new(), "{url}");
        }
    }

    #[test]
    fn real_passwords_are_still_found_and_never_shown() {
        for (text, redacted) in [
            ("mysql -pSecret99", "-p********"),
            ("mysql -u root -pSecret99 app", "-p********"),
            ("mysql -uroot -psecretword app", "-p********"),
            ("mysql app -pSecret99", "-p********"),
            (
                "mysql --host=db \\\n  -u root \\\n  -p'Secret99'",
                "-p********",
            ),
            (
                "sudo mysqldump --all-databases -psecretword > x",
                "-p********",
            ),
            ("docker exec -i db mysql -uroot -psecretword", "-p********"),
            ("/usr/local/bin/mysqladmin -psecretword ping", "-p********"),
            ("mariadb -pSecret99", "-p********"),
            ("sshpass -p hunter2 ssh host", "-p********"),
            ("sshpass -phunter2 ssh host", "-p********"),
            ("sshpass -v -p 'hunter2' ssh host", "-p********"),
            ("mongosh db.example -u admin -p Secret99", "-p********"),
            ("docker login -u me -p Secret99 ghcr.io", "-p********"),
            (
                "helm registry login -u me -p Secret99 ghcr.io",
                "-p********",
            ),
            ("sqlcmd -S db -U sa -P 'Secret99'", "-P********"),
            ("7z a out.7z dir -pSecret99", "-p********"),
            ("zip -r -P Secret99 out.zip dir", "-P********"),
            ("redis-cli -h db -a Secret99 ping", "-a********"),
            ("app --password=Secret99", "--pa********"),
            ("app --password=secretword now", "--pa********"),
            ("app --password secretword --user x", "--pa********"),
            ("app --password 'Secret99'", "--pa********"),
            (
                r#"{"command": "app --password=\"Secret99\""}"#,
                "--pa********",
            ),
            ("PGPASSWORD='hunter2hunter' psql", "PGPA********"),
            ("MYSQL_PWD=hunter22 mysql", "MYSQ********"),
        ] {
            assert_eq!(passwords(text), [redacted], "{text}");
        }
        let masked = mask("mysql -u root -pSecret99 app; sshpass -p hunter2 ssh host");
        assert_eq!(
            masked,
            "mysql -u root -p******** app; sshpass -p******** ssh host"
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
