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

/// How a program that is known handles a secret: where the secret goes, the subcommands that this is
/// true of (all of them if none are named), and what in its command line can store it in a file.
struct Handling {
    programs: &'static [&'static str],
    fate: Fate,
    subcommands: &'static [&'static str],
    stores: &'static [&'static str],
}

/// A row of [`HANDLED`].
const fn handled(
    programs: &'static [&'static str],
    fate: Fate,
    subcommands: &'static [&'static str],
    stores: &'static [&'static str],
) -> Handling {
    Handling {
        programs,
        fate,
        subcommands,
        stores,
    }
}

/// The programs that only print a secret or send it to a service. A program, subcommand or option
/// belongs here only if it is certain that the secret does not end up in a file: `helm repo add`
/// keeps a password in its settings, and `sort -o` writes a file. `sed` has its own check.
const HANDLED: &[Handling] = &[
    // They print it, or only look at it.
    handled(
        &[
            "echo",
            "printf",
            "cat",
            "jq",
            "grep",
            "egrep",
            "rg",
            "cut",
            "tr",
            "head",
            "tail",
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
            "which",
            "type",
            "write-host",
            "write-output",
            "basename",
            "dirname",
            "realpath",
            "eval",
            "envsubst",
        ],
        Fate::Printed,
        &[],
        &[],
    ),
    handled(&["sort", "base64"], Fate::Printed, &[], &["-o", "--o"]),
    handled(
        &["yq"],
        Fate::Printed,
        &[],
        &["-i", "--in", "-s", "--split"],
    ),
    // They send it, and may print it too: `helm template`, `docker run`.
    handled(
        &["docker", "podman"],
        Fate::Printed,
        &["run", "exec", "push", "pull"],
        &["-v", "--volume", "--mount"],
    ),
    handled(
        &["kubectl"],
        Fate::Printed,
        &[
            "create", "apply", "get", "set", "patch", "annotate", "label", "delete", "rollout",
            "exec", "run",
        ],
        &["--output-dir"],
    ),
    handled(
        &["helm"],
        Fate::Printed,
        &["upgrade", "install", "template", "push", "lint"],
        &["--output-dir", "--post-renderer"],
    ),
    handled(&["ssh"], Fate::Printed, &[], &["-E"]),
    handled(
        &["sshpass"],
        Fate::Printed,
        &["ssh", "scp", "sftp", "rsync"],
        &[],
    ),
    // A backslash starts a command of the client's own, such as `\o file`.
    handled(
        &["psql"],
        Fate::Printed,
        &[],
        &["-o", "--o", "-L", "--log", "\\"],
    ),
    handled(
        &["mysql"],
        Fate::Printed,
        &[],
        &["--tee", "\\", "tee ", "pager ", "system "],
    ),
    // What these print is the service's answer.
    handled(
        &["curl"],
        Fate::Sent,
        &[],
        &[
            "--trace",
            "--libcurl",
            "--stderr",
            "-c",
            "--cookie-jar",
            "file:",
        ],
    ),
    handled(
        &["wget"],
        Fate::Sent,
        &[],
        &["-o", "--output-f", "-a", "--append", "--warc", "--save-c"],
    ),
    handled(
        &["gh", "glab"],
        Fate::Sent,
        &[
            "api", "pr", "mr", "issue", "release", "secret", "variable", "workflow", "run", "ci",
            "label", "gist",
        ],
        &[],
    ),
    handled(
        &["git"],
        Fate::Sent,
        &["push", "fetch", "pull", "ls-remote"],
        &["-u", "--set-upstream"],
    ),
    handled(
        &["npm", "pnpm", "yarn", "bun"],
        Fate::Sent,
        &[
            "publish",
            "ci",
            "whoami",
            "dist-tag",
            "access",
            "owner",
            "deprecate",
            "unpublish",
            "view",
            "npm",
        ],
        &[],
    ),
    handled(&["uv", "poetry"], Fate::Sent, &["publish"], &[]),
    handled(&["cargo"], Fate::Sent, &["publish", "yank", "owner"], &[]),
    handled(&["twine"], Fate::Sent, &["upload"], &[]),
    handled(&["gem"], Fate::Sent, &["push", "yank", "owner"], &[]),
    handled(&["buildah"], Fate::Sent, &["push", "pull"], &[]),
    handled(
        &["skopeo"],
        Fate::Sent,
        &["copy", "inspect", "delete", "list-tags"],
        &[],
    ),
    handled(
        &["cosign"],
        Fate::Sent,
        &["sign", "verify", "attest"],
        &["--output", "--bundle"],
    ),
    handled(
        &["aws"],
        Fate::Sent,
        &[],
        &[
            "configure",
            "login",
            "update-kubeconfig",
            "--output-template",
        ],
    ),
    handled(
        &["gcloud", "wrangler"],
        Fate::Sent,
        &["secrets", "secret"],
        &[],
    ),
    handled(
        &["flyctl", "fly", "supabase"],
        Fate::Sent,
        &["secrets"],
        &[],
    ),
    handled(
        &["az"],
        Fate::Sent,
        &[
            "acr",
            "container",
            "containerapp",
            "deployment",
            "functionapp",
            "keyvault",
            "rest",
            "sql",
            "staticwebapp",
            "storage",
            "webapp",
        ],
        &["login"],
    ),
    // `vercel pull` writes the project's own secrets to a file.
    handled(&["vercel"], Fate::Sent, &[], &["login", "pull"]),
    handled(&["netlify"], Fate::Sent, &["deploy", "api", "env:set"], &[]),
    handled(&["heroku"], Fate::Sent, &["config:set"], &[]),
    handled(
        &["sentry-cli"],
        Fate::Sent,
        &[
            "releases",
            "deploys",
            "sourcemaps",
            "debug-files",
            "upload-dif",
        ],
        &[],
    ),
    handled(&["codecov", "redis-cli"], Fate::Sent, &[], &[]),
];

/// A `sed` script that only replaces, prints or drops lines. `w` writes a file, and `e` runs a
/// command.
#[allow(clippy::expect_used)]
static SED_PRINTS: LazyLock<Regex> = LazyLock::new(|| {
    let replace = "/|,#@~%:+!".chars().map(|mark| {
        let part = format!(r"(?:\\.|[^\\{mark}\n])*");
        format!(r"s\{mark}{part}\{mark}{part}\{mark}[gpiI0-9]*")
    });
    let replace = replace.collect::<Vec<_>>().join("|");
    let one = format!(r"\s*(?:[0-9,$]*|/[^/\n]*/)\s*(?:{replace}|[pdq])?\s*");
    Regex::new(&format!("^(?:{one})(?:[;\n]{one})*$")).expect("valid pattern")
});

/// Whether `sed` with these arguments only prints: no file is changed or written.
fn sed_prints(args: &[String]) -> bool {
    let mut scripts = Vec::new();
    let mut others = Vec::new();
    let mut args = args.iter();
    while let Some(word) = args.next() {
        if let Some(script) = word.strip_prefix("--expression=") {
            scripts.push(script);
        } else if let Some(flags) = word.strip_prefix('-').filter(|flags| !flags.is_empty()) {
            if word == "--expression" || flags.ends_with('e') && !word.starts_with("--") {
                scripts.extend(args.next().map(String::as_str));
            }
            let harmless = ["--quiet", "--silent", "--regexp-extended", "--expression"];
            if !harmless.contains(&word.as_str()) && !flags.chars().all(|c| "nerEuzs".contains(c)) {
                return false;
            }
        } else {
            others.push(word.as_str());
        }
    }
    if scripts.is_empty() {
        scripts.extend(others.first());
    }
    scripts.iter().all(|script| SED_PRINTS.is_match(script))
}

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

impl Handling {
    /// Whether the secret goes there with this subcommand and these options.
    fn applies(&self, program: &str, args: &[String], stdin: Option<&String>) -> bool {
        // A word after a flag may be the flag's value.
        let mut after_flag = false;
        let subcommand = args.iter().find(|word| {
            let flag = word.starts_with('-');
            let found = !flag && (!after_flag || self.subcommands.contains(&word.as_str()));
            after_flag = flag && !word.contains('=');
            found
        });
        let known = self.subcommands.is_empty()
            || subcommand.is_some_and(|word| self.subcommands.contains(&word.as_str()));
        known
            && !self.stores.iter().any(|store| {
                if store.starts_with("--") {
                    args.iter().any(|word| word.starts_with(store))
                } else if let Some(flag) = store.strip_prefix('-') {
                    args.iter().any(|word| has_flag(program, word, flag))
                } else if store.chars().all(|c| c.is_ascii_lowercase() || c == '-') {
                    args.iter().any(|word| word == store)
                } else {
                    args.iter().chain(stdin).any(|word| word.contains(store))
                }
            })
    }
}

/// Whether `word` holds the short option `flag`, on its own or among others: `-o`, `-ofile`, `-do`.
fn has_flag(program: &str, word: &str, flag: &str) -> bool {
    // Options whose value may follow at once, as in `-Upostgres`.
    let valued = match program {
        "psql" => "cdfhpvFPRTU",
        "curl" => "AbCdDeEFhHKmoPQrtTuUwxXyYz",
        "sort" => "kStT",
        "docker" | "podman" => "ehlmpuw",
        _ => "",
    };
    word.strip_prefix('-').is_some_and(|flags| {
        !flags.starts_with('-')
            && flags
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .find(|c| flag.contains(*c) || valued.contains(*c))
                .is_some_and(|c| flag.contains(c))
    })
}

/// The arguments without those that a program only keeps in memory: variables for a container, and
/// settings for one run of `git`.
fn lasting<'a>(program: &str, args: &'a [String]) -> Vec<&'a String> {
    let mut kept = Vec::new();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let (alone, joined) = match program {
            "docker" | "podman" => (
                ["-e", "--env"].contains(&word.as_str()),
                word.starts_with("-e") || word.starts_with("--env="),
            ),
            // After its subcommand, as in `git clone -c`, it is written down.
            "git" if kept.iter().all(|word: &&String| word.starts_with('-')) => {
                (word == "-c", false)
            }
            _ => (false, false),
        };
        if alone {
            words.next();
        } else if !joined {
            kept.push(word);
        }
    }
    kept
}

/// What `program` does with a secret in its arguments or its input `stdin`. `holds` says whether an
/// argument has it, and `piped` whether the input does. Of a program that is not known to only
/// print or send it, it is assumed that it can end up in a file.
#[must_use]
pub fn fate(
    program: &str,
    args: &[String],
    stdin: Option<&String>,
    outputs: &[String],
    piped: bool,
    holds: impl Fn(&String) -> bool,
) -> Fate {
    let program = program.to_ascii_lowercase();
    let program = program.as_str();
    let fate = if ["sed", "gsed"].contains(&program) {
        sed_prints(args).then_some(Fate::Printed)
    } else {
        let row = HANDLED.iter().find(|row| row.programs.contains(&program));
        row.filter(|row| {
            let passing = !piped && !lasting(program, args).into_iter().any(&holds);
            passing && ["git", "docker", "podman"].contains(&program)
                || row.applies(program, args, stdin)
        })
        .map(|row| row.fate)
    };
    match fate {
        Some(Fate::Printed) if outputs.iter().any(|file| is_kept_file(file)) => Fate::Kept,
        Some(fate) => fate,
        None => Fate::Kept,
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
