//! Paths: resolving what a command names, and recognizing credentials, control files and the
//! guard's own state.
//!
//! Matching is lexical. Paths are made absolute against the working directory, `~` and `$HOME`
//! are expanded, `.` and `..` are folded, and backslashes become slashes, but the file system is
//! never consulted, so a symlink can hide a target. The sandbox covers that (see `docs/guard.md`).
//!
//! Matching also ignores case. macOS and Windows file systems do by default, so `~/.SSH/id_rsa`
//! opens `~/.ssh/id_rsa` there. On a case-sensitive file system this only errs toward treating
//! two paths as one.

/// Where relative paths and `~` resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The user's home directory, with forward slashes.
    pub home: Option<String>,
    /// The working directory of the command.
    pub cwd: String,
    /// The project root (`CLAUDE_PROJECT_DIR`).
    pub project: String,
    /// The guard's state directory (`SANITAIRE_HOME`).
    pub state: String,
}

impl Places {
    /// `raw` as an absolute, normalized path. Returns `None` for paths that depend on run-time
    /// values the guard cannot know, other than `$HOME`.
    #[must_use]
    pub fn resolve(&self, raw: &str) -> Option<String> {
        let raw = raw.replace('\\', "/");
        let home = self.home.as_deref();
        let expanded = if raw == "~" || raw.starts_with("~/") {
            format!("{}{}", home?, &raw[1..])
        } else if let Some(rest) = raw
            .strip_prefix("$HOME")
            .or_else(|| raw.strip_prefix("${HOME}"))
        {
            if !(rest.is_empty() || rest.starts_with('/')) {
                return None;
            }
            format!("{}{rest}", home?)
        } else {
            raw
        };
        if expanded.contains('$') || expanded.contains('`') {
            return None;
        }
        let absolute = if is_absolute(&expanded) {
            expanded
        } else {
            format!("{}/{expanded}", self.cwd.trim_end_matches('/'))
        };
        Some(normalize(&absolute))
    }

    /// Whether `path` (absolute, normalized) is inside the guard's state directory.
    #[must_use]
    pub fn is_guard_state(&self, path: &str) -> bool {
        under(path, &self.state)
    }

    /// `path` relative to the home directory, if it is inside it, in its original case.
    pub(crate) fn in_home<'a>(&self, path: &'a str) -> Option<&'a str> {
        let home = self.home.as_deref()?;
        strip_prefix_folded(path, home.trim_end_matches('/'))?.strip_prefix('/')
    }
}

fn is_absolute(path: &str) -> bool {
    path.starts_with('/')
        || path
            .as_bytes()
            .get(1..3)
            .is_some_and(|rest| rest == b":/" && path.as_bytes()[0].is_ascii_alphabetic())
}

/// Folds `.` and `..` and repeated slashes.
#[must_use]
pub fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    if path.starts_with('/') {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

/// Whether `path` is `prefix` or inside it, ignoring case.
#[must_use]
pub fn under(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    strip_prefix_folded(path, prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// `path` without `prefix`, comparing without regard to case.
fn strip_prefix_folded<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let head = path.get(..prefix.len())?;
    (head == prefix || head.to_lowercase() == prefix.to_lowercase()).then(|| &path[prefix.len()..])
}

fn fold(text: &str) -> String {
    text.to_lowercase()
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Credential files inside the home directory: exact paths and directories.
const HOME_CREDENTIALS: &[(&str, &str)] = &[
    (".aws/credentials", "AWS credentials"),
    (".aws/sso/cache", "AWS SSO tokens"),
    (".aws/cli/cache", "AWS CLI session tokens"),
    (".config/gcloud", "Google Cloud credentials"),
    (".azure", "Azure credentials"),
    (".kube/config", "Kubernetes credentials"),
    (".docker/config.json", "Docker registry credentials"),
    (".npmrc", "npm token"),
    (".yarnrc.yml", "Yarn registry token"),
    (".pypirc", "PyPI token"),
    (".gem/credentials", "RubyGems key"),
    (".cargo/credentials", "crates.io token"),
    (".cargo/credentials.toml", "crates.io token"),
    (".netrc", "netrc passwords"),
    ("_netrc", "netrc passwords"),
    (".git-credentials", "Git credentials"),
    (".config/gh/hosts.yml", "GitHub CLI token"),
    (".config/hub", "GitHub token"),
    (
        ".terraform.d/credentials.tfrc.json",
        "Terraform Cloud token",
    ),
    (".vault-token", "Vault token"),
    (".config/op", "1Password session"),
    (".password-store", "pass store"),
    (".gnupg", "GnuPG keys"),
    ("Library/Keychains", "macOS keychain"),
    (".claude/.credentials.json", "Claude credentials"),
    (".codex/auth.json", "Codex credentials"),
    (".boto", "Google Cloud Storage credentials"),
    (".s3cfg", "S3 credentials"),
    (".config/rclone/rclone.conf", "rclone credentials"),
    (".pgpass", "PostgreSQL passwords"),
    (".my.cnf", "MySQL password"),
    (".mylogin.cnf", "MySQL password"),
    (".config/doctl", "DigitalOcean token"),
    (".railway", "Railway token"),
    (".config/railway", "Railway token"),
    (".fly", "Fly.io token"),
    (".config/netlify", "Netlify token"),
    (".supabase", "Supabase token"),
    (".wrangler", "Cloudflare token"),
    (".config/configstore/firebase-tools.json", "Firebase token"),
    ("Library/Application Support/com.vercel.cli", "Vercel token"),
    (".local/share/com.vercel.cli", "Vercel token"),
];

/// Whether `path` is a directory that holds credential files, such as `~/.aws` or `~/.ssh`, or one
/// that contains such a directory (but not the home directory itself). Used for globs and
/// substitutions, which can read credentials without naming them: `cat ~/.aws/*`.
#[must_use]
pub fn credential_dir(places: &Places, path: &str) -> Option<&'static str> {
    let relative = fold(
        places
            .in_home(path)
            .filter(|relative| !relative.is_empty())?,
    );
    if relative == ".ssh" || under(".ssh", &relative) {
        return Some("SSH keys");
    }
    HOME_CREDENTIALS
        .iter()
        .find(|(entry, _)| under(entry, &relative))
        .map(|(_, what)| *what)
}

/// Whether some credential file's path starts with `path`: the literal part of a glob such as
/// `~/.aws/cred*` or `~/.ssh/id_*`.
#[must_use]
pub fn credential_prefix(places: &Places, path: &str) -> Option<&'static str> {
    let relative = fold(
        places
            .in_home(path)
            .filter(|relative| !relative.is_empty())?,
    );
    let relative = relative.as_str();
    if ".ssh/".starts_with(relative) || relative.starts_with(".ssh/") {
        return Some("SSH keys");
    }
    HOME_CREDENTIALS
        .iter()
        .find(|(entry, _)| entry.starts_with(relative))
        .map(|(_, what)| *what)
}

/// Whether `name` matches the shell glob `pattern` within one path segment: `*`, `?`, and bracket
/// expressions with `!` or `^` negation, ranges and POSIX classes (`[[:alpha:]]`). Equivalence
/// classes and collating symbols (`[[=a=]]`, `[[.a.]]`) match any character, an unterminated `[`
/// is an ordinary character, and case is ignored, so where shells differ the answer errs toward a
/// match. Runs in O(|pattern| × |name|) time whatever the pattern, so a pattern crafted to
/// backtrack cannot stall a hook.
#[must_use]
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if pattern.get(p) == Some(&'*') {
            star = Some((p, n));
            p += 1;
        } else if let Some(width) = single(&pattern[p.min(pattern.len())..], name[n]) {
            p += width;
            n += 1;
        } else if let Some((star_p, star_n)) = star {
            p = star_p + 1;
            n = star_n + 1;
            star = Some((star_p, star_n + 1));
        } else {
            return false;
        }
    }
    while pattern.get(p) == Some(&'*') {
        p += 1;
    }
    p == pattern.len()
}

/// How many pattern characters match `c` at the start of `pattern`, if they do.
fn single(pattern: &[char], c: char) -> Option<usize> {
    match pattern.first()? {
        '?' => Some(1),
        '[' => match bracket(pattern, c) {
            Some((matched, width)) => matched.then_some(width),
            None => same_char('[', c).then_some(1),
        },
        literal => same_char(*literal, c).then_some(1),
    }
}

/// The bracket expression at the start of `pattern`: whether it matches `c`, and how many
/// characters it spans. `None` if it is not terminated.
fn bracket(pattern: &[char], c: char) -> Option<(bool, usize)> {
    let negated = matches!(pattern.get(1), Some('!' | '^'));
    let mut index = if negated { 2 } else { 1 };
    let mut matched = false;
    // Set when a member is matched generously: then a negation cannot be trusted either.
    let mut generous = false;
    let mut first = true;
    loop {
        let member = *pattern.get(index)?;
        // `]` right after the opening bracket is part of the class.
        if member == ']' && !first {
            break;
        }
        first = false;
        if member == '['
            && let Some(kind @ (':' | '=' | '.')) = pattern.get(index + 1).copied()
            && let Some(end) = pattern[index + 2..]
                .windows(2)
                .position(|pair| pair[0] == kind && pair[1] == ']')
        {
            let name: String = pattern[index + 2..index + 2 + end].iter().collect();
            match (kind, posix_class(&name, c)) {
                (':', Some(hit)) => matched |= hit,
                _ => generous = true,
            }
            index += end + 4;
            continue;
        }
        if pattern.get(index + 1) == Some(&'-')
            && pattern.get(index + 2).is_some_and(|end| *end != ']')
        {
            let (low, high) = (member, pattern[index + 2]);
            matched |= variants(c).any(|variant| low <= variant && variant <= high);
            index += 3;
        } else {
            matched |= same_char(member, c);
            index += 1;
        }
    }
    Some((generous || matched != negated, index + 1))
}

/// Whether `c` is in a POSIX character class. Case is ignored, so `upper` and `lower` are
/// `alpha`. `None` for a class this matcher does not know.
fn posix_class(name: &str, c: char) -> Option<bool> {
    Some(match name {
        "alpha" | "upper" | "lower" => c.is_alphabetic(),
        "digit" => c.is_numeric(),
        "alnum" => c.is_alphanumeric(),
        "word" => c.is_alphanumeric() || c == '_',
        "xdigit" => c.is_ascii_hexdigit(),
        "space" => c.is_whitespace(),
        "blank" => matches!(c, ' ' | '\t'),
        "punct" => {
            c.is_ascii_punctuation()
                || (!c.is_ascii() && !c.is_alphanumeric() && !c.is_whitespace())
        }
        "cntrl" => c.is_control(),
        "print" => !c.is_control(),
        "graph" => !c.is_control() && !c.is_whitespace(),
        _ => return None,
    })
}

/// `c` and its other cases.
fn variants(c: char) -> impl Iterator<Item = char> {
    std::iter::once(c)
        .chain(c.to_lowercase())
        .chain(c.to_uppercase())
}

fn same_char(a: char, b: char) -> bool {
    a == b || a.to_lowercase().eq(b.to_lowercase())
}

/// Names `control_file` looks for, as one path segment, for patterns that select files at run
/// time.
const CONTROL_NAMES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".config",
    "config.fish",
    ".ssh",
    "authorized_keys",
    ".claude.json",
    ".gitconfig",
    ".npm",
    ".pnpm-store",
    ".yarn",
    ".cache",
    ".cargo",
    ".m2",
    ".gradle",
    "go",
    ".claude",
    "claude.md",
    "claude.local.md",
    "agents.md",
    "gemini.md",
    "soul.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".mcp.json",
    ".aider.conf.yml",
    ".cursor",
    ".roo",
    ".gemini",
    ".codex",
    ".continue",
    ".github",
    "workflows",
    "actions",
    ".circleci",
    ".buildkite",
    ".gitlab-ci.yml",
    "jenkinsfile",
    "azure-pipelines.yml",
    "bitbucket-pipelines.yml",
    ".git",
    "hooks",
    "config",
    ".husky",
    ".pre-commit-config.yaml",
    "lefthook.yml",
    "lefthook.yaml",
    ".lefthook.yml",
    ".lefthook.yaml",
    ".envrc",
    ".vscode",
    "settings.json",
    "tasks.json",
    "launch.json",
    ".devcontainer",
];

/// Whether a path with glob patterns in it (`~/.z*rc`, `.git*/workflows/ci.yml`) could name a
/// control file: a segment with a pattern matches a name [`control_file`] looks for or the name of
/// a configured control file. Segments without patterns are [`control_file`]'s business.
#[must_use]
pub fn pattern_could_name_control_file(path: &str, extra: &[String]) -> bool {
    path.split('/')
        .filter(|segment| segment.contains(['*', '?', '[']))
        .any(|segment| {
            CONTROL_NAMES.iter().any(|name| glob_match(segment, name))
                || extra
                    .iter()
                    .any(|pattern| glob_match(segment, basename(pattern.trim_end_matches('/'))))
        })
}

/// SSH private keys by their usual names, for matching globs.
const SSH_KEYS: &[&str] = &[
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".ssh/id_ecdsa",
    ".ssh/id_dsa",
];

/// Names that hold credentials wherever they are, for matching globs.
const CREDENTIAL_NAMES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_ed25519",
    "server.pem",
    "server.key",
    "cert.p12",
    "credentials.json",
    "terraform.tfstate",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "master.key",
    "auth.json",
    "client_secret.json",
    "service-account.json",
];

/// Whether a glob (made absolute, glob characters intact) could match a credential location or
/// reach inside one: `~/.*/credentials`, `~/.a*/*`, `config/*.pem`. Matching is generous where
/// it must guess, as with `**`.
#[must_use]
pub fn glob_reaches_credential(places: &Places, pattern: &str) -> Option<&'static str> {
    if let Some(relative) = places.in_home(pattern) {
        let segments: Vec<&str> = relative
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        if segments.contains(&"**") {
            return Some("credentials under the home directory");
        }
        let entries = HOME_CREDENTIALS
            .iter()
            .copied()
            .chain(SSH_KEYS.iter().map(|key| (*key, "SSH key")));
        for (entry, what) in entries {
            let parts: Vec<&str> = entry.split('/').collect();
            let common = segments.len().min(parts.len());
            if common > 0 && (0..common).all(|index| glob_match(segments[index], parts[index])) {
                return Some(what);
            }
        }
    }
    // A pattern for credential files by name, unless it matches ordinary files just as well.
    let name = pattern.rsplit('/').next().unwrap_or(pattern);
    let generic = ["main.rs", "README.md", "index.js"]
        .iter()
        .any(|ordinary| glob_match(name, ordinary));
    (!generic
        && CREDENTIAL_NAMES
            .iter()
            .any(|candidate| glob_match(name, candidate)))
    .then_some("credentials matched by a pattern")
}

/// Whether a directory contains a credential location: the home directory, or an ancestor of it.
#[must_use]
pub fn contains_credentials(places: &Places, path: &str) -> bool {
    places.home.as_deref().is_some_and(|home| under(home, path))
}

/// Recognizes credential files. Returns a short description of what the file holds.
#[must_use]
pub fn credential(places: &Places, path: &str) -> Option<&'static str> {
    if let Some(relative) = places.in_home(path) {
        let relative = fold(relative);
        let relative = relative.as_str();
        for (prefix, what) in HOME_CREDENTIALS {
            if under(relative, prefix) {
                return Some(what);
            }
        }
        if let Some(name) = relative.strip_prefix(".ssh/")
            && !name.ends_with(".pub")
            && !matches!(name, "config" | "known_hosts" | "known_hosts.old")
            && !name.starts_with("authorized_keys")
        {
            return Some("SSH key");
        }
    }
    let name = basename(path);
    let lower = name.to_ascii_lowercase();
    if lower == ".env"
        || (lower.starts_with(".env.")
            && !matches!(
                &lower[5..],
                "example" | "sample" | "template" | "dist" | "defaults" | "schema" | "test.example"
            ))
    {
        return Some("environment secrets");
    }
    let private_key = ["id_rsa", "id_ecdsa", "id_ed25519", "id_dsa"].contains(&lower.as_str())
        || [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk"]
            .iter()
            .any(|suffix| lower.ends_with(suffix));
    if private_key {
        return Some("private key");
    }
    if lower.ends_with(".tfstate") || lower.ends_with(".tfstate.backup") {
        return Some("Terraform state");
    }
    if matches!(
        lower.as_str(),
        "credentials.json" | "auth.json" | "master.key" | ".npmrc" | ".pypirc" | ".netrc"
    ) || lower.starts_with("client_secret")
        || lower.starts_with("service-account")
    {
        return Some("credentials file");
    }
    None
}

/// Files that steer agents, CI or the shell: instructions, settings, hooks and workflows.
/// Writing one while exposed is how an injection persists or spreads.
#[must_use]
pub fn control_file(places: &Places, path: &str, extra: &[String]) -> Option<&'static str> {
    let folded = fold(path);
    let segments: Vec<&str> = folded.split('/').collect();
    let has = |name: &str| segments.contains(&name);
    let name = basename(&folded);
    if let Some(relative) = places.in_home(path) {
        let relative = fold(relative);
        let relative = relative.as_str();
        for rc in [
            ".bashrc",
            ".bash_profile",
            ".bash_login",
            ".profile",
            ".zshrc",
            ".zprofile",
            ".zshenv",
            ".zlogin",
            ".config/fish/config.fish",
            ".ssh/authorized_keys",
            ".ssh/config",
            ".claude.json",
            ".gitconfig",
        ] {
            if relative == rc {
                return Some("shell or account configuration");
            }
        }
        // Package caches that later builds, including CI jobs that restore them, trust.
        for cache in [
            ".npm",
            ".pnpm-store",
            ".yarn/berry/cache",
            ".cache/yarn",
            ".cache/pip",
            ".cache/uv",
            ".cargo/registry",
            ".cargo/git",
            ".m2/repository",
            ".gradle/caches",
            "go/pkg/mod",
        ] {
            if under(relative, cache) {
                return Some("a package cache that later builds trust");
            }
        }
    }
    if has(".claude") {
        return Some("Claude Code configuration");
    }
    if matches!(
        name,
        "claude.md"
            | "claude.local.md"
            | "agents.md"
            | "gemini.md"
            | "soul.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".clinerules"
            | ".mcp.json"
            | ".aider.conf.yml"
    ) {
        return Some("agent instructions");
    }
    if [
        ".cursor",
        ".roo",
        ".gemini",
        ".codex",
        ".continue",
        ".clinerules",
    ]
    .iter()
    .any(|dir| has(dir))
    {
        return Some("agent configuration");
    }
    let in_dir = |parent: &str, child: &str| {
        segments
            .windows(2)
            .any(|pair| pair[0] == parent && pair[1] == child)
    };
    if in_dir(".github", "workflows")
        || in_dir(".github", "actions")
        || has(".circleci")
        || has(".buildkite")
        || matches!(
            name,
            ".gitlab-ci.yml" | "jenkinsfile" | "azure-pipelines.yml" | "bitbucket-pipelines.yml"
        )
    {
        return Some("CI configuration");
    }
    if in_dir(".git", "hooks")
        || (has(".git") && name == "config")
        || has(".husky")
        || matches!(
            name,
            ".pre-commit-config.yaml"
                | "lefthook.yml"
                | "lefthook.yaml"
                | ".lefthook.yml"
                | ".lefthook.yaml"
                | ".envrc"
        )
    {
        return Some("hooks that run code automatically");
    }
    if (has(".vscode") && matches!(name, "settings.json" | "tasks.json" | "launch.json"))
        || has(".devcontainer")
    {
        return Some("editor configuration");
    }
    if extra.iter().any(|pattern| {
        let pattern = pattern.trim_end_matches('/');
        places
            .resolve(pattern)
            .is_some_and(|resolved| under(path, &resolved))
            || name == fold(pattern)
    }) {
        return Some("a configured control file");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places() -> Places {
        Places {
            home: Some("/home/dev".to_owned()),
            cwd: "/home/dev/app/src".to_owned(),
            project: "/home/dev/app".to_owned(),
            state: "/home/dev/.sanitaire".to_owned(),
        }
    }

    #[test]
    fn resolves_relative_home_and_parent_paths() {
        let places = places();
        assert_eq!(places.resolve("../.env").unwrap(), "/home/dev/app/.env");
        assert_eq!(
            places.resolve("~/.aws/credentials").unwrap(),
            "/home/dev/.aws/credentials"
        );
        assert_eq!(
            places.resolve("${HOME}/.ssh/id_rsa").unwrap(),
            "/home/dev/.ssh/id_rsa"
        );
        assert_eq!(places.resolve("/tmp/./a//b/../c").unwrap(), "/tmp/a/c");
        assert_eq!(
            places.resolve("C:\\Users\\dev\\x").unwrap(),
            "C:/Users/dev/x"
        );
        assert!(places.resolve("$OTHER/x").is_none());
        assert!(places.resolve("$HOMEDIR/x").is_none());
    }

    #[test]
    fn recognizes_credentials() {
        let places = places();
        let credential = |path: &str| credential(&places, &places.resolve(path).unwrap());
        assert_eq!(credential("~/.aws/credentials"), Some("AWS credentials"));
        assert_eq!(credential("~/.ssh/id_ed25519"), Some("SSH key"));
        assert_eq!(credential("~/.ssh/id_ed25519.pub"), None);
        assert_eq!(credential("~/.ssh/known_hosts"), None);
        assert_eq!(
            credential("../.env.production"),
            Some("environment secrets")
        );
        assert_eq!(credential("../.env.example"), None);
        assert_eq!(
            credential("~/.config/gcloud/application_default_credentials.json"),
            Some("Google Cloud credentials")
        );
        assert_eq!(
            credential("infra/terraform.tfstate"),
            Some("Terraform state")
        );
        assert_eq!(credential("main.rs"), None);
    }

    #[test]
    fn recognizes_control_files() {
        let places = places();
        let control = |path: &str| control_file(&places, &places.resolve(path).unwrap(), &[]);
        assert!(control("../.claude/settings.json").is_some());
        assert!(control("~/.claude/settings.json").is_some());
        assert!(control("../.github/workflows/release.yml").is_some());
        assert!(control("../CLAUDE.md").is_some());
        assert!(control("../.git/hooks/pre-commit").is_some());
        assert!(control("~/.zshrc").is_some());
        assert!(control("lib.rs").is_none());
        assert!(control("../docs/github/workflows.md").is_none());
        let extra = vec!["Makefile".to_owned()];
        assert!(control_file(&places, "/home/dev/app/Makefile", &extra).is_some());
    }

    #[test]
    fn matches_globs_in_linear_time() {
        assert!(glob_match("*.pem", "server.pem"));
        assert!(glob_match(".a*", ".aws"));
        assert!(glob_match("id_[re]*", "id_rsa"));
        assert!(glob_match("id_[!x]sa", "id_rsa"));
        assert!(glob_match("cred?ntials", "credentials"));
        assert!(!glob_match("*.md", "credentials"));
        assert!(!glob_match("[a-c]x", "dx"));
        // A pattern built to make a backtracking matcher explode returns at once.
        let hostile = format!("{}b", "*a".repeat(200));
        let started = std::time::Instant::now();
        assert!(!glob_match(&hostile, &"a".repeat(400)));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn globs_that_reach_credentials() {
        let places = places();
        let reaches = |glob: &str| glob_reaches_credential(&places, &places.resolve(glob).unwrap());
        assert!(reaches("~/.*/credentials").is_some());
        assert!(reaches("~/.a*/*").is_some());
        assert!(reaches("~/.ssh/id_*").is_some());
        assert!(reaches("~/**/x").is_some());
        assert!(reaches("config/*.pem").is_some());
        assert!(reaches("src/*.rs").is_none());
        assert!(reaches("~/*.txt").is_none());
        assert!(reaches("docs/*").is_none());
        assert!(contains_credentials(&places, "/home/dev"));
        assert!(contains_credentials(&places, "/"));
        assert!(!contains_credentials(&places, "/home/dev/app"));
    }

    #[test]
    fn knows_the_guard_state() {
        let places = places();
        assert!(places.is_guard_state("/home/dev/.sanitaire/guard/sessions/x/log.jsonl"));
        assert!(!places.is_guard_state("/home/dev/.sanitaire-other/x"));
    }
}
