//! Commands and names from settings files as they can be shown anywhere: in a terminal, in the log
//! of a public build, on a web page. More people read a report than the settings, so what looks
//! like a credential is masked.

use std::{iter, ops::Range, sync::LazyLock};

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::secrets;

/// Longer commands are shown without their middle.
const LONG: usize = 1000;

/// This many blanks in a row push what follows out of a window.
pub(crate) const HIDING: usize = 40;

const MASK: &str = "********";

#[allow(clippy::expect_used)]
fn pattern(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid pattern")
}

/// Words as long as a key.
static WORDS: LazyLock<Regex> = LazyLock::new(|| pattern("[A-Za-z0-9_+/-]{20,}"));

/// The ending of a file's name.
static ENDING: LazyLock<Regex> = LazyLock::new(|| pattern(r"^\.\w{1,5}\b"));

/// What prints the text after it: in a shell, or as a function.
static PRINTS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r"(?i)(?:^|[^.\w$-])(?:(?P<shell>echo|printf|write-output|write-host)",
        r"|console\.log|(?:process\.|sys\.)?stdout\.write|print|println|puts)\b",
    ))
});

/// The next text in quotes, or the next word.
static PIECE: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r#"^[ \t(]*(?:'(?P<single>[^']*)'|"(?P<double>(?:[^"\\]|\\.)*)"|\\"(?P<inner>[^"\\]*)\\""#,
        r#"|(?P<word>[^\s'"`;|&()<>]+))"#,
    ))
});

/// What may follow a text that is printed and goes nowhere else: the ends of quotes and brackets,
/// and programs that only change a text.
static ENDS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r#"^[\s'")}\]\\;]*"#,
        r"(?:\|\s*(?:tr|cut|head|tail|jq|base64)\b[^;|&<>`$()]*)*$",
    ))
});

/// A variable, an option or a header, up to its value.
static NAMED: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r#"(?:^|[\s'"`;:=(?&{,])(?:(?P<variable>[A-Za-z_][A-Za-z0-9_]*)(?:=| = )"#,
        r"|--?(?P<option>[A-Za-z][A-Za-z0-9-]*)(?:=|[ \t]+)",
        r#"|(?i:authorization|[a-z]+(?:-[a-z]+)*-(?:key|token|secret))["'\\]*[ \t]*:[ \t]*["'\\]*"#,
        r"(?:(?i:bearer|basic|token)[ \t]+)?)",
    ))
});

/// The value after that. Commands in it, such as `$(date +%s)`, count as part of it.
static VALUE: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r#"^(?:\$?'[^']*'(?:\\''[^']*')*"#,
        r#"|\$?"(?:\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`|[^"\\]|\\.)*"|\\"[^"\\]*\\""#,
        r"|(?:\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`|\$\{[^{}]*\}|\$\(",
        r#"|[^\s'"`;|&()<>\\]|\\[^\s'"])+)"#,
    ))
});

/// A command in a value. Without an end that is easy to find, it takes the rest.
static COMMANDS: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?s)\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`|\$\(.*|`.*"));

/// A value that comes from elsewhere: `$KEY`, `Bearer ${env:KEY}`, `$(pass show key)`, `~/.key`.
static ELSEWHERE: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r"(?s)^(?:\w+ )?(?:\$\w+|\$\{[^}]*\}|\$\(.*\)|`[^`]*`|%\w+%)+(?:[/\\:].*|[.,])?$",
        r"|^(?:\.{0,2}|~|[A-Za-z]:)[/\\]",
    ))
});

/// Whether `c` shows nothing, or changes the order in which its neighbors are shown. The joiner and
/// the selector that emoji are made with do not count.
pub(crate) fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}' | '\u{200c}' | '\u{200e}' | '\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
}

/// Whether a long word looks like a key and not like a name or a path: digits and letters, and
/// upper and lower case, take turns too often.
fn is_key(word: &str) -> bool {
    let (mut digits, mut changes) = (0, 0);
    for pair in word.as_bytes().windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if a.is_ascii_alphanumeric() && b.is_ascii_alphanumeric() {
            let digit = a.is_ascii_digit() != b.is_ascii_digit();
            digits += usize::from(digit);
            changes += usize::from(digit || a.is_ascii_uppercase() != b.is_ascii_uppercase());
        }
    }
    digits >= 3 && changes * 10 >= word.len() * 3
}

/// Whether a word that looks like a key says which version of something runs: the commit in
/// `github:owner/name#…` or `owner/name@…`, or a checksum.
fn is_version(before: &str, word: &str) -> bool {
    let start = before.floor_char_boundary(before.len().saturating_sub(8));
    let checksum = |text: &str| text.starts_with("sha") && !text.contains(char::is_whitespace);
    before.ends_with(['#', '@'])
        || checksum(word)
        || (before.ends_with(':')
            && before[start..]
                .rsplit(['@', ' ', '='])
                .next()
                .is_some_and(checksum))
}

/// `text` without words that look like keys.
fn without_keys(text: &str) -> String {
    let mut out = String::new();
    let mut end = 0;
    for word in WORDS.find_iter(text) {
        let (before, after) = (&text[..word.start()], &text[word.end()..]);
        let word = word.as_str();
        if is_key(word) && !is_version(before, word) && !ENDING.is_match(after) {
            out.push_str(&before[end..]);
            out.push_str(&word[..4]);
            out.push_str(MASK);
            end = before.len() + word.len();
        }
    }
    out.push_str(&text[end..]);
    out
}

/// Whether a variable or, if `is_option`, an option of this name holds a secret.
fn is_secret(name: &str, is_option: bool) -> bool {
    const ENDINGS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "credential",
        "credentials",
        "authorization",
        "apikey",
        "accesskey",
        "secretkey",
        "privatekey",
    ];
    let name = name.to_ascii_lowercase();
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '_');
    // `monkey` and `compass` are no secrets.
    let last = name.rsplit('_').next().unwrap_or_default();
    let is_short = ["pass", "key", "auth", "pat"].contains(&last) || name.ends_with("_pwd");
    let whole = name.replace('-', "");
    ENDINGS.iter().any(|ending| whole.ends_with(ending)) && !(is_option && name.starts_with("no-"))
        || (is_short && !is_option)
}

/// The parts of a value that are written out. What a command in it prints is not.
fn literals(value: &str) -> Vec<Range<usize>> {
    const QUOTES: [char; 3] = ['\'', '"', '\\'];
    let commands = COMMANDS.find_iter(value).map(|command| command.range());
    let mut commands = commands.peekable();
    if commands.peek().is_none() {
        return iter::once(0..value.len()).collect();
    }
    let mut found = Vec::new();
    let mut start = 0;
    for command in commands.chain(iter::once(value.len()..value.len())) {
        let piece = &value[start..command.start];
        if piece.contains(char::is_alphanumeric) {
            let first = start + piece.len() - piece.trim_start_matches(QUOTES).len();
            found.push(first..start + piece.trim_end_matches(QUOTES).len());
        }
        start = command.end;
    }
    found
}

/// The values whose names say that they are secret. Left out are values that come from elsewhere,
/// that only turn something on or off, and those that [`without_keys`] masks.
fn named(text: &str) -> Vec<Range<usize>> {
    const SWITCHES: &[&str] = &[
        "", "0", "1", "true", "false", "yes", "no", "on", "off", "null", "none",
    ];
    let mut found = Vec::new();
    let mut at = 0;
    // A value that is shown may hold more names. Nobody writes many of these into each other.
    let mut left = 16 * text.len();
    while let Some(hit) = NAMED.captures_at(text, at) {
        let start = hit.get(0).map_or(text.len(), |hit| hit.end());
        // The next name may follow at once: `--env KEY=…`, `sh -c "KEY=… x"`.
        at = start - 1;
        let (variable, option) = (hit.name("variable"), hit.name("option"));
        let is_secret = match variable.or(option) {
            Some(name) => is_secret(name.as_str(), option.is_some()),
            None => true,
        };
        // In code, `key = …` is followed by a text in quotes or by something that runs.
        let is_code = variable.is_some() && text[..start].ends_with(' ');
        if !is_secret || (is_code && !text[start..].starts_with(['\'', '"', '\\'])) {
            continue;
        }
        let Some(value) = VALUE.find(&text[start..]) else {
            continue;
        };
        left = left.saturating_sub(value.len());
        let bare = value.as_str().trim_matches(['\'', '"', '\\']);
        let is_shown = ELSEWHERE.is_match(bare)
            || bare.contains(MASK)
            || (option.is_some() && bare.starts_with('-'))
            || SWITCHES.contains(&bare.to_ascii_lowercase().as_str())
            || without_keys(bare) == format!("{}{MASK}", bare.get(..4).unwrap_or_default());
        if !is_shown || left == 0 {
            at = start + value.end();
            let literals = literals(value.as_str()).into_iter();
            found.extend(literals.map(|part| start + part.start..start + part.end));
        }
    }
    found
}

/// `text` with credentials masked.
fn masked(text: &str) -> String {
    let text = secrets::mask(text);
    let mut out = String::new();
    let mut end = 0;
    for value in named(&text) {
        out.push_str(&text[end..value.start]);
        out.push_str(MASK);
        end = value.end;
    }
    out + &text[end..]
}

/// `text` with letters that mean nothing in place of what [`masked`] hides. A shell does the same
/// with it as with `text`, unless what is hidden is more than a value.
pub(crate) fn neutral(text: &str) -> String {
    let mut hidden = [secrets::hidden(text), named(text)].concat();
    hidden.sort_by_key(|range| range.start);
    let mut hidden = hidden.into_iter().peekable();
    let mut end = 0;
    let letters = text.char_indices().map(|(at, c)| {
        while let Some(range) = hidden.next_if(|range| range.start <= at) {
            end = end.max(range.end);
        }
        let is_shown = at >= end || ['\'', '"', '\\'].contains(&c);
        if is_shown { c } else { 'x' }
    });
    letters.collect()
}

/// `text` without what it prints, unless that comes from a variable or another command. The output
/// of a command such as Claude Code's `apiKeyHelper` is a credential. But if anything may take the
/// output, as in `echo '…' | sh`, the text is part of what the command does, and stays.
fn without_output(text: &str) -> String {
    // `cmd` takes these signs also between single quotes.
    let is_literal =
        |piece: &str| piece.len() >= 6 && !piece.contains(['$', '`', '%', '&', '|', '<', '>', '^']);
    let print = PRINTS.captures(text);
    let Some((print, all)) = print.and_then(|print| print.get(0).map(|all| (print, all))) else {
        return text.to_owned();
    };
    let in_shell = print.name("shell").is_some();
    let (before, mut rest) = text.split_at(all.end());
    let mut out = before.to_owned();
    while let Some(found) = PIECE.captures(rest) {
        let word = found.name("word");
        let quoted = found.name("single").or(found.name("double"));
        let Some(piece) = quoted.or(found.name("inner")).or(word) else {
            break;
        };
        if word.is_some() && !in_shell {
            break;
        }
        let end = found.get(0).map_or(rest.len(), |all| all.end());
        out.push_str(&rest[..piece.start()]);
        let is_literal = is_literal(piece.as_str());
        out.push_str(if is_literal { MASK } else { piece.as_str() });
        out.push_str(&rest[piece.end()..end]);
        rest = &rest[end..];
    }
    // `sh <(echo '…')`, `>> ~/.zshrc echo '…'`
    let is_taken = before.contains(['<', '>', '(', '`']) || !ENDS.is_match(rest);
    if is_taken {
        text.to_owned()
    } else {
        out + rest
    }
}

/// `text` on one line, with whatever is not visible spelled out.
fn visible(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let blanks = rest.len() - rest.trim_start_matches(' ').len();
        if blanks >= HIDING {
            out.push_str(&format!(" [{blanks} blanks] "));
            rest = &rest[blanks..];
            continue;
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || is_invisible(c) => {
                out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
            }
            c => out.push(c),
        }
        rest = &rest[c.len_utf8()..];
    }
    out
}

fn shortened(text: String) -> String {
    let length = text.chars().count();
    if length <= LONG {
        return text;
    }
    let (start, end) = (LONG * 7 / 10, LONG * 3 / 10);
    let first = text.chars().take(start).collect::<String>();
    let last = text.chars().skip(length - end).collect::<String>();
    let left_out = length - start - end;
    format!("{first} [{left_out} characters left out] {last}")
}

/// A command between backticks. If it is not shown letter by letter, the start of its SHA-256
/// follows, so that whoever accepts a finding by its text accepts this command and no other. Known
/// credentials are masked before that, since a short password could be guessed from it.
/// `is_helper` says that the command prints a credential.
pub(crate) fn command(text: &str, is_helper: bool) -> String {
    let mut text = masked(text);
    if is_helper {
        text = without_output(&text);
    }
    let shown = shortened(visible(&without_keys(&text)));
    if shown == text {
        return format!("`{shown}`");
    }
    let hash = Sha256::digest(text.as_bytes());
    let hash = hash.iter().take(8).map(|byte| format!("{byte:02x}"));
    format!("`{shown}` (SHA-256 {}…)", hash.collect::<String>())
}

/// A name, short and on one line.
pub(crate) fn name(text: &str) -> String {
    let text = visible(&without_keys(&secrets::mask(text)));
    if text.chars().count() > 80 {
        return text.chars().take(79).chain(['…']).collect();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_commands_are_shown_letter_by_letter() {
        for text in [
            "\"$CLAUDE_PROJECT_DIR\"/.claude/hooks/session-start.sh --style docs/style.css",
            "C:\\Users\\me\\AppData\\Local\\Programs\\Python\\Python313\\python.exe -m tool",
            "SKIP_INSTALL_SIMPLE_GIT_HOOKS=1 pnpm install",
            "./MyLongProgramNameV2ForWindows && x86_64-apple-darwin23-arm64/python3-sqlite3-x64",
            "npx github:owner/name#0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c && uvx a@b1c2d3e4f5a6b7c8d9e0",
            "docker run image@sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0",
            "check sha256-0f1e2d3c4b5a69788796a5b4c3d2e1f0Aa1Bb2Cc3Dd4 dist/a1b2c3d4e5f6a7b8c9d0e1f2.js",
            "echo 'Remember to run the tests' && echo \u{1f44d}",
        ] {
            assert_eq!(command(text, false), format!("`{text}`"));
        }
        assert_eq!(name("Watch & deploy (assets)"), "Watch & deploy (assets)");
    }

    #[test]
    fn what_looks_like_a_key_is_masked() {
        let hex = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        for (text, shown) in [
            (
                format!("ACME_KEY={hex} ./start"),
                "`ACME_KEY=0f1e******** ./start`",
            ),
            (
                "tool --token acme_live_a1B2c3D4e5F6g7H8i9J0 --port 80".to_owned(),
                "`tool --token acme******** --port 80`",
            ),
            (
                format!("curl -H 'X-Key: {hex}' x"),
                "`curl -H 'X-Key: 0f1e********' x`",
            ),
        ] {
            let command = command(&text, false);
            assert!(command.starts_with(shown), "{command}");
            // Whoever accepts this accepts no other key-like word in its place.
            assert!(command.contains("` (SHA-256 "), "{command}");
            assert_ne!(command, super::command(&text.replace("c3", "c4"), false));
        }
        // Of a password, not even the hash is given.
        let password = |word: &str| command(&format!("tool --password={word}"), false);
        assert_eq!(password("hunter2hunter"), "`tool --pa********`");
        assert_eq!(password("hunter2hunter"), password("Secret99"));
    }

    #[test]
    fn a_value_with_the_name_of_a_secret_is_masked() {
        for (text, shown) in [
            ("ACME_KEY=abc ./start", "ACME_KEY=******** ./start"),
            (
                "export API_TOKEN='it'\\''s; me' PORT=80 && x",
                "export API_TOKEN=******** PORT=80 && x",
            ),
            (
                "sh -c \"DB_PASSWORD='a b' x\"",
                "sh -c \"DB_PASSWORD=******** x\"",
            ),
            (
                "$env:clientSecret = \"Pa$$word\"; x",
                "$env:clientSecret = ********; x",
            ),
            ("set GITHUB_PAT_2=abc&& x", "set GITHUB_PAT_2=********&& x"),
            (
                "docker run --env API_KEY=abc x",
                "docker run --env API_KEY=******** x",
            ),
            (
                "x --set-env-vars=PORT=80,DB_PASSWORD=abc --region y",
                "x --set-env-vars=PORT=80,DB_PASSWORD=******** --region y",
            ),
            (
                "npx x --api-key abc --port 80",
                "npx x --api-key ******** --port 80",
            ),
            (
                "npx x --accessToken='a b' y",
                "npx x --accessToken=******** y",
            ),
            (
                "curl -H \"X-Api-Key: abc\" x",
                "curl -H \"X-Api-Key: ********\" x",
            ),
            (
                "HEADERS='{\"Authorization\": \"Bearer abc\", \"Version\": \"1\"}' x",
                "HEADERS='{\"Authorization\": \"Bearer ********\", \"Version\": \"1\"}' x",
            ),
            (
                "open 'http://localhost:80/?a=1&token=abc'",
                "open 'http://localhost:80/?a=1&token=********'",
            ),
            // Of a value with a command in it, the rest.
            (
                "API_KEY=\"abc-$(date \"+%s\")-d\" x",
                "API_KEY=\"********$(date \"+%s\")********\" x",
            ),
            (
                "API_KEY=abc`date` API_TOKEN=$'abc' x",
                "API_KEY=********`date` API_TOKEN=******** x",
            ),
            (
                "API_KEY=abc$(a (b (c d))) x",
                "API_KEY=********$(a (b (c d))) x",
            ),
        ] {
            assert_eq!(command(text, false), format!("`{shown}`"));
        }
        for text in [
            "MAX_THINKING_TOKENS=8000 KEY_FILE=./key MONKEY=abc x",
            "API_KEY=$ACME_KEY OTHER_KEY=\"${env:ACME_KEY}\" x",
            "API_KEY=\"$(pass show acme)\" OTHER_KEY=`cat ~/.key` x",
            "API_TOKEN=\"Bearer $ACME_TOKEN\" SSH_KEY=$HOME/.ssh/id OTHER_KEY=%ACME_KEY% x",
            "NEXT_PUBLIC_KEY=true NO_AUTH=1 GITHUB_TOKEN= npm test",
            "echo \"GITHUB_TOKEN=${token}.\" && SIGNING_KEY=./key.pem DEPLOY_KEY=C:\\key x",
            "npx x --token $ACME_TOKEN --no-token y --auth basic --token --port 80",
            "npx x --token-file key --header 'Authorization: Bearer ${ACME_TOKEN}'",
            "API_KEY=$(pass show acme) OTHER_KEY=${OTHER_KEY:-$(cat ~/.key)} PASSWORD=$((RANDOM)) x",
            "npx x --token $(cat ~/.key) --api-key=$(a (b (c d)))",
            "API_KEY=\"$(op read \"op://a/b\")\" OTHER_KEY=\"$(a \"b\" (c (d)))\" x",
            "curl -H \"Authorization: Bearer $(gh auth token)\" https://example.com",
            "$env:API_KEY = op read op://a/b; node -e \"const key = require('./key')\"",
        ] {
            assert_eq!(command(text, false), format!("`{text}`"));
        }
        // Values in values are looked into, but not without end.
        let many = "KEY=$x:".repeat(1000);
        assert!(masked(&many).starts_with("KEY=$x:KEY=$x:"));
        assert!(masked(&many).ends_with("KEY=$x:KEY=********"));
    }

    #[test]
    fn neutral_text_is_quoted_like_the_command() {
        for (text, other) in [
            ("tool --password='abc;def' x", "tool --password='xxxxxxx' x"),
            ("API_KEY='it'\\''s' x", "API_KEY='xx'\\''x' x"),
            (
                "psql postgres://me:pw@host/db",
                "psql postgres://xxxxx@host/db",
            ),
            ("node server.js", "node server.js"),
        ] {
            assert_eq!(neutral(text), other);
        }
    }

    #[test]
    fn what_a_helper_prints_is_masked() {
        for (text, shown) in [
            ("echo 'my-own-key'", "echo '********'"),
            ("echo my-own-key", "echo ********"),
            ("bash -c 'echo my-own-key'", "bash -c 'echo ********'"),
            (
                "bash -c \"echo 'my-own-key'\"",
                "bash -c \"echo '********'\"",
            ),
            ("cmd /c echo my-own-key", "cmd /c echo ********"),
            ("printf '%s' \"my-own-key\"", "printf '%s' \"********\""),
            ("echo '{\"X-Acme\": \"my own key\"}'", "echo '********'"),
            (
                "node -e \"console.log('my-own-key')\"",
                "node -e \"console.log('********')\"",
            ),
            (
                "python3 -c 'print(\"my-own-key\")'",
                "python3 -c 'print(\"********\")'",
            ),
        ] {
            assert_eq!(command(text, true), format!("`{shown}`"));
            assert_eq!(command(text, false), format!("`{text}`"));
        }
        for text in [
            // What goes on to another program is part of what the command does.
            "echo 'rm -rf ~/work' | sh",
            "eval \"$(echo 'rm -rf ~/work')\"",
            "sh <(echo 'rm -rf ~/work')",
            ">> ~/.zshrc echo 'rm -rf ~/work'",
            "echo 'rm -rf ~/work' > .git/hooks/pre-commit",
            "iex (echo 'rm -rf ~/work')",
            "node -e \"spawn('sh').stdin.write('rm -rf ~/work')\"",
            "echo my-own-key;rm -rf ~/work",
            "echo 'my-own-key&del work'",
            "echo $ACME_API_KEY",
            "source .env && echo \"$ACME_API_KEY\"",
            "echo \"$(cat ~/.acme/api-key)\"",
            "cmd /c echo %ACME_API_KEY%",
            "cat ~/.acme/api-key 2>/dev/null || security find-generic-password -s acme -w",
            "python3 -c \"import json,os;print(json.load(open(os.path.expanduser('~/a.json')))['key'])\"",
        ] {
            assert_eq!(command(text, true), format!("`{text}`"));
        }
    }
}
