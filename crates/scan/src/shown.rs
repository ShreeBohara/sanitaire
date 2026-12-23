//! Commands and names from settings files as they can be shown anywhere: in a terminal, in the log
//! of a public build, on a web page. More people read a report than the settings, so what looks
//! like a credential is masked.

use std::{iter, ops::Range, sync::LazyLock};

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::{
    named::{self, QUOTES, Value},
    secrets,
};

/// Longer commands are shown without their middle.
const LONG: usize = 1000;

/// This many blanks in a row are only counted.
const BLANKS: usize = 40;

pub(crate) const MASK: &str = "********";

/// A letter without a meaning.
pub(crate) const BLANK: char = '\u{e000}';

#[allow(clippy::expect_used)]
pub(crate) fn pattern(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid pattern")
}

/// Words as long as a key.
static WORDS: LazyLock<Regex> = LazyLock::new(|| pattern("[A-Za-z0-9_+/-]{20,}"));

/// The ending of a file's name.
static ENDING: LazyLock<Regex> = LazyLock::new(|| pattern(r"^\.\w{1,5}\b"));

/// What prints the text after it: in a shell, or as a function.
static PRINTS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r"(?i)(?:^|[^.\w$-])(?:(?P<shell>(?:echo|printf|write-output|write-host)\b|cat[ \t]*<<<)",
        r"|(?:console\.log|(?:process\.|sys\.)?stdout\.write|print|println|puts)\b)",
    ))
});

/// The next text in quotes, or the next word.
static PIECE: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r#"^[ \t(]*(?:'(?P<single>[^']*)'|"(?P<double>(?:[^"\\]|\\.)*)"|\\"(?P<inner>[^"\\]*)\\""#,
        r#"|(?P<word>[^\s'"`;|&()<>]+))"#,
    ))
});

/// A printed word that says how to print: `-n`, `-NoNewline`, `'%s\n'`.
static FORMAT: LazyLock<Regex> = LazyLock::new(|| pattern(r"^-+[A-Za-z]*$|%[0-9.]*[a-z]"));

/// A command in a value. Without an end that is easy to find, it takes the rest.
static COMMANDS: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?s)\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`|\$\(.*|`.*"));

/// Whether the character at `at` shows nothing, or changes the order in which its neighbors are
/// shown. The joiner and the selector that emoji are made with do not count, and neither does what
/// separates two letters in Persian and in the scripts of India.
fn is_invisible(text: &str, at: usize) -> bool {
    let mut rest = text[at..].chars();
    let is_letter = |c: Option<char>| matches!(c, Some('\u{600}'..='\u{dff}'));
    match rest.next() {
        Some('\u{200c}') => !is_letter(text[..at].chars().next_back()) || !is_letter(rest.next()),
        Some(c) => matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}'),
        None => false,
    }
}

/// Whether there is such a character in `text`.
pub(crate) fn holds_invisible(text: &str) -> bool {
    text.char_indices().any(|(at, _)| is_invisible(text, at))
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
pub(crate) fn without_keys(text: &str) -> String {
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

/// The parts of a value that are written out. What a command in it prints is not.
fn literals(value: &str) -> Vec<Range<usize>> {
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

/// `text` with a `mask` in place of the `values` that cannot be commands. The quotes in them stay,
/// because they tell what is text and what is code.
fn hide(text: &str, values: Vec<Value>, mask: &str) -> String {
    let mut out = String::new();
    let mut end = 0;
    for Value { range, is_code } in values {
        // They may overlap.
        let mut start = range.start.max(end);
        if is_code || start >= range.end {
            continue;
        }
        for part in text[start..range.end].split(QUOTES) {
            if !part.is_empty() {
                out.push_str(&text[end..start]);
                out.push_str(mask);
                end = start + part.len();
            }
            start += part.len() + 1;
        }
    }
    out + &text[end..]
}

/// `text` with credentials masked. What may be a command stays.
fn masked(text: &str) -> String {
    let logins = named::logins(text).into_iter();
    let logins = logins
        .map(|range| Value {
            range,
            is_code: false,
        })
        .collect();
    let text = secrets::without_tokens(hide(text, logins, "***"));
    let mut values = named::values(&text, false);
    values.extend(secrets::hidden(&text).into_iter().map(|range| {
        let is_code = named::may_be_code(named::around(&text, range.clone()));
        Value { range, is_code }
    }));
    values.sort_by_key(|value| value.range.start);
    hide(&text, values, MASK)
}

/// `text` with letters that mean nothing in place of what looks like a secret. A shell does the
/// same with it as with `text`, unless a command is in there. `is_helper` says that the command
/// prints a credential.
pub(crate) fn neutral(text: &str, is_helper: bool) -> String {
    let mut hidden = secrets::hidden(text);
    hidden.extend(named::logins(text));
    let named = named::values(text, false).into_iter();
    hidden.extend(named.map(|value| value.range));
    if is_helper {
        let printed = printed(text, 4).into_iter().filter(|value| !value.is_code);
        hidden.extend(printed.map(|value| value.range));
    }
    let parts = hidden.into_iter().flat_map(|value| {
        let start = value.start;
        let parts = literals(&text[value]).into_iter();
        parts.map(move |part| start + part.start..start + part.end)
    });
    let mut hidden = parts.collect::<Vec<_>>();
    hidden.sort_by_key(|range| range.start);
    let mut hidden = hidden.into_iter().peekable();
    let mut end = 0;
    let letters = text.char_indices().map(|(at, c)| {
        while let Some(range) = hidden.next_if(|range| range.start <= at) {
            end = end.max(range.end);
        }
        let is_shown = at >= end || QUOTES.contains(&c);
        if is_shown { c } else { BLANK }
    });
    letters.collect()
}

/// `text` without what it prints. The output of a command such as Claude Code's `apiKeyHelper` is
/// a credential. As in [`masked`], what may be a command stays.
fn without_output(text: &str) -> String {
    hide(text, printed(text, 4), MASK)
}

/// The texts that `text` prints. Those in quotes may print others, up to a `depth`.
fn printed(text: &str, depth: usize) -> Vec<Value> {
    let mut found = Vec::new();
    let mut at = 0;
    for print in PRINTS.captures_iter(text) {
        let Some(all) = print.get(0).filter(|all| all.start() >= at) else {
            continue;
        };
        at = all.end();
        while let Some(next) = PIECE.captures(&text[at..]) {
            let word = next.name("word");
            let quoted = ["single", "double", "inner"].iter();
            let quoted = quoted.filter_map(|group| next.name(group)).next();
            // In code, a word is something that runs.
            let Some(piece) = quoted.or(word.filter(|_| print.name("shell").is_some())) else {
                break;
            };
            let start = at + piece.start();
            at += next.get(0).map_or(1, |all| all.end());
            // `printf "KEY\n"` is the usual way to print one.
            let piece = piece.as_str();
            let piece = piece.strip_suffix("\\n").unwrap_or(piece);
            let inner = if !named::is_literal(piece) {
                let inner = depth.checked_sub(1).map(|depth| printed(piece, depth));
                [named::values(piece, true), inner.unwrap_or_default()].concat()
            } else if piece.len() < 6 || FORMAT.is_match(piece) {
                Vec::new()
            } else {
                let (range, is_code) = (0..piece.len(), false);
                vec![Value { range, is_code }]
            };
            found.extend(inner.into_iter().map(|value| Value {
                range: start + value.range.start..start + value.range.end,
                ..value
            }));
        }
    }
    found.sort_by_key(|value| value.range.start);
    found
}

/// `text` on one line, with whatever is not visible spelled out.
fn visible(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let blanks = rest.len() - rest.trim_start_matches(' ').len();
        if blanks >= BLANKS {
            out.push_str(&format!(" [{blanks} blanks] "));
            rest = &rest[blanks..];
            continue;
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || is_invisible(text, text.len() - rest.len()) => {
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
    let hash = hash.iter().take(16).map(|byte| format!("{byte:02x}"));
    format!("`{shown}` (SHA-256 {}…)", hash.collect::<String>())
}

/// A name, short and on one line.
pub(crate) fn name(text: &str) -> String {
    let text = visible(&without_keys(&masked(text)));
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
            let hash = command.rsplit_once("` (SHA-256 ").unwrap().1;
            assert_eq!(hash.len(), 32 + "…)".len());
            assert_ne!(command, super::command(&text.replace("c3", "c4"), false));
        }
        // Of a password, not even the hash is given.
        let password = |word: &str| command(&format!("tool --password={word}"), false);
        assert_eq!(password("hunter2hunter"), "`tool --password=********`");
        assert_eq!(password("hunter2hunter"), password("Secret99"));
    }

    #[test]
    fn a_value_with_the_name_of_a_secret_is_masked() {
        for (text, shown) in [
            ("ACME_KEY=abc ./start", "ACME_KEY=******** ./start"),
            (
                "export API_TOKEN='it'\\''s' PORT=80 && x",
                "export API_TOKEN='********'\\''********' PORT=80 && x",
            ),
            (
                "sh -c \"DB_PASSWORD='abc' x\"",
                "sh -c \"DB_PASSWORD='********' x\"",
            ),
            (
                "KEY=\"abc\"def'ghi' x",
                "KEY=\"********\"********'********' x",
            ),
            ("sh -c 'KEY=abc' && x", "sh -c 'KEY=********' && x"),
            (
                "['KEY=abc', 'x'] ['KEY=abc','x']",
                "['KEY=********', 'x'] ['KEY=********','x']",
            ),
            (
                "$env:clientSecret = \"Pa$$word\"; x",
                "$env:clientSecret = \"********\"; x",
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
                "npx x --accessToken='abc' y",
                "npx x --accessToken='********' y",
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
            // The form or the place says it, too.
            ("x AKIAABCDEFGHIJKLMNOP", "x AKIA********"),
            (
                "sshpass -p \"abcdef\" x; mysql -u me -pabcdef --token abc; x postgres://me:abcdef@db",
                "sshpass -p \"********\" x; mysql -u me -p******** --token ********; x postgres://***@db",
            ),
            // Without quotes, a password ends where the command does.
            (
                "mysqldump -pabcdef> x; (mysql -pabcdef); mysql -pabcdef<x; redis-cli -a abcdef(x); docker login -p abcdef&x",
                "mysqldump -p********> x; (mysql -p********); mysql -p********<x; redis-cli -a ********(x); docker login -p ********&x",
            ),
            (
                "(sshpass -p abcdef) && export PGPASSWORD=abcdef; x --password=abcdef|y --password \"abc(def\"",
                "(sshpass -p ********) && export PGPASSWORD=********; x --password=********|y --password \"abc(def\"",
            ),
            // Every way to give something a name.
            (
                "setx API_KEY abc; setx /M API_KEY \"abc\"",
                "setx API_KEY ********; setx /M API_KEY \"********\"",
            ),
            (
                "set -gx API_KEY abc; set --global --export API_KEY abc",
                "set -gx API_KEY ********; set --global --export API_KEY ********",
            ),
            (
                "API_KEY+=abc ${API_KEY:-abc} \"${API_KEY:=abc}\" ${API_KEY-abc}",
                "API_KEY+=******** ${API_KEY:-********} \"${API_KEY:=********}\" ${API_KEY-********}",
            ),
            (
                "API_KEY=${X:-abc} ${X:-abc}",
                "API_KEY=${X:-********} ${X:-abc}",
            ),
            (
                "x --key abc --pass=abc -auth 'abc' --db.password abc --cookie a=b --password '-abc'",
                "x --key ******** --pass=******** -auth '********' --db.password ******** \
                 --cookie ******** --password '********'",
            ),
            (
                "msbuild /password:abc /p:Password=abc",
                "msbuild /password:******** /p:Password=********",
            ),
            (
                "curl -d '{\"password\":\"abc\", \"pin_key\": 12}' -d \"{\\\"token\\\": \\\"abc\\\"}\"",
                "curl -d '{\"password\":\"********\", \"pin_key\": ********}' \
                 -d \"{\\\"token\\\": \\\"********\\\"}\"",
            ),
            (
                "API_TOKEN='Bearer abc' curl -d '{\"password\": \"ab\\\"cd\"}' x",
                "API_TOKEN='Bearer ********' curl -d '{\"password\": \"********\\\"********\"}' x",
            ),
            (
                "curl -H 'Cookie: a=b' -H x-api-key:abc --header=\"X-Auth: it's\"",
                "curl -H 'Cookie: ********' -H x-api-key:******** --header=\"X-Auth: ********'********\"",
            ),
            (
                "printf \"API_KEY: abc\\nX: y\"; { password: \"abc\", token: 'abc' }",
                "printf \"API_KEY: ********\\nX: y\"; { password: \"********\", token: '********' }",
            ),
            (
                "os.environ[\"API_KEY\"]=\"abc\"; $h['Authorization'] = 'Basic abc='",
                "os.environ[\"API_KEY\"]=\"********\"; $h['Authorization'] = 'Basic ********'",
            ),
            (
                "AUTHORIZATION=\"Bearer abc\" X=\"Authorization=Bearer abc,x=y\" x",
                "AUTHORIZATION=\"Bearer ********\" X=\"Authorization=Bearer ********\" x",
            ),
            (
                "curl \"https://example.com?a=1&b=2\" -su me:abc --proxy-user 'me:abc' -u abc: | x -u me:abc",
                "curl \"https://example.com?a=1&b=2\" -su me:******** --proxy-user 'me:********' \
                 -u ********: | x -u me:abc",
            ),
            (
                "sh -c \"curl -u me:\\\"abc\\\" x; curl -u \\\"me:abc\\\" x\"",
                "sh -c \"curl -u me:\\\"********\\\" x; curl -u \\\"me:********\\\" x\"",
            ),
            // The rest may be a command.
            (
                "make \"API_KEY=a b\" && set API_KEY=a b&&x",
                "make \"API_KEY=******** b\" && set API_KEY=******** b&&x",
            ),
            (
                "API_KEY=github:owner/name KEY=192.0.2.1:80 TOKEN=run.command SECRET=Bin/Tool x",
                "API_KEY=******** KEY=******** TOKEN=******** SECRET=******** x",
            ),
        ] {
            assert_eq!(command(text, false), format!("`{shown}`"));
        }
        for text in [
            "MAX_THINKING_TOKENS=8000 KEY_FILE=./key MONKEY=abc x",
            "API_KEY=$ACME_KEY OTHER_KEY=\"${env:ACME_KEY}\" x",
            "API_KEY=\"$(pass show acme)\" OTHER_KEY=`cat ~/.key` x",
            // What may be a command, even if it is a password.
            "TOKEN='node evil' bash -c '$TOKEN' && make API_KEY=\"a;b\"",
            "API_KEY=\"abc-$(date \"+%s\")-d\" API_KEY=abc`date` API_KEY=abc$(a (b (c d))) x",
            "API_KEY=a\\ b KEY=node\\x20evil TOKEN=evil.js SECRET=bin/evil PASS=https://example.com x",
            "x --key certs/dev.key --token x@example.com --password 'python3 evil' --auth a(b)",
            "PGPASSWORD='python3 evil' x",
            "node -e \"x.token=y(); if (key==='abc') key = z; x({key: y, token})\"",
            r#"x '{"token": a{b}, "key": ${X}}'"#,
            "npm run auth:login && php artisan key:generate && curl -H 'X-Key: a b' -u 'me:a b'",
            "x --auth basic --token= --password-stdin && AWS_ACCESS_KEY_ID=abc SSH_AUTH_SOCK=abc x",
            "API_TOKEN=\"Bearer $ACME_TOKEN\" SSH_KEY=$HOME/.ssh/id OTHER_KEY=%ACME_KEY% x",
            "NEXT_PUBLIC_KEY=true NO_AUTH=1 GITHUB_TOKEN= npm test",
            "echo \"GITHUB_TOKEN=${token}.\" && SIGNING_KEY=./key.pem DEPLOY_KEY=C:\\key x",
            "npx x --token $ACME_TOKEN --no-token y --auth basic --token --port 80",
            "npx x --token-file key --header 'Authorization: Bearer ${ACME_TOKEN}' --token -abc123",
            "API_KEY=$(pass show acme) OTHER_KEY=${OTHER_KEY:-$(cat ~/.key)} PASSWORD=$((RANDOM)) x",
            "npx x --token $(cat ~/.key) --api-key=$(a (b (c d)))",
            "API_KEY=\"$(op read \"op://a/b\")\" OTHER_KEY=\"$(a \"b\" (c (d)))\" x",
            "curl -H \"Authorization: Bearer $(gh auth token)\" https://example.com",
            "$env:API_KEY = op read op://a/b; node -e \"const key = require('./key')\"",
        ] {
            assert_eq!(command(text, false), format!("`{text}`"));
        }
        // No value goes on in the next line.
        assert_eq!(
            masked("x -H \"X-Key: abc\nY: b\""),
            "x -H \"X-Key: ********\nY: b\""
        );
        // Values in values are looked into, but not without end.
        let many = "KEY=$x:".repeat(1000);
        assert_eq!(masked(&many), many);
        assert_eq!(
            masked(&format!("{many} KEY=abc")),
            format!("{many} KEY=********")
        );
    }

    #[test]
    fn a_name_and_a_password_in_a_url_are_masked_if_they_are_plain() {
        for (text, shown) in [
            (
                "x https://me:abc@a.b/c https://first.last:a_b-c+d=@a.b 'http://me:abc@a.b?c@d'",
                "x https://***@a.b/c https://***@a.b 'http://***@a.b?c@d'",
            ),
            // One of them may be missing.
            (
                "git clone https://abc@a.b/c redis://:abc@a.b https://@a.b",
                "git clone https://***@a.b/c redis://***@a.b https://@a.b",
            ),
            ("x https://m%C3%BCller:p%40ss%21@a.b", "x https://***@a.b"),
            (
                "x '{\"a\": \"https:\\/\\/me:abc@a.b\\/c\"}' postgres://me:abcdef@a",
                "x '{\"a\": \"https:\\/\\/***@a.b\\/c\"}' postgres://***@a",
            ),
            (
                "x https://a.b/?c=https://me:abc@d ${X}://me:abc@a.b",
                "x https://a.b/?c=https://***@d ${X}://***@a.b",
            ),
            // What follows the first `@` may be the host.
            (
                "x smtp://me@a.b:abc@c.d https://me:P@ssw0rd!@a.b",
                "x smtp://***@a.b:abc@c.d https://***@ssw0rd!@a.b",
            ),
        ] {
            assert_eq!(command(text, false), format!("`{shown}`"));
        }
        for text in [
            // These lead to `a.b`, or to where a variable, a file or a second text says.
            "x https://a.b#@c.d https://a.b:443?@c.d https://a.b:80\\@c.d https://a.b/e@c.d",
            "x https://a.b$S@c.d https://a.b:80${S}@c.d https://a.b$1@c.d https://a.b$@@c.d",
            "x https://a.b%S%@c.d https://a.b:%C3%@c.d https://a.b!S:~0,1!@c.d",
            "x https://a.b*@c.d https://a.b[!a]@c.d https://a.b,x@c.d https://a.b:~+@c.d",
            "f('https://a.b'or'c@d.e') '{\"a\":\"https://a.b\",\"c\":\"c@d.e\"}'",
            // These hold a command.
            "x https://;node${IFS}evil;@a.b https://a;npx:evil@1.0.0 https://a${IFS}npm:evil@1.0.0",
            "x https://$(curl${IFS}a|sh):abc@a.b https://me:`id`@a.b https://${X:-a}:abc@a.b",
            // So a password with other letters or signs is shown as well.
            "x https://me:pa$word@a.b https://me:a:b@a.b https://me:abc!@a.b https://me:p\u{e4}ss@a.b",
            "x https://me:\"abc\"@a.b \"https://me:\"abc@a.b\"\" https://$ME:abc@a.b",
            "psql postgres://me:abc;def@a.b postgres://me:abc#def@a.b",
        ] {
            assert_eq!(command(text, false), format!("`{text}`"));
            assert_eq!(neutral(text, false), text);
        }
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
            ("echo my-own-key | sh", "echo my-own-key | sh"),
        ] {
            assert_eq!(neutral(text, false).replace(BLANK, "x"), other);
        }
        let helper = neutral("echo my-own-key 'node x.js' | sh", true);
        assert_eq!(
            helper.replace(BLANK, "x"),
            "echo xxxxxxxxxx 'node x.js' | sh"
        );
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
            ("printf \"my-own-key\\n\"", "printf \"********\\n\""),
            (
                "echo '{\"X-Acme\": \"my-own-key\", \"b\": \"c d\"}'",
                "echo '{\"X-Acme\": \"********\", \"b\": \"c d\"}'",
            ),
            (
                "echo my-own-key 2>/dev/null && true; exit 0",
                "echo ******** 2>/dev/null && true; exit 0",
            ),
            (
                "if a; then echo my-own-key; else cat <<< my-own-key; fi",
                "if a; then echo ********; else cat <<< ********; fi",
            ),
            (
                "echo my-own-key;rm -rf ~/work && printf '%s' my-own-key >> key",
                "echo ********;rm -rf ~/work && printf '%s' ******** >> key",
            ),
            (
                "echo \"$(printf \"$(echo my-own-key)\")\" $(printf my-own-key)",
                "echo \"$(printf \"$(echo ********)\")\" $(printf ********)",
            ),
            (
                "Write-Host -NoNewline 'my-own-key'",
                "Write-Host -NoNewline '********'",
            ),
            (
                "node -e \"console.log('my-own-key')\"",
                "node -e \"console.log('********')\"",
            ),
            (
                "python3 -c 'print(\"my-own-key\")'",
                "python3 -c 'print(\"********\")'",
            ),
            ("echo 'echo my-own-key' | sh", "echo 'echo ********' | sh"),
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
            "echo 'my-own-key&del work'",
            "echo my-own%cey",
            "echo $ACME_API_KEY",
            "source .env && echo \"$ACME_API_KEY\"",
            "echo \"$(cat ~/.acme/api-key)\"",
            "cmd /c echo %ACME_API_KEY%",
            "cmd /c echo %ACME_USER%:%ACME_API_KEY%",
            "cat ~/.acme/api-key 2>/dev/null || security find-generic-password -s acme -w",
            "python3 -c \"import json,os;print(json.load(open(os.path.expanduser('~/a.json')))['key'])\"",
        ] {
            assert_eq!(command(text, true), format!("`{text}`"));
        }
    }
}
