//! Commands and names from settings files as they can be shown anywhere: in a terminal, in the log
//! of a public build, on a web page. More people read a report than the settings, so what looks
//! like a credential is masked.

use std::sync::LazyLock;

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
    pattern(
        r"(?i)\b(?:(?P<shell>echo|printf|write-output|write-host)|print|println|puts|log|write)\b",
    )
});

/// The next text in quotes, or the next word.
static PIECE: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r#"^[ \t(]*(?:'(?P<single>[^']*)'|"(?P<double>(?:[^"\\]|\\.)*)"|(?P<word>[^\s'"`;|&()]+))"#,
    )
});

/// Whether `c` shows nothing, or changes the order in which its neighbors are shown. The joiner and
/// the selector that emoji are made with do not count.
pub(crate) fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}' | '\u{200c}' | '\u{200e}' | '\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{feff}'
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

/// `text` without what it prints, unless that comes from a variable or another command. The output
/// of a command such as Claude Code's `apiKeyHelper` is a credential.
fn without_output(text: &str) -> String {
    let is_literal = |piece: &str| {
        let is_variable = piece.starts_with('%') && piece.ends_with('%');
        piece.len() >= 6 && !is_variable && !piece.contains(['$', '`'])
    };
    let mut out = String::new();
    let mut rest = text;
    while let Some(found) = PRINTS.captures(rest) {
        let in_shell = found.name("shell").is_some();
        let (before, after) = rest.split_at(found.get(0).map_or(rest.len(), |all| all.end()));
        out.push_str(before);
        rest = after;
        while let Some(found) = PIECE.captures(rest) {
            let word = found.name("word");
            let Some(piece) = found.name("single").or(found.name("double")).or(word) else {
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
    }
    out.push_str(rest);
    out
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
    let mut text = secrets::mask(text);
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
            (
                "echo '{\"Authorization\": \"Bearer abc\"}'",
                "echo '********'",
            ),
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
