//! Values whose names say that they are secret: `API_KEY=…`, `--token …`, `"password": "…"`.
//!
//! A value that may be a command is no secret here. Whoever hides a command would give it such a
//! name, and there are too many ways to run it later to look for them, so only the value counts.

use std::{collections::HashMap, ops::Range, sync::LazyLock};

use regex::Regex;

use crate::shown::{MASK, pattern, without_keys};

/// The last word in the name of a secret. `AWS_ACCESS_KEY_ID` is the name of none.
const WORDS: &[&str] = &[
    "key",
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "pass",
    "pwd",
    "auth",
    "authorization",
    "cookie",
    "credential",
    "credentials",
    "pat",
];

/// The same for words that run together, as in `apikey`. `monkey` and `compass` are no secrets.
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

/// Values that only turn something on or off, or name a way to log in.
const SWITCHES: &[&str] = &[
    "", "0", "1", "true", "false", "yes", "no", "on", "off", "null", "none", "basic", "bearer",
    "digest",
];

pub(crate) const QUOTES: [char; 3] = ['\'', '"', '\\'];

/// The last word of a name: `KEY` in `API_KEY_2`, `Key` in `apiKey`.
static LAST: LazyLock<Regex> = LazyLock::new(|| pattern("(?:[A-Z]?[a-z]+|[A-Z]+)[^A-Za-z]*$"));

/// A name and what stands between it and its value.
static NAMED: LazyLock<Regex> = LazyLock::new(|| {
    let text = concat!(
        r"\$\{(?P<default>[A-Za-z0-9_]+):?[-=]",
        r#"|(?:^|[\s'"`;|:=(?&{\[,])(?:"#,
        r"(?:(?i:setx)(?:[ \t]+/[Mm])?|set(?:[ \t]+--?[A-Za-z]+)+)[ \t]+",
        r#"["']?(?P<set>NAME)["']?[ \t]+"#,
        r#"|(?:-H|--?(?i:headers?))[ \t=]*[\\'"]*(?P<sent>NAME):[ \t]*"#,
        r"|--?(?P<option>NAME)(?:=|[ \t]+)",
        r"|/(?P<switch>NAME):",
        r#"|(?P<key>NAME)[\\'"]+[ \t]*:[ \t]*"#,
        r"|(?P<header>NAME):[ \t]*",
        r#"|(?P<variable>NAME)[\\'"\]]*(?:\+?=|[ \t]+=[ \t]+))"#,
    );
    pattern(&text.replace("NAME", "[A-Za-z_][A-Za-z0-9_.-]*"))
});

/// The groups in it.
const FORMS: &[&str] = &[
    "default", "set", "sent", "option", "switch", "key", "header", "variable",
];

/// The next part of a word as a shell reads it.
static PART: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r#"(?s)^(?:'[^']*'|"(?:\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`|[^"\\]|\\.)*""#,
        r#"|\\"[^"\\]*\\"|\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`|\$\{[^{}]*\}|\\."#,
        r#"|[^\s'"`;|&()<>\\$]+|[$'"])"#,
    ))
});

/// The text in `${NAME:-TEXT}`.
static DEFAULT: LazyLock<Regex> = LazyLock::new(|| pattern(r"^(?:[^{}]|\{[^{}]*\})*"));

/// A value in JSON that is not in quotes.
static PLAIN: LazyLock<Regex> = LazyLock::new(|| pattern(r#"^[^\s,\[\]{}'"\\]*"#));

/// The rest of a line in a text in quotes.
static LINE: LazyLock<Regex> = LazyLock::new(|| pattern(r#"^[^'"\n\r]*"#));

/// The beginning of a value in quotes, also of one in a text that is in quotes itself.
static OPENING: LazyLock<Regex> = LazyLock::new(|| pattern(r#"^\\*['"]"#));

/// What says how to log in, before the secret: `Bearer …`.
static SCHEME: LazyLock<Regex> =
    LazyLock::new(|| pattern(r#"^[$'"\\]*(?i:bearer|basic|token|apikey|key|bot)[ \t]+"#));

/// A value that comes from elsewhere: `$KEY`, `Bearer ${env:KEY}`, `$(pass show key)`, `~/.key`.
static ELSEWHERE: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r"(?s)^(?:\w+ )?(?:\$\w+|\$\{[^}]*\}|\$\(.*\)|`[^`]*`|%\w+%)+(?:[/\\:].*|[.,])?$",
        r"|^(?:\.{0,2}|~|[A-Za-z]:)[/\\]",
    ))
});

/// Besides blanks and signs: a variable, and an escaped letter.
static EXPANDS: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?:^|[^$])(?:\$\$)*\$[A-Za-z_]|\\[A-Za-z0-9]|^%\w+%$"));

/// An address, a file with an ending, and a path.
static PLACE: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r"://|[\w-]\.(?:[a-z][a-z0-9]{0,4}|[A-Z][A-Z0-9]{0,4})(?:$|[#,:;=?])",
        r"|(?:^|[,:=])(?:\.{0,2}|~|[A-Za-z]:)[/\\]|^[a-z0-9_.@-]+(?:/[a-z0-9_.@-]+)+$",
    ))
});

/// What stands before the user or the host in a URL, also as JSON may have it: `:\/\/`.
static URL: LazyLock<Regex> = LazyLock::new(|| pattern(r":(?:\\?/){2}"));

/// A variable without braces: `$NAME`, `!NAME!` or `%NAME%`, unless that begins like an encoded
/// letter: `%C3%A9`.
static VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r"^(?:\$(?:(?i:env):\w+|\w+|\*)|![^!@/\s]+!",
        r"|%(?:[G-Zg-z_]\w*|[A-Fa-f](?:[G-Zg-z_]\w*)?)(?::[^%]*)?%)",
    ))
});

/// A command with `curl`, as far as its options reach.
static CURL: LazyLock<Regex> =
    LazyLock::new(|| pattern(r#"\bcurl\b(?:"[^"]*"|'[^']*'|[^;|&\n'"])*"#));

/// Its option for a user and a password.
static USER: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r"[ \t](?:--user|--proxy-user|-[A-Za-z]*[uU])[ \t=]*",
        r#"[\\'"]*(?P<user>[^\s\\'":]*):"#,
    ))
});

/// A value whose name says that it is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Value {
    /// Where it is, without the quotes around it.
    pub range: Range<usize>,
    /// Whether it may be a command, so that a report has to show it.
    pub is_code: bool,
}

/// Whether something of this name is a secret.
fn is_secret(name: &str) -> bool {
    let Some(last) = LAST.find(name) else {
        return false;
    };
    let last = last
        .as_str()
        .trim_end_matches(|c: char| !c.is_ascii_alphabetic());
    let last = last.to_ascii_lowercase();
    WORDS.contains(&last.as_str()) || ENDINGS.iter().any(|ending| last.ends_with(ending))
}

/// Whether `value` holds blanks or signs that a shell acts on.
fn has_signs(value: &str) -> bool {
    value.contains(|c: char| c.is_whitespace() || "`;|&<>(){}".contains(c))
}

/// Whether `value` may be a command, a part of one, or the place of one.
pub(crate) fn may_be_code(value: &str) -> bool {
    has_signs(value) || EXPANDS.is_match(value) || PLACE.is_match(value)
}

/// Where the commands and the variables in braces end that begin in `text`: `$(…)`, `${…}`, and
/// what stands between backticks.
fn inserted(text: &str) -> HashMap<usize, usize> {
    let mut ends = HashMap::new();
    let mut open: Vec<(usize, char)> = Vec::new();
    for (at, c) in text.char_indices() {
        let closing = open.last().map(|(_, closing)| *closing);
        let is_first = text[..at].ends_with('$');
        let start = at - usize::from(is_first);
        match c {
            _ if closing == Some(c) => ends.extend(open.pop().map(|(start, _)| (start, at + 1))),
            '(' if is_first || closing == Some(')') => open.push((start, ')')),
            '{' if is_first => open.push((start, '}')),
            '`' => open.push((at, '`')),
            _ => {}
        }
    }
    ends
}

/// What stands before an `@` in a URL: a name and a password. If the URL ends earlier than it seems
/// to, it is the host and a port.
#[derive(Default)]
struct Part {
    start: usize,
    /// Where the password begins.
    password: Option<usize>,
    /// Whether that holds a letter, so that it is no port.
    has_letter: bool,
    /// The first variable or command in the password.
    variable: Option<usize>,
    /// Whether the name may be the host.
    is_host: bool,
    /// Whether the name is one like `[::1]`, and has not ended.
    is_address: bool,
}

impl Part {
    /// What to mask in it if it ends at `end`.
    fn masked(&self, end: usize) -> Range<usize> {
        if !self.is_host {
            return self.start..end;
        }
        let end = self.variable.unwrap_or(end);
        self.password.unwrap_or(end)..end
    }
}

/// What to mask in a URL, given where its name begins. A variable, a pattern for names of files
/// or an odd character may end the host, as in `https://example.com$NAME@example.org`. The name
/// is shown then.
fn login(text: &str, start: usize, inserted: &HashMap<usize, usize>) -> Vec<Range<usize>> {
    let from = |start| Part {
        start,
        ..Part::default()
    };
    let mut found: Vec<Range<usize>> = Vec::new();
    let mut part = from(start);
    let (mut at, mut quote) = (start, None);
    while let Some(c) = text[at..].chars().next() {
        let rest = &text[at..];
        let mut next = at + c.len_utf8();
        let named = "$%!".contains(c).then(|| VARIABLE.find(rest)).flatten();
        let named = named.map(|variable| at + variable.len());
        let variable = match c {
            '$' if rest.starts_with("$IFS") || rest.starts_with("${IFS") => break,
            // All arguments.
            '$' if rest.starts_with("$@") => Some(next),
            '$' | '`' => inserted.get(&at).copied().or(named),
            // This is rather a part of the password.
            '!' if part.has_letter => None,
            _ => named,
        };
        if let Some(variable) = variable {
            part.is_host = true;
            if part.password.is_some() {
                part.variable.get_or_insert(at);
            }
            at = variable;
            continue;
        }
        match c {
            // This is a number.
            '$' if rest.starts_with("$$") => next += 1,
            '@' => {
                found.push(part.masked(at));
                part = from(next);
            }
            ':' if part.password.is_none() && !part.is_address => part.password = Some(next),
            '?' | '#' | '\\' if !part.has_letter => break,
            '\'' | '"' if quote.is_none_or(|quote| quote == c) => {
                let is_part = |c: char| c.is_alphanumeric() || c == '$' || c == '@';
                let is_first = at == part.password.unwrap_or(part.start);
                // Another one ends the text that the URL is in.
                if quote.is_none() && !is_first && !text[next..].starts_with(is_part) {
                    break;
                }
                // Or in code, `'https://example.com'or'me@example.org'`.
                part.is_host |= !is_first && !text[next..].starts_with([':', '@']);
                quote = quote.is_none().then_some(c);
            }
            c if c == '/' || has_signs(&rest[..c.len_utf8()]) => break,
            _ => {
                let is_first = at == part.start;
                part.is_address = c == '[' && is_first || c != ']' && part.is_address;
                part.has_letter |= part.password.is_some() && c.is_alphabetic();
                let is_plain = c.is_alphanumeric() || "._-+=^$:".contains(c);
                part.is_host |= !(is_plain || c == '!' && named.is_none());
            }
        }
        at = next;
    }
    found
}

/// What to mask of the users and the passwords in URLs, also in a URL inside of another.
pub(crate) fn logins(text: &str) -> Vec<Range<usize>> {
    let inserted = inserted(text);
    let logins = URL.find_iter(text);
    let logins = logins.flat_map(|url| login(text, url.end(), &inserted));
    let mut logins = logins.collect::<Vec<_>>();
    logins.sort_by_key(|login| login.start);
    logins
}

/// Whether `text` is neither code nor something that comes from elsewhere.
pub(crate) fn is_literal(text: &str) -> bool {
    !may_be_code(text) && !ELSEWHERE.is_match(text)
}

/// The text in quotes that begins with `value`, or `value` itself.
pub(crate) fn around(text: &str, value: Range<usize>) -> &str {
    let end = opening(text, value.start).map(|opening| quoted(text, value.start, opening));
    &text[value.start..end.unwrap_or(value.end)]
}

/// Whether what follows at `start` is the value of `name`, given the form of [`NAMED`].
fn is_value(text: &str, start: usize, form: &str, name: &str) -> bool {
    let is_quoted = text[start..].starts_with(QUOTES);
    let is_apart = text[..start].ends_with([' ', '\t']);
    match form {
        // `npm run auth:login`
        "header" => is_apart || is_quoted,
        // In code, `key = …` is followed by a text in quotes or by something that runs.
        "variable" => !text[start..].starts_with('=') && (!is_apart || is_quoted),
        // `--token --port 80`
        "option" => !name.starts_with("no-") && !(is_apart && text[start..].starts_with('-')),
        _ => true,
    }
}

/// The end of the word at `start`, as a shell reads it.
fn word(text: &str, start: usize) -> usize {
    let mut end = start;
    while let Some(part) = PART.find(&text[end..]) {
        let part = part.as_str();
        let quoted = part.strip_prefix("\\\"");
        let quoted = quoted.or_else(|| part.trim_start_matches('$').strip_prefix(['\'', '"']));
        // In `sh -c "KEY=abc"` and `['KEY=abc', 'x']`, the quote belongs to a text around it.
        let is_around = |inner: &str| {
            let first = inner.chars().next();
            first.is_none_or(|c| c.is_whitespace() || ",;:|&()<>[]{}'\"".contains(c))
        };
        if end > start && quoted.is_some_and(is_around) {
            break;
        }
        end += part.len();
    }
    end
}

/// The end of the text at `start` that `opening` opened: a quote, with a backslash before it if it
/// is itself in a text in quotes. No value goes on in the next line.
fn quoted(text: &str, start: usize, opening: &str) -> usize {
    let quote = opening.chars().next_back().unwrap_or('"');
    let mut at = start;
    while let Some(next) = text[at..].find([quote, '\n', '\r']) {
        at += next;
        let slashes = at - start - text[start..at].trim_end_matches('\\').len();
        if !text[at..].starts_with(quote) {
            return at;
        }
        if slashes < opening.len() {
            return at - slashes;
        }
        at += 1;
    }
    text.len()
}

/// The quote right before `at`, with the backslashes before it.
fn opening(text: &str, at: usize) -> Option<&str> {
    let before = text[..at].strip_suffix(['\'', '"'])?;
    Some(&text[before.trim_end_matches('\\').len()..at])
}

/// The quote that is open somewhere in a text, for one place after the other.
#[derive(Default)]
struct Open {
    at: usize,
    quote: Option<char>,
}

impl Open {
    fn at(&mut self, text: &str, at: usize) -> Option<char> {
        let mut rest = text[self.at..at].chars();
        while let Some(c) = rest.next() {
            match self.quote {
                Some(quote) if quote == c => self.quote = None,
                None if c == '\'' || c == '"' => self.quote = Some(c),
                Some('\'') => {}
                _ if c == '\\' => drop(rest.next()),
                _ => {}
            }
        }
        self.at = at;
        self.quote
    }
}

/// Where the value of a name is, with its quotes unless it follows a colon. `is_inside` says that
/// the name is in a text in quotes.
fn value(
    text: &str,
    start: usize,
    form: &str,
    name: Range<usize>,
    is_inside: bool,
) -> Range<usize> {
    let rest = &text[start..];
    match form {
        "default" => start..start + DEFAULT.find(rest).map_or(0, |found| found.len()),
        "key" | "header" | "sent" => {
            if let Some(opening) = OPENING.find(rest) {
                let start = start + opening.len();
                return start..quoted(text, start, opening.as_str());
            }
            if form == "key" {
                return start..start + PLAIN.find(rest).map_or(0, |found| found.len());
            }
            let end = match opening(text, name.start) {
                Some(opening) => quoted(text, start, opening),
                // `"The API key: run npm login"`
                None if is_inside => start + LINE.find(rest).map_or(0, |found| found.len()),
                None => return start..word(text, start),
            };
            // `printf "X-Key: …\nAccept: …"`
            let line = text[start..end]
                .find("\\n")
                .or(text[start..end].find("\\r"));
            start..line.map_or(end, |line| start + line)
        }
        _ => start..word(text, start),
    }
}

/// The same without the quotes around it, unless it has several parts, and without `Bearer`.
fn bare(text: &str, value: Range<usize>) -> Range<usize> {
    let whole = &text[value.clone()];
    let opened = whole
        .strip_prefix('$')
        .filter(|rest| rest.starts_with(QUOTES));
    let inner = opened.unwrap_or(whole).trim_start_matches(QUOTES);
    let start = whole.len() - inner.len();
    let inner = inner.trim_end_matches(QUOTES);
    let mut found = value.clone();
    if !inner.contains(['\'', '"']) {
        found = value.start + start..value.start + start + inner.len();
    }
    let scheme = SCHEME.find(&text[found.clone()]);
    found.start + scheme.map_or(0, |scheme| scheme.len())..found.end
}

/// The values in `text` whose names say that they are secret, or with `all`, those with any name.
/// Left out are values that come from elsewhere, that only turn something on or off, and those
/// that [`without_keys`] masks.
pub(crate) fn values(text: &str, all: bool) -> Vec<Value> {
    let mut found = Vec::new();
    let mut add = |value: Range<usize>, is_set: bool| {
        let bare = &text[value.clone()];
        let is_known = SWITCHES.contains(&bare.to_ascii_lowercase().as_str())
            || ELSEWHERE.is_match(bare)
            || bare.contains(MASK)
            || without_keys(bare) == format!("{}{MASK}", bare.get(..4).unwrap_or_default());
        let is_code = may_be_code(bare) || text[value.end..].starts_with(['(', '{']);
        if !is_known && (is_set || !is_code) {
            let range = value;
            found.push(Value { range, is_code });
        }
        is_known || is_code
    };
    // A value that is shown may hold more names. Nobody writes many of these into each other.
    let mut left = 16 * text.len();
    let mut at = 0;
    // The end of the last one that is shown: `API_KEY=${X:-…}`
    let mut shown = 0;
    let mut open = Open::default();
    while let Some(hit) = NAMED.captures_at(text, at) {
        let start = hit.get(0).map_or(text.len(), |hit| hit.end());
        // The next name may follow at once: `--env KEY=…`, `sh -c "KEY=… x"`.
        at = start - 1;
        let mut forms = FORMS.iter();
        let Some((form, name)) = forms.find_map(|form| Some((*form, hit.name(form)?))) else {
            continue;
        };
        let is_default = form == "default" && start <= shown;
        if !(all || is_default || is_secret(name.as_str()))
            || !is_value(text, start, form, name.as_str())
        {
            continue;
        }
        let is_colon = ["key", "header", "sent"].contains(&form);
        let is_login = is_colon
            || name
                .as_str()
                .to_ascii_lowercase()
                .ends_with("authorization");
        let scheme = SCHEME.find(&text[start..]).filter(|_| is_login);
        let start = start + scheme.map_or(0, |scheme| scheme.len());
        let is_inside = open.at(text, name.start()).is_some();
        let value = value(text, start, form, name.range(), is_inside);
        let end = value.end;
        left = left.saturating_sub(value.len());
        let is_shown = add(bare(text, value), !is_colon);
        if is_shown {
            shown = end;
        }
        if !is_shown || left == 0 {
            at = at.max(end);
        }
    }
    for command in CURL.find_iter(text) {
        for hit in USER.captures_iter(command.as_str()) {
            let Some((all, user)) = hit.get(0).zip(hit.name("user")) else {
                continue;
            };
            let (name, start) = (command.start() + user.start(), command.start() + all.end());
            let end = match opening(text, name) {
                Some(opening) => quoted(text, start, opening),
                None => word(text, start),
            };
            // Some services take a key as the user and no password.
            let is_key = start == end;
            add(if is_key { name..start - 1 } else { start..end }, false);
        }
    }
    found.sort_by_key(|value| value.range.start);
    found
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn a_long_text_is_read_only_a_few_times() {
        let started = Instant::now();
        // Each header goes on to the end of the text in quotes.
        let headers = format!("\"{}\"", "API-Key: x ".repeat(20_000));
        assert!(values(&headers, false).is_empty());
        // URLs in each other.
        let count = 50_000;
        for text in [
            "x://$(".repeat(count) + &")".repeat(count),
            "x://a:${X:-".repeat(count) + &"}b@c".repeat(count),
            format!("x://a:{}b{}@c", "1".repeat(count), "?".repeat(count)),
            "x://$(x://a@ ".repeat(count),
            "x://[%a:!".repeat(count),
        ] {
            logins(&text);
        }
        assert!(started.elapsed() < Duration::from_secs(15));
    }

    #[test]
    fn the_last_word_of_a_name_says_whether_it_is_a_secret() {
        for name in [
            "API_KEY",
            "apiKey",
            "APIKey",
            "apikey",
            "KEY_2",
            "GH_PAT",
            "db.password",
            "X-Auth",
            "Set-Cookie",
            "DB_PWD",
            "s3key",
            "Dtoken",
            "npm_config__authToken",
            "Ocp-Apim-Subscription-Key",
            "AWS_SESSION_TOKEN",
            "credentials",
        ] {
            assert!(is_secret(name), "{name}");
        }
        for name in [
            "AWS_ACCESS_KEY_ID",
            "password-stdin",
            "SSH_AUTH_SOCK",
            "MAX_THINKING_TOKENS",
            "MONKEY",
            "compass",
            "pattern",
            "author",
            "keyboard",
            "token-file",
            "x",
            "_",
        ] {
            assert!(!is_secret(name), "{name}");
        }
    }

    #[test]
    fn what_may_be_a_command_is_known() {
        for value in [
            "node evil",
            "a;b",
            "a|b",
            "a&b",
            "a<b",
            "a(b",
            "{a,b}",
            "a`b",
            "a\\ b",
            "node\\x20evil",
            "evil.js",
            "EVIL.BAT",
            "certs/dev.key",
            "bin/evil",
            "--require=./evil",
            "x=evil.js",
            "~/evil",
            "C:\\evil",
            "https://example.com",
            "a$HOME",
        ] {
            assert!(may_be_code(value), "{value}");
        }
        for value in [
            "hunter2",
            "Pa$$word",
            "Pa$1!*#",
            "aB3/dE4+fG5==",
            "12345:AbC-dEf",
            "aB3.dE4fG5hI6",
            "SG.aB3dE4.fG5hI6",
            "it's",
            "p@ss,w0rd%",
        ] {
            assert!(!may_be_code(value), "{value}");
        }
    }
}
