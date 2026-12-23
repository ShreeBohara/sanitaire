//! A tolerant reader of shell scripts: which commands could a script run, and with which words?
//!
//! It reads quoting, line continuations (`\`, and PowerShell's backtick), comments, pipes,
//! subshells, command substitution, here-documents, arrays, and variables whose value is written
//! in the script or in the workflow's `env:`. It does not evaluate: both branches of an `if` are
//! commands, and a value it cannot know stays in the word as written (`$NAME`). For a scanner that
//! is the safe direction, since a command that might run counts as one that does.
//!
//! A quote it misreads could swallow the rest of a script. So it says when something is still open
//! at the end ([`Script::open`]), and whoever asks must not take such a script as read.

use std::collections::BTreeMap;

/// How deep substitutions may nest before the rest is left as text.
const MAX_NESTING: usize = 12;

/// The longest word a variable may grow. Scripts come from the scanned repository, and
/// `A=$A$A` repeated would otherwise double it each time.
const MAX_WORD: usize = 64 * 1024;

/// The most commands read from one script, for the same reason.
const MAX_COMMANDS: usize = 20_000;

/// The most text that variables may add to one script in all. Past it they stay as written.
const MAX_EXPANDED: usize = 4 * 1024 * 1024;

/// How far to look ahead in one script, in all, for where arithmetic ends. Each `((` that is never
/// closed looks through the rest of the script.
const MAX_LOOKED: usize = 16 * 1024 * 1024;

/// The most text copied for subshells in one script, each of which has its own variables.
const MAX_COPIED: usize = 256 * 1024 * 1024;

/// Variables with known values. A plain variable has one item; an array has any number.
pub type Vars = BTreeMap<String, Vec<String>>;

/// A simple command: a program with its arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Command {
    /// The words, with quotes removed and known variables replaced. Leading assignments stay.
    pub words: Vec<String>,
    /// Whether its standard input is another command's output.
    pub piped: bool,
    /// Which command of the script that is, unless it is a group of them.
    pub source: Option<usize>,
    /// Text given to its standard input by a here-document or here-string.
    pub stdin: Option<String>,
    /// The file its standard input is read from (`< file`).
    pub stdin_file: Option<String>,
    /// The files its output is written to (`> file`, `>> file`).
    pub outputs: Vec<String>,
}

/// What a script holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Script {
    /// Every command it could run, including those in subshells and substitutions.
    pub commands: Vec<Command>,
    /// Every value it assigns to a variable. When branches assign different values, only the last
    /// is substituted, so whoever looks for dangerous flags should look here too.
    pub assigned: Vec<String>,
    /// Whether a limit was reached, so that some of the script was not read.
    pub cut_short: bool,
    /// What was still open when the script ended, such as a quote. The commands after it may have
    /// been taken for text.
    pub open: Option<&'static str>,
    /// How much text variables have added so far.
    expanded: usize,
    /// How much was copied for subshells so far.
    copied: usize,
    /// How far was looked ahead so far.
    looked: usize,
}

impl Script {
    /// About how much work it was to read, beyond the length of its source, in units of
    /// [`crate::follow::Repo::spend`].
    #[must_use]
    pub fn work(&self) -> usize {
        self.expanded + self.looked / 4 + self.copied / 64 + self.commands.len() * 64
    }
}

/// Adds `size` to `used` if it stays within `limit`. Once something did not fit, nothing does, so
/// that a script cannot make the check itself expensive.
fn charge(used: &mut usize, size: impl FnOnce() -> usize, limit: usize) -> bool {
    if *used >= limit {
        return false;
    }
    let sum = used.saturating_add(size());
    *used = sum.min(limit);
    sum <= limit
}

/// About how much memory the values take. Each also costs a word.
fn weight(items: &[String]) -> usize {
    items.iter().map(|item| item.len() + 32).sum()
}

/// The words of an unquoted value. `${{ … }}`, which GitHub fills in, stays in one piece.
fn split_at_blanks(value: &str) -> Vec<String> {
    let closed = value.rfind("}}").unwrap_or(0);
    let mut words = Vec::new();
    let mut start = None;
    let mut at = 0;
    while let Some(c) = value[at..].chars().next() {
        if c.is_whitespace() {
            words.extend(start.take().map(|start: usize| value[start..at].to_owned()));
        } else {
            start.get_or_insert(at);
        }
        let expression = at < closed && value[at..].starts_with("${{");
        let end = expression.then(|| value[at..].find("}}")).flatten();
        at += end.map_or(c.len_utf8(), |end| end + 2);
    }
    words.extend(start.map(|start| value[start..].to_owned()));
    words
}

/// The language a script is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dialect {
    /// `sh`, `bash` and their like.
    Posix,
    /// `PowerShell`, where a backtick escapes and a backslash does not.
    PowerShell,
    /// `cmd.exe`, where `'` is an ordinary character and `^` escapes.
    Cmd,
}

/// Reads `source`. `vars` holds the variables known at its start, and is updated with those the
/// script assigns.
#[must_use]
pub fn read(source: &str, vars: &mut Vars) -> Script {
    read_as(source, vars, Dialect::Posix)
}

/// The same for a script in `dialect`.
#[must_use]
pub fn read_as(source: &str, vars: &mut Vars, dialect: Dialect) -> Script {
    let mut script = Script::default();
    let source = source.replace("\r\n", "\n");
    if dialect == Dialect::Cmd {
        read_cmd(&source, vars, &mut script);
    } else {
        let mut reader = Reader::new(&source, vars, &mut script, 0);
        reader.power = dialect == Dialect::PowerShell;
        reader.run();
    }
    script
}

/// Reads a batch script. Its quotes end with the line, so nothing stays open.
fn read_cmd(source: &str, vars: &mut Vars, out: &mut Script) {
    let mut command = Command::default();
    let mut word: Option<String> = None;
    let mut quoted = false;
    let mut chars = source.chars().peekable();
    loop {
        let c = chars.next();
        let ends_line = matches!(c, None | Some('\n'));
        match c {
            Some('^') if !quoted => match chars.next() {
                // A continued line goes on where the next one starts.
                Some('\n') | None => {}
                Some(next) => word.get_or_insert_default().push(next),
            },
            Some('"') => {
                quoted = !quoted;
                word.get_or_insert_default();
            }
            Some(c) if !ends_line && (quoted || !" \t&|()".contains(c)) => {
                word.get_or_insert_default().push(c);
            }
            _ => {
                quoted = false;
                if let Some(word) = word.take() {
                    let word = percent_variables(&word, vars, out);
                    let word = word.trim_start_matches('@');
                    // `call x` runs x.
                    if !(command.words.is_empty() && word.eq_ignore_ascii_case("call")) {
                        command.words.push(word.to_owned());
                    }
                }
                if matches!(c, Some(' ' | '\t')) {
                    continue;
                }
                if out.commands.len() >= MAX_COMMANDS {
                    out.cut_short = true;
                    return;
                }
                let done = std::mem::take(&mut command);
                let mut words = done.words.iter();
                let first = words.next().map(|word| word.to_ascii_lowercase());
                if first.as_deref() == Some("set")
                    && let Some((name, value)) = words.next().and_then(|word| assignment(word))
                {
                    out.assigned.push(value.to_owned());
                    vars.insert(name.to_owned(), vec![value.to_owned()]);
                }
                let comment = first.is_some_and(|word| word == "rem" || word.starts_with("::"));
                if comment && !ends_line {
                    // `&` and the like are part of a comment.
                    for c in chars.by_ref() {
                        if c == '\n' {
                            break;
                        }
                    }
                } else if !comment && !done.words.is_empty() {
                    out.commands.push(done);
                }
                command.piped = c == Some('|');
            }
        }
        if c.is_none() {
            return;
        }
    }
}

/// `word` with every known `%NAME%` replaced.
fn percent_variables(word: &str, vars: &Vars, out: &mut Script) -> String {
    let mut text = String::new();
    let mut rest = word;
    while let Some((before, after)) = rest.split_once('%') {
        text.push_str(before);
        let known = after
            .split_once('%')
            .and_then(|(name, after)| Some((vars.get(name)?, after)));
        match known {
            Some((items, after)) if charge(&mut out.expanded, || weight(items), MAX_EXPANDED) => {
                text.push_str(&items.join(" "));
                rest = after;
            }
            _ => {
                text.push('%');
                rest = after;
            }
        }
    }
    text + rest
}

/// Splits `text` into words as a shell would, ignoring command boundaries.
#[must_use]
pub fn words(text: &str) -> Vec<String> {
    read(text, &mut Vars::new())
        .commands
        .into_iter()
        .flat_map(|command| command.words)
        .collect()
}

/// `NAME` and the value, if `word` is an assignment (`NAME=value` or `NAME+=value`).
#[must_use]
pub fn assignment(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    is_name(name).then_some((name, value))
}

fn is_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// What to do with the next finished word.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Redirect {
    None,
    /// An output file: not an argument.
    Output,
    Input,
    HereString,
    HereDocument {
        strip_tabs: bool,
        /// Whether its delimiter is quoted, so that its body is plain text.
        quoted: bool,
    },
}

/// Words that may stand before a command.
const KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "do", "while", "until", "!", "{",
];

/// Commands that only assign variables.
const DECLARATIONS: &[&str] = &["export", "declare", "local", "readonly", "typeset"];

struct Reader<'a> {
    chars: Vec<char>,
    at: usize,
    vars: &'a mut Vars,
    out: &'a mut Script,
    depth: usize,
    command: Command,
    /// The word being read; `Some("")` once a quote opened it.
    word: Option<String>,
    redirect: Redirect,
    /// Here-documents whose bodies start on the next line: delimiter, and whether to strip tabs.
    pending: Vec<(String, bool, bool)>,
    /// How many `if`, `case` and loops are open. What they assign may or may not happen.
    branches: usize,
    /// Whether this is `PowerShell`.
    power: bool,
    /// Whether this is the inside of `NAME=( … )`, where a line break only separates items.
    array: bool,
}

impl<'a> Reader<'a> {
    fn new(source: &str, vars: &'a mut Vars, out: &'a mut Script, depth: usize) -> Self {
        Self {
            chars: source.chars().collect(),
            at: 0,
            vars,
            out,
            depth,
            command: Command::default(),
            word: None,
            redirect: Redirect::None,
            pending: Vec::new(),
            branches: 0,
            power: false,
            array: false,
        }
    }

    /// Notes that `what` was still open at the end.
    fn left_open(&mut self, what: &'static str) {
        self.out.open.get_or_insert(what);
    }

    /// Reads the substitutions in `text`, which is not a command itself.
    fn substitutions(&mut self, text: &str) {
        if !(text.contains("$(") || (text.contains('`') && !self.power)) {
            return;
        }
        if let Some(mut vars) = self.subshell() {
            // Whether quotes pair up in text says nothing about the script.
            let open = self.out.open;
            let mut reader = Reader::new(text, &mut vars, self.out, self.depth + 1);
            reader.power = self.power;
            reader.double_quoted(None);
            self.out.open = open;
        }
    }

    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.at + ahead).copied()
    }

    fn starts_with(&self, text: &str) -> bool {
        text.chars()
            .enumerate()
            .all(|(index, c)| self.peek(index) == Some(c))
    }

    fn push(&mut self, text: &str) {
        let word = self.word.get_or_insert_default();
        if word.len() + text.len() <= MAX_WORD {
            word.push_str(text);
        } else {
            self.out.cut_short = true;
        }
    }

    fn push_char(&mut self, c: char) {
        self.push(c.encode_utf8(&mut [0; 4]));
    }

    fn run(mut self) {
        while let Some(c) = self.peek(0) {
            if self.out.commands.len() >= MAX_COMMANDS {
                self.out.cut_short = true;
                break;
            }
            match c {
                '\\' if self.peek(1) == Some('\n') => self.at += 2,
                // PowerShell's line continuation. In a POSIX shell a backtick right before a line
                // break would open a substitution, which nobody writes.
                '`' if self.peek(1) == Some('\n') => self.at += 2,
                '`' if self.power => {
                    if let Some(next) = self.peek(1) {
                        self.push_char(next);
                    }
                    self.at += 2;
                }
                '<' if self.power && self.peek(1) == Some('#') => {
                    while self.at < self.chars.len() && !self.starts_with("#>") {
                        self.at += 1;
                    }
                    self.at += 2;
                }
                '@' if self.power && self.word.is_none() && self.here_string() => {}
                // The one of cmd.exe.
                '^' if self.peek(1) == Some('\n') => self.at += 2,
                '\\' if !self.power => {
                    if let Some(next) = self.peek(1) {
                        self.push_char(next);
                    }
                    self.at += 2;
                }
                '\'' => {
                    self.at += 1;
                    self.single_quoted();
                }
                '"' => {
                    self.at += 1;
                    self.push("");
                    self.double_quoted(Some('"'));
                }
                '$' | '`' => self.expansion(false),
                '#' if self.word.is_none() => {
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        self.at += 1;
                    }
                }
                '\n' if !self.array => {
                    self.end_command(false);
                    self.at += 1;
                }
                ' ' | '\t' | '\n' => {
                    self.end_word();
                    self.at += 1;
                }
                '<' | '>' => self.redirection(),
                '&' if self.peek(1) == Some('>') => self.at += 1,
                '(' if self.array_starts() => self.array(),
                '(' if self.word.is_none() && self.peek(1) == Some('(') && !self.power => {
                    match self.arithmetic(2) {
                        // `(( n = 1 << 2 ))` computes; its `<<` opens no here-document.
                        Some(inner) => self.substitutions(&inner),
                        None => {
                            self.end_command(false);
                            self.at += 1;
                        }
                    }
                }
                '|' => {
                    let or = self.peek(1) == Some('|');
                    self.end_command(!or);
                    self.at += if or || self.peek(1) == Some('&') {
                        2
                    } else {
                        1
                    };
                }
                ';' | '&' | '(' | ')' => {
                    self.end_command(false);
                    self.at += 1;
                }
                _ => {
                    self.push_char(c);
                    self.at += 1;
                }
            }
        }
        self.end_command(false);
    }

    fn single_quoted(&mut self) {
        self.push("");
        while let Some(c) = self.peek(0) {
            self.at += 1;
            if c == '\'' {
                if self.power && self.peek(0) == Some('\'') {
                    self.at += 1;
                } else {
                    return;
                }
            }
            self.push_char(c);
        }
        self.left_open("a quote");
    }

    /// Reads `PowerShell`'s `@' … '@` and `@" … "@`, which end at the start of a line.
    fn here_string(&mut self) -> bool {
        let Some(quote @ ('"' | '\'')) = self.peek(1) else {
            return false;
        };
        if self.peek(2) != Some('\n') {
            return false;
        }
        self.at += 2;
        let start = self.at + 1;
        while self.at < self.chars.len()
            && !(self.peek(0) == Some('\n')
                && self.peek(1) == Some(quote)
                && self.peek(2) == Some('@'))
        {
            self.at += 1;
        }
        let end = self.at.max(start).min(self.chars.len());
        let body = self.chars[start.min(end)..end].iter().collect::<String>();
        if self.at >= self.chars.len() {
            self.left_open("a here-string");
        }
        self.at += 3;
        if quote == '"' {
            self.substitutions(&body);
        }
        self.push(&body);
        true
    }

    /// The text of `(( … ))`, whose content starts `skip` characters ahead, if this is one and not
    /// two subshells. Moves past it.
    fn arithmetic(&mut self, skip: usize) -> Option<String> {
        let start = self.at + skip;
        let mut depth = 2;
        let mut at = start;
        let look = || {
            while let Some(c) = self.chars.get(at) {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                if depth == 1 {
                    break;
                }
                at += 1;
            }
            at - start
        };
        if !charge(&mut self.out.looked, look, MAX_LOOKED) {
            self.out.cut_short = true;
            return None;
        }
        if self.chars.get(at + 1) != Some(&')') || depth != 1 {
            return None;
        }
        self.at = at + 2;
        Some(self.chars[start..at].iter().collect())
    }

    /// How far ahead the `]` of a `$[ … ]` is, if it is on this line.
    fn bracket(&mut self) -> Option<usize> {
        let mut found = None;
        let look = || {
            let mut line = self.chars[self.at.min(self.chars.len())..]
                .iter()
                .take(MAX_WORD)
                .take_while(|c| **c != '\n');
            let mut length = 0;
            found = line
                .by_ref()
                .inspect(|_| length += 1)
                .position(|c| *c == ']');
            length
        };
        if !charge(&mut self.out.looked, look, MAX_LOOKED) {
            self.out.cut_short = true;
            return None;
        }
        found
    }

    /// Reads up to `end` (or the end of the text), expanding as inside double quotes.
    fn double_quoted(&mut self, end: Option<char>) {
        while let Some(c) = self.peek(0) {
            if Some(c) == end {
                self.at += 1;
                if self.power && self.peek(0) == end {
                    self.push_char(c);
                    self.at += 1;
                    continue;
                }
                return;
            }
            match c {
                '`' if self.power => {
                    if let Some(next) = self.peek(1) {
                        self.push_char(next);
                    }
                    self.at += 2;
                }
                '\\' if !self.power => {
                    match self.peek(1) {
                        Some('\n') => {}
                        Some(next @ ('"' | '\\' | '$' | '`')) => self.push_char(next),
                        Some(next) => {
                            self.push_char('\\');
                            self.push_char(next);
                        }
                        None => {}
                    }
                    self.at += 2;
                }
                '$' | '`' => self.expansion(true),
                _ => {
                    self.push_char(c);
                    self.at += 1;
                }
            }
        }
        if end.is_some() {
            self.left_open("a quote");
        }
    }

    /// Reads an expansion that starts at `$` or a backtick.
    fn expansion(&mut self, quoted: bool) {
        if self.starts_with("${{") {
            let start = self.at;
            let mut text = false;
            while self.at < self.chars.len() && (text || !self.starts_with("}}")) {
                // Its strings may hold braces: `fromJSON('{"a":{}}')`.
                text ^= self.peek(0) == Some('\'');
                self.at += 1;
            }
            if self.at >= self.chars.len() {
                self.left_open("`${{`");
            }
            let inner = self.chars[(start + 3).min(self.at)..self.at]
                .iter()
                .collect::<String>();
            self.at = (self.at + 2).min(self.chars.len());
            let mut name = inner.trim().to_owned();
            // GitHub ignores the case of `env`, `github` and `matrix`.
            if let Some((context, _)) = name.split_once('.') {
                let context = context.to_ascii_lowercase();
                name.replace_range(..context.len(), &context);
            }
            let name = name.strip_prefix("env.").unwrap_or(&name);
            let raw = self.chars[start..self.at].iter().collect::<String>();
            self.insert(name, &raw, quoted);
        } else if self.starts_with("$((")
            && let Some(inner) = self.arithmetic(3)
        {
            self.substitutions(&inner);
            self.push(&format!("$(({inner}))"));
        } else if self.starts_with("$[")
            && !self.power
            && let Some(length) = self.bracket()
        {
            // The old way to write `$((…))`.
            let end = self.at + length + 1;
            let text = self.chars[self.at..end].iter().collect::<String>();
            self.at = end;
            self.substitutions(&text);
            self.push(&text);
        } else if self.starts_with("$(") {
            let inner = self.balanced(2);
            self.nested(&inner);
            self.push(&format!("$({inner})"));
        } else if self.starts_with("${") {
            let start = self.at;
            let closed = self.skip_braces(quoted, 0);
            if !closed {
                self.left_open("`${`");
            }
            let raw = self.chars[start..self.at].iter().collect::<String>();
            let inner = raw[2..raw.len() - usize::from(closed)].to_owned();
            self.substitutions(&inner);
            let end = match inner.chars().next() {
                Some('@' | '*') => 1,
                _ => inner
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(inner.len()),
            };
            let (name, rest) = inner.split_at(end);
            let default = rest
                .strip_prefix(':')
                .unwrap_or(rest)
                .strip_prefix(['-', '=']);
            match default {
                Some(default) if !self.vars.contains_key(name) => {
                    let default = default.trim_matches(['"', '\'']).to_owned();
                    self.out.assigned.push(default.clone());
                    self.insert_items(&[default], quoted);
                }
                // `${@:2}`: the arguments from the second on.
                _ if matches!(name, "@" | "*") && self.vars.contains_key(name) => {
                    let from = rest
                        .strip_prefix(':')
                        .and_then(|from| from.trim().parse::<usize>().ok())
                        .unwrap_or(1);
                    self.insert_from(name, from.max(1) - 1, &raw, quoted);
                }
                _ => self.insert(name, &raw, quoted),
            }
        } else if self.peek(0) == Some('`') {
            let start = self.at + 1;
            self.at = start;
            while self.peek(0).is_some_and(|c| c != '`') {
                self.at += if self.peek(0) == Some('\\') { 2 } else { 1 };
            }
            let end = self.at.min(self.chars.len());
            if end == self.chars.len() {
                self.left_open("a substitution");
            }
            let inner = self.chars[start.min(end)..end].iter().collect::<String>();
            self.at = (end + 1).min(self.chars.len());
            self.nested(&inner);
            self.push(&format!("$({inner})"));
        } else if !quoted && self.peek(1) == Some('\'') {
            self.at += 2;
            self.push("");
            loop {
                let Some(c) = self.peek(0) else {
                    self.left_open("a quote");
                    break;
                };
                self.at += 1;
                match c {
                    '\'' => break,
                    '\\' => {
                        match self.peek(0) {
                            Some('n') => self.push_char('\n'),
                            Some('t') => self.push_char('\t'),
                            Some(next) => self.push_char(next),
                            None => {}
                        }
                        self.at += 1;
                    }
                    _ => self.push_char(c),
                }
            }
        } else {
            let start = self.at;
            self.at += 1;
            // PowerShell spells environment variables `$env:NAME`.
            let power = ["env:", "Env:", "ENV:"]
                .iter()
                .any(|prefix| self.starts_with(prefix));
            if power {
                self.at += 4;
            }
            let name_start = self.at;
            while self
                .peek(0)
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                self.at += 1;
            }
            if self.at == name_start && matches!(self.peek(0), Some('@' | '*')) {
                self.at += 1;
            }
            let name = self.chars[name_start..self.at].iter().collect::<String>();
            let raw = self.chars[start..self.at].iter().collect::<String>();
            self.insert(&name, &raw, quoted);
        }
    }

    /// Inserts a variable's value, or `raw` if it is not known.
    fn insert(&mut self, name: &str, raw: &str, quoted: bool) {
        self.insert_from(name, 0, raw, quoted);
    }

    /// The same without its first `skip` items.
    fn insert_from(&mut self, name: &str, skip: usize, raw: &str, quoted: bool) {
        let Some(items) = self.vars.get(name) else {
            self.push(raw);
            return;
        };
        let items = items.get(skip..).unwrap_or_default();
        if charge(&mut self.out.expanded, || weight(items), MAX_EXPANDED) {
            let items = items.to_vec();
            self.insert_items(&items, quoted);
        } else {
            self.out.cut_short = true;
            self.push(raw);
        }
    }

    /// The variables for a subshell, whose assignments do not reach its parent. None if it is
    /// nested too deeply, or too much was copied already.
    fn subshell(&mut self) -> Option<Vars> {
        let vars = &*self.vars;
        let size = || {
            vars.iter()
                .map(|(name, items)| name.len() + weight(items))
                .sum()
        };
        if self.depth < MAX_NESTING && charge(&mut self.out.copied, size, MAX_COPIED) {
            return Some(self.vars.clone());
        }
        self.out.cut_short = true;
        None
    }

    /// Whether a value stays in one piece here, even without quotes: in `NAME=$VALUE` before a
    /// command or after `export`, and after `<<<`.
    fn stays_whole(&self) -> bool {
        let words = &self.command.words;
        self.redirect == Redirect::HereString
            || self.word.as_deref().and_then(assignment).is_some()
                && words.len() < 64
                && words.iter().map(String::as_str).all(|word| {
                    KEYWORDS.contains(&word)
                        || DECLARATIONS.contains(&word)
                        || assignment(word).is_some()
                })
    }

    fn insert_items(&mut self, items: &[String], quoted: bool) {
        // An unquoted scalar is split at blanks. An array's items are words of their own. Where the
        // shell keeps a scalar whole, only one with an expression has to stay so, as it may be a
        // secret; in others, commands are found more easily when they are split.
        let whole = |value: &str| value.contains("${{") && self.stays_whole();
        let pieces = match items {
            [value] if !quoted && !whole(value) => split_at_blanks(value),
            _ => items.to_vec(),
        };
        for (index, piece) in pieces.iter().enumerate() {
            if index > 0 {
                self.end_word();
            }
            self.push(piece);
        }
    }

    /// The text of a parenthesis group that opens `skip` characters ahead, minus the parentheses.
    fn balanced(&mut self, skip: usize) -> String {
        let start = self.at + skip;
        self.at = start;
        self.skip_group(0);
        let end = self.at.min(self.chars.len());
        if end == self.chars.len() {
            self.left_open("a parenthesis");
        }
        self.at = (end + 1).min(self.chars.len());
        self.chars[start.min(end)..end].iter().collect()
    }

    /// Moves to the parenthesis that closes the group `at` is in, past quotes, comments and
    /// here-documents that hold parentheses or quotes of their own.
    fn skip_group(&mut self, nesting: usize) {
        let mut depth = 1;
        let mut documents: Vec<(String, bool)> = Vec::new();
        while let Some(c) = self.peek(0) {
            match c {
                '\\' if !self.power => self.at += 1,
                '`' if self.power => self.at += 1,
                '$' if self.starts_with("${") && nesting < MAX_NESTING => {
                    self.skip_braces(false, nesting + 1);
                    continue;
                }
                '(' if self.peek(1) == Some('(') && !self.power && self.arithmetic(2).is_some() => {
                    continue;
                }
                '\'' => {
                    self.at += 1;
                    while self.peek(0).is_some_and(|c| c != '\'') {
                        self.at += 1;
                    }
                }
                '"' => self.skip_double_quoted(nesting),
                '#' if self.at > 0 && self.chars[self.at - 1].is_whitespace() => {
                    while self.peek(1).is_some_and(|c| c != '\n') {
                        self.at += 1;
                    }
                }
                '<' if self.starts_with("<<<") => self.at += 2,
                '<' if self.starts_with("<<") && !self.power => {
                    self.at += 2;
                    let strip_tabs = self.peek(0) == Some('-');
                    self.at += usize::from(strip_tabs);
                    while self.peek(0) == Some(' ') {
                        self.at += 1;
                    }
                    let mut delimiter = String::new();
                    while let Some(c) = self
                        .peek(0)
                        .filter(|c| !c.is_whitespace() && !";|&()<>".contains(*c))
                    {
                        if !matches!(c, '"' | '\'' | '\\') {
                            delimiter.push(c);
                        }
                        self.at += 1;
                    }
                    if !delimiter.is_empty() {
                        documents.push((delimiter, strip_tabs));
                    }
                    continue;
                }
                '\n' if !documents.is_empty() => {
                    for (delimiter, strip_tabs) in std::mem::take(&mut documents) {
                        self.document_lines(&delimiter, strip_tabs);
                    }
                    continue;
                }
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            self.at += 1;
        }
    }

    /// Moves from an opening double quote to the closing one.
    fn skip_double_quoted(&mut self, nesting: usize) {
        self.at += 1;
        let escape = if self.power { '`' } else { '\\' };
        while self.peek(0).is_some_and(|c| c != '"') {
            if self.starts_with("$(") && nesting < MAX_NESTING {
                self.at += 2;
                self.skip_group(nesting + 1);
                self.at += 1;
            } else if self.starts_with("${") && nesting < MAX_NESTING {
                self.skip_braces(true, nesting + 1);
            } else {
                self.at += if self.peek(0) == Some(escape) { 2 } else { 1 };
            }
        }
    }

    /// Moves from `${` past the brace that closes it, past quotes and expansions inside. Returns
    /// whether there is one.
    fn skip_braces(&mut self, quoted: bool, nesting: usize) -> bool {
        self.at += 2;
        if self.peek(0) == Some('{') {
            // `${{ … }}`, a value that GitHub fills in.
            while self.at < self.chars.len() && !self.starts_with("}}") {
                self.at += 1;
            }
            self.at = (self.at + 2).min(self.chars.len());
            return true;
        }
        while let Some(c) = self.peek(0) {
            match c {
                '}' => {
                    self.at += 1;
                    return true;
                }
                '\\' if !self.power => self.at += 2,
                // Between double quotes, a single one is mostly an ordinary character:
                // `"${name:-it's}"`.
                '\'' if !quoted => {
                    self.at += 1;
                    while self.peek(0).is_some_and(|c| c != '\'') {
                        self.at += 1;
                    }
                    self.at += 1;
                }
                '\'' if self.starts_with("'}'") || self.starts_with("'\"'") => self.at += 3,
                '"' if nesting < MAX_NESTING => {
                    self.skip_double_quoted(nesting + 1);
                    self.at += 1;
                }
                '$' if self.starts_with("$(") && nesting < MAX_NESTING => {
                    self.at += 2;
                    self.skip_group(nesting + 1);
                    self.at += 1;
                }
                '$' if self.starts_with("${") && nesting < MAX_NESTING => {
                    self.skip_braces(quoted, nesting + 1);
                }
                _ => self.at += 1,
            }
        }
        self.at = self.at.min(self.chars.len());
        false
    }

    /// Reads the commands of a substitution.
    fn nested(&mut self, inner: &str) {
        if let Some(mut vars) = self.subshell() {
            let mut reader = Reader::new(inner, &mut vars, self.out, self.depth + 1);
            reader.power = self.power;
            reader.run();
        }
    }

    fn redirection(&mut self) {
        // `2>`: the digits name a descriptor; they are not an argument.
        if self
            .word
            .as_ref()
            .is_some_and(|word| !word.is_empty() && word.chars().all(|c| c.is_ascii_digit()))
        {
            self.word = None;
        }
        if self.peek(1) == Some('(') {
            let inner = self.balanced(2);
            self.nested(&inner);
            self.push(&format!("<({inner})"));
            return;
        }
        self.end_word();
        if self.power && self.starts_with("<<") {
            // Not PowerShell after all.
            self.left_open("a here-document");
        }
        let (redirect, length) = if self.starts_with("<<<") {
            (Redirect::HereString, 3)
        } else if self.starts_with("<<-") {
            (
                Redirect::HereDocument {
                    strip_tabs: true,
                    quoted: false,
                },
                3,
            )
        } else if self.starts_with("<<") {
            (
                Redirect::HereDocument {
                    strip_tabs: false,
                    quoted: false,
                },
                2,
            )
        } else if self.peek(0) == Some('<') {
            (Redirect::Input, 1)
        } else if self.starts_with(">>") || self.starts_with(">&") || self.starts_with(">|") {
            (Redirect::Output, 2)
        } else {
            (Redirect::Output, 1)
        };
        self.at += length;
        self.redirect = match redirect {
            Redirect::HereDocument { strip_tabs, .. } => Redirect::HereDocument {
                strip_tabs,
                quoted: self.quote_ahead(),
            },
            other => other,
        };
    }

    /// Whether any part of the next word is quoted. A backslash at the end of a line only joins it
    /// to the next one.
    fn quote_ahead(&self) -> bool {
        let rest = &self.chars[self.at..];
        let word = rest.iter().position(|c| !matches!(c, ' ' | '\t'));
        let word = &rest[word.unwrap_or(rest.len())..];
        word.iter()
            .enumerate()
            .take_while(|(_, c)| !(c.is_whitespace() || ";|&<>()".contains(**c)))
            .any(|(at, c)| match c {
                '"' | '\'' => true,
                '\\' => word.get(at + 1).is_some_and(|next| *next != '\n'),
                _ => false,
            })
    }

    /// Whether the word before a `(` is `NAME=` or `NAME+=`, which opens an array.
    fn array_starts(&self) -> bool {
        self.word
            .as_deref()
            .and_then(assignment)
            .is_some_and(|(_, value)| value.is_empty())
    }

    fn array(&mut self) {
        let name = self.word.take().unwrap_or_default();
        let inner = self.balanced(1);
        let mut items = Vec::new();
        if let Some(mut vars) = self.subshell() {
            let mut inside = Script {
                expanded: self.out.expanded,
                copied: self.out.copied,
                looked: self.out.looked,
                ..Script::default()
            };
            let mut reader = Reader::new(&inner, &mut vars, &mut inside, self.depth + 1);
            reader.power = self.power;
            reader.array = true;
            reader.run();
            self.out.expanded = inside.expanded;
            self.out.copied = inside.copied;
            self.out.looked = inside.looked;
            self.out.cut_short |= inside.cut_short;
            self.out.open = self.out.open.or(inside.open);
            let last = inside.commands.pop();
            // Substitutions inside the array are commands; its own items come last.
            let before = self.out.commands.len();
            for command in &mut inside.commands {
                command.source = command.source.map(|index| index + before);
            }
            self.out.commands.extend(inside.commands);
            items = last.map(|command| command.words).unwrap_or_default();
        }
        self.out.assigned.push(items.join(" "));
        let appends = name.ends_with("+=");
        let name = name.trim_end_matches(['+', '=']).to_owned();
        let entry = self.vars.entry(name).or_default();
        // In a branch the assignment may not happen, so the earlier items count as well.
        if appends || self.branches > 0 {
            if entry.len() + items.len() < MAX_COMMANDS {
                entry.extend(items);
            } else {
                self.out.cut_short = true;
            }
        } else {
            *entry = items;
        }
    }

    fn end_word(&mut self) {
        let Some(word) = self.word.take() else {
            return;
        };
        match std::mem::replace(&mut self.redirect, Redirect::None) {
            // The body of `function name {` and `coproc name {` is commands.
            Redirect::None
                if word == "{"
                    && self.command.words.len() == 2
                    && ["function", "coproc"].contains(&self.command.words[0].as_str()) =>
            {
                self.command.words.clear();
            }
            Redirect::None => self.command.words.push(word),
            Redirect::Output => self.command.outputs.push(word),
            Redirect::Input => self.command.stdin_file = Some(word),
            Redirect::HereString => self.command.stdin = Some(word),
            Redirect::HereDocument { strip_tabs, quoted } => {
                self.pending.push((word, strip_tabs, quoted))
            }
        }
    }

    /// Ends the command. The next one reads from it if `pipes`.
    fn end_command(&mut self, pipes: bool) {
        self.end_word();
        // An escape at the very end moves past it.
        self.at = self.at.min(self.chars.len());
        self.redirect = Redirect::None;
        let bodies = std::mem::take(&mut self.pending);
        if !bodies.is_empty() {
            let resume = self.at;
            // The bodies start on the next line; what is left of this line is read afterwards.
            while self.peek(0).is_some_and(|c| c != '\n') {
                self.at += 1;
            }
            let line_end = self.at;
            for (delimiter, strip_tabs, quoted) in bodies {
                self.command.stdin = Some(self.here_document(&delimiter, strip_tabs, quoted));
            }
            let body_end = self.at;
            self.chars.drain(line_end..body_end);
            self.at = resume;
        }
        let command = std::mem::take(&mut self.command);
        // A line break or `(` right after a pipe does not end it.
        self.command.piped = pipes || (command.words.is_empty() && command.piped);
        // A pipe right after `)` takes the output of all commands in there.
        self.command.source = command
            .source
            .filter(|_| command.words.is_empty() && !pipes);
        if command.words.is_empty()
            && command.stdin.is_none()
            && command.stdin_file.is_none()
            && command.outputs.is_empty()
        {
            return;
        }
        let keywords = command
            .words
            .iter()
            .take_while(|word| KEYWORDS.contains(&word.as_str()))
            .count();
        match command.words.first().map(String::as_str) {
            Some("if" | "case" | "while" | "until" | "for" | "select") => self.branches += 1,
            Some("fi" | "esac" | "done") => self.branches = self.branches.saturating_sub(1),
            _ => {}
        }
        let words = &command.words[keywords..];
        let declares = words
            .first()
            .is_some_and(|word| DECLARATIONS.contains(&word.as_str()));
        let leading = words
            .iter()
            .skip(usize::from(declares))
            .take_while(|word| assignment(word).is_some())
            .cloned()
            .collect::<Vec<_>>();
        self.out.assigned.extend(
            leading
                .iter()
                .filter_map(|word| assignment(word))
                .map(|(_, value)| value.to_owned()),
        );
        if declares || leading.len() == words.len() {
            for word in &leading {
                if let Some((name, value)) = assignment(word) {
                    let entry = self.vars.entry(name.to_owned()).or_default();
                    if word[name.len()..].starts_with('+') {
                        let joined = entry.join(" ") + value;
                        if joined.len() <= MAX_WORD {
                            *entry = vec![joined];
                        } else {
                            self.out.cut_short = true;
                        }
                    } else if self.branches == 0 {
                        *entry = vec![value.to_owned()];
                    } else if !value.is_empty() && !entry.iter().any(|known| known == value) {
                        // Every value a branch may give counts, whichever of them is taken.
                        let joined = format!("{} {value}", entry.join(" "));
                        if joined.len() <= MAX_WORD {
                            *entry = vec![joined.trim_start().to_owned()];
                        } else {
                            self.out.cut_short = true;
                        }
                    }
                }
            }
        }
        if pipes {
            self.command.source = Some(self.out.commands.len());
        }
        self.out.commands.push(command);
    }

    /// Reads a here-document's body. `at` is at the line break before it, and ends at the one
    /// after its delimiter.
    fn here_document(&mut self, delimiter: &str, strip_tabs: bool, quoted: bool) -> String {
        let (body, closed) = self.document_lines(delimiter, strip_tabs);
        if !closed {
            self.left_open("a here-document");
        }
        // Substitutions in the body run too, whatever reads it, unless the delimiter is quoted.
        if !quoted {
            self.substitutions(&body);
        }
        body
    }

    /// The lines from the next one to `delimiter`, and whether there is one.
    fn document_lines(&mut self, delimiter: &str, strip_tabs: bool) -> (String, bool) {
        let mut body = String::new();
        let mut closed = false;
        while self.at < self.chars.len() {
            self.at += 1;
            let start = self.at.min(self.chars.len());
            while self.peek(0).is_some_and(|c| c != '\n') {
                self.at += 1;
            }
            let line = self.chars[start..self.at.min(self.chars.len())]
                .iter()
                .collect::<String>();
            let line = if strip_tabs {
                line.trim_start_matches('\t')
            } else {
                &line
            };
            if line == delimiter {
                closed = true;
                break;
            }
            body.push_str(line);
            body.push('\n');
        }
        self.at = self.at.min(self.chars.len());
        (body, closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn commands(source: &str) -> Vec<Vec<String>> {
        read(source, &mut Vars::new())
            .commands
            .into_iter()
            .map(|command| command.words)
            .collect()
    }

    #[test]
    fn joins_continued_lines_and_removes_quotes() {
        assert_eq!(
            commands("claude \\\n  -p \"a b\" 'c'\\''d'"),
            [["claude", "-p", "a b", "c'd"]]
        );
        assert_eq!(
            commands("claude `\n  -p x\r\nls"),
            [vec!["claude", "-p", "x"], vec!["ls"]]
        );
    }

    #[test]
    fn separates_commands_and_skips_comments_and_redirections() {
        assert_eq!(
            commands("a 1 2>&1 >out | b && (c; d) # claude -p\ne &>log x"),
            [
                vec!["a", "1"],
                vec!["b"],
                vec!["c"],
                vec!["d"],
                vec!["e", "x"]
            ]
        );
        assert!(
            read("curl x | bash", &mut Vars::new())
                .commands
                .iter()
                .any(|command| command.piped && command.words == ["bash"])
        );
    }

    #[test]
    fn reads_substitutions_and_here_documents() {
        assert_eq!(
            commands("OUT=\"$(claude -p \"$(cat x)\")\""),
            [
                vec!["cat", "x"],
                vec!["claude", "-p", "$(cat x)"],
                vec!["OUT=$(claude -p \"$(cat x)\")"]
            ]
        );
        let script = read(
            "bash <<'EOF' && echo done\nclaude -p hi\nEOF\nls",
            &mut Vars::new(),
        );
        assert_eq!(
            script.commands[0].stdin.as_deref(),
            Some("claude -p hi\n"),
            "{script:?}"
        );
        assert_eq!(script.commands[1].words, ["echo", "done"]);
        assert_eq!(script.commands[2].words, ["ls"]);
        for unquoted in ["EOF", " EOF", "-EOF", "\\\nEOF"] {
            let script = format!("cat <<{unquoted}\n$(claude -p x)\nEOF");
            assert_eq!(commands(&script)[0][0], "claude", "{script}");
        }
        for quoted in ["'EOF'", "\"EOF\"", " \\EOF", "-'EOF'", "E\"O\"F"] {
            let script = format!("cat <<{quoted}\n$(claude -p x) `claude -p y`\nEOF");
            assert_eq!(commands(&script), [["cat"]], "{script}");
        }
    }

    #[test]
    fn a_substitution_ends_at_its_own_parenthesis() {
        for inner in [
            "cat <<'EOF'\nDon't stop :) here\nEOF\n",
            "cat <<-EOF\n\tone \" quote)\n\tEOF\n",
            "echo \"$(echo \")\")\"",
            "echo a # it's a comment)\n",
            "echo 'a)' \\) \"b)\"",
        ] {
            let found = commands(&format!("claude -p \"$({inner})\" --last"));
            let last = found.last().unwrap();
            assert_eq!(last[0], "claude", "{inner}: {found:?}");
            assert_eq!(last.len(), 4, "{inner}: {found:?}");
            assert_eq!(last[3], "--last", "{inner}: {found:?}");
        }
    }

    #[test]
    fn replaces_variables_it_knows() {
        let mut vars = Vars::from([("FLAGS".to_owned(), vec!["-p --yolo".to_owned()])]);
        let script = read(
            "CLI=claude\nARGS=(--model \"a b\")\nARGS+=(-v)\n$CLI $FLAGS \"${ARGS[@]}\" \"$PROMPT\" ${{ env.FLAGS }} ${X:-y}",
            &mut vars,
        );
        let last = script.commands.last().map(|command| command.words.clone());
        assert_eq!(
            last.unwrap_or_default(),
            [
                "claude", "-p", "--yolo", "--model", "a b", "-v", "$PROMPT", "-p", "--yolo", "y"
            ]
        );
    }

    #[test]
    fn splits_unquoted_values_around_github_expressions() {
        let flags = "-T - x:${{ inputs.a || 'b c' }}/y  file:///tmp/a ${{ open";
        let mut vars = Vars::from([("FLAGS".to_owned(), vec![flags.to_owned()])]);
        let script = read("curl $FLAGS \"$FLAGS\"", &mut vars);
        assert_eq!(
            script.commands[0].words,
            [
                "curl",
                "-T",
                "-",
                "x:${{ inputs.a || 'b c' }}/y",
                "file:///tmp/a",
                "${{",
                "open",
                flags
            ]
        );
    }

    #[test]
    fn a_value_is_not_split_where_the_shell_keeps_it_whole() {
        let value = "Bearer ${{ secrets.A }} b";
        for (script, wanted) in [
            (
                "X=$V cmd $X",
                vec![format!("X={value}"), "cmd".to_owned(), "$X".to_owned()],
            ),
            (
                "export A=b X=$V",
                vec!["export".to_owned(), "A=b".to_owned(), format!("X={value}")],
            ),
            (
                "cmd X=$V",
                ["cmd", "X=Bearer", "${{ secrets.A }}", "b"]
                    .map(str::to_owned)
                    .to_vec(),
            ),
        ] {
            let mut vars = Vars::from([("V".to_owned(), vec![value.to_owned()])]);
            assert_eq!(
                read(script, &mut vars).commands[0].words,
                wanted,
                "{script}"
            );
        }
        let mut vars = Vars::from([("V".to_owned(), vec![value.to_owned()])]);
        let script = read("cmd <<< $V", &mut vars);
        assert_eq!(script.commands[0].stdin.as_deref(), Some(value));
    }

    #[test]
    fn a_pipe_knows_the_command_it_reads() {
        let sources = |script: &str| {
            let script = read(script, &mut Vars::new());
            let last = script.commands.last().unwrap().clone();
            last.source
                .map(|index| script.commands[index].words[0].clone())
        };
        assert_eq!(sources("x; a |\n  b \"$(c | d)\"").as_deref(), Some("a"));
        assert_eq!(sources("a | (b)").as_deref(), Some("a"));
        assert_eq!(sources("(a; b) | c"), None);
        assert_eq!(sources("{ a; b; } | c").as_deref(), Some("}"));
        assert_eq!(sources("a; b"), None);
        assert_eq!(sources("x; A=(1 $(a | b))").as_deref(), Some("a"));
    }

    #[test]
    fn hostile_scripts_stay_bounded() {
        let doubling = format!("A=xxxxxxxx\n{}", "A=$A$A\n".repeat(200));
        assert!(
            read(&doubling, &mut Vars::new())
                .commands
                .iter()
                .all(|command| command.words.iter().all(|word| word.len() <= MAX_WORD + 2))
        );
        for text in [
            "$(".repeat(5_000),
            "\"$(".repeat(500),
            "`".repeat(5_001),
            "${{".to_owned(),
            "${".to_owned(),
            "<<EOF".to_owned(),
            "a <<A <<B\nx".to_owned(),
            "\\".to_owned(),
            "$'\\".to_owned(),
            "x=(".repeat(300),
            "cat <<EOF\\".to_owned(),
            "cat <<EOF \"\\".to_owned(),
            "cat <<EOF $(\\".to_owned(),
            "cat <<EOF `\\".to_owned(),
        ] {
            let _ = read(&text, &mut Vars::new());
        }
        for doubling in [
            format!(
                "A=(xxxxxxxx y)\n{}",
                "A=(\"${A[@]}\" \"${A[@]}\")\n".repeat(60)
            ),
            format!("A=(xxxxxxxx y)\n{}", "A=($A ${A[@]:0} $A)\n".repeat(60)),
            format!("A=x\nif x; then\n{}fi", "A+=($A $A)\n".repeat(60)),
        ] {
            let mut vars = Vars::new();
            let script = read(&doubling, &mut vars);
            let size = vars["A"].iter().map(String::len).sum::<usize>();
            assert!(size <= MAX_EXPANDED, "{size}");
            assert!(script.expanded <= MAX_EXPANDED);
            assert!(script.cut_short);
        }
        // None of these is ever closed. Looking for the end from each of them has a limit, too.
        for open in ["((", "$((", "$[ "] {
            let script = read(&open.repeat(10_000), &mut Vars::new());
            assert!(script.cut_short && script.looked <= MAX_LOOKED, "{open}");
        }
        assert!(read(&":\n".repeat(MAX_COMMANDS + 1), &mut Vars::new()).cut_short);
        assert!(!read("A=x\necho $A", &mut Vars::new()).cut_short);
        // What lies below a limit is not read, so each has to say so.
        for deep in [
            format!("{}claude -p x{}", "echo $(".repeat(20), ")".repeat(20)),
            format!("{}claude -p x{}", "echo \"$(".repeat(20), ")\"".repeat(20)),
            format!("x=({}claude -p x{})", "$(echo ".repeat(20), ")".repeat(20)),
            format!(
                "cat <<E\n{}claude -p x{}\nE",
                "$(echo ".repeat(20),
                ")".repeat(20)
            ),
        ] {
            assert!(read(&deep, &mut Vars::new()).cut_short, "{deep}");
        }
        // Many subshells, each with a copy of a large variable.
        let large = format!("A={}\n{}", "x".repeat(60_000), "$(b) ".repeat(20_000));
        assert!(read(&large, &mut Vars::new()).cut_short);
    }
}
