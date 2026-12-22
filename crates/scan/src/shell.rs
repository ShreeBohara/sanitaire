//! A tolerant reader of shell scripts: which commands could a script run, and with which words?
//!
//! It reads quoting, line continuations (`\`, and PowerShell's backtick), comments, pipes,
//! subshells, command substitution, here-documents, arrays, and variables whose value is written
//! in the script or in the workflow's `env:`. It does not evaluate: both branches of an `if` are
//! commands, and a value it cannot know stays in the word as written (`$NAME`). For a scanner that
//! is the safe direction, since a command that might run counts as one that does.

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
    /// Text given to its standard input by a here-document or here-string.
    pub stdin: Option<String>,
    /// The file its standard input is read from (`< file`).
    pub stdin_file: Option<String>,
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
    /// How much text variables have added so far.
    expanded: usize,
    /// How much was copied for subshells so far.
    copied: usize,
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

/// Reads `source`. `vars` holds the variables known at its start, and is updated with those the
/// script assigns.
#[must_use]
pub fn read(source: &str, vars: &mut Vars) -> Script {
    let mut script = Script::default();
    let source = source.replace("\r\n", "\n");
    Reader::new(&source, vars, &mut script, 0).run();
    script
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
    Drop,
    Input,
    HereString,
    HereDocument {
        strip_tabs: bool,
    },
}

/// Words that may stand before a command.
const KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "do", "while", "until", "!", "{",
];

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
    pending: Vec<(String, bool)>,
    /// How many `if`, `case` and loops are open. What they assign may or may not happen.
    branches: usize,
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
                // The one of cmd.exe.
                '^' if self.peek(1) == Some('\n') => self.at += 2,
                '\\' => {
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
                '\n' => {
                    self.end_command(false);
                    self.at += 1;
                }
                ' ' | '\t' => {
                    self.end_word();
                    self.at += 1;
                }
                '<' | '>' => self.redirection(),
                '&' if self.peek(1) == Some('>') => self.at += 1,
                '(' if self.array_starts() => self.array(),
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
                break;
            }
            self.push_char(c);
        }
    }

    /// Reads up to `end` (or the end of the text), expanding as inside double quotes.
    fn double_quoted(&mut self, end: Option<char>) {
        while let Some(c) = self.peek(0) {
            if Some(c) == end {
                self.at += 1;
                break;
            }
            match c {
                '\\' => {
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
    }

    /// Reads an expansion that starts at `$` or a backtick.
    fn expansion(&mut self, quoted: bool) {
        if self.starts_with("${{") {
            let start = self.at;
            while self.at < self.chars.len() && !self.starts_with("}}") {
                self.at += 1;
            }
            let inner = self.chars[(start + 3).min(self.at)..self.at]
                .iter()
                .collect::<String>();
            self.at = (self.at + 2).min(self.chars.len());
            let name = inner.trim();
            let name = name.strip_prefix("env.").unwrap_or(name);
            let raw = self.chars[start..self.at].iter().collect::<String>();
            self.insert(name, &raw, quoted);
        } else if self.starts_with("$((") {
            let inner = self.balanced(2);
            self.push(&format!("$({inner})"));
        } else if self.starts_with("$(") {
            let inner = self.balanced(2);
            self.nested(&inner);
            self.push(&format!("$({inner})"));
        } else if self.starts_with("${") {
            let start = self.at;
            while self.peek(0).is_some_and(|c| c != '}') {
                self.at += 1;
            }
            let inner = self.chars[start + 2..self.at].iter().collect::<String>();
            self.at = (self.at + 1).min(self.chars.len());
            let raw = self.chars[start..self.at].iter().collect::<String>();
            let end = match inner.chars().next() {
                Some('@' | '*') => 1,
                _ => inner
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(inner.len()),
            };
            let (name, rest) = inner.split_at(end);
            let default = rest.strip_prefix(':').unwrap_or(rest).strip_prefix('-');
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
            let inner = self.chars[start.min(end)..end].iter().collect::<String>();
            self.at = (end + 1).min(self.chars.len());
            self.nested(&inner);
            self.push(&format!("$({inner})"));
        } else if !quoted && self.peek(1) == Some('\'') {
            self.at += 2;
            self.push("");
            while let Some(c) = self.peek(0) {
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

    fn insert_items(&mut self, items: &[String], quoted: bool) {
        // An unquoted scalar is split at blanks. An array's items are words of their own.
        let pieces = match items {
            [value] if !quoted && !value.contains("${{") => value
                .split_whitespace()
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>(),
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
                '\\' => self.at += 1,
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
                '<' if self.starts_with("<<") => {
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
        while self.peek(0).is_some_and(|c| c != '"') {
            if self.starts_with("$(") && nesting < MAX_NESTING {
                self.at += 2;
                self.skip_group(nesting + 1);
                self.at += 1;
            } else {
                self.at += if self.peek(0) == Some('\\') { 2 } else { 1 };
            }
        }
    }

    /// Reads the commands of a substitution.
    fn nested(&mut self, inner: &str) {
        if let Some(mut vars) = self.subshell() {
            Reader::new(inner, &mut vars, self.out, self.depth + 1).run();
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
        let (redirect, length) = if self.starts_with("<<<") {
            (Redirect::HereString, 3)
        } else if self.starts_with("<<-") {
            (Redirect::HereDocument { strip_tabs: true }, 3)
        } else if self.starts_with("<<") {
            (Redirect::HereDocument { strip_tabs: false }, 2)
        } else if self.peek(0) == Some('<') {
            (Redirect::Input, 1)
        } else if self.starts_with(">>") || self.starts_with(">&") || self.starts_with(">|") {
            (Redirect::Drop, 2)
        } else {
            (Redirect::Drop, 1)
        };
        self.redirect = redirect;
        self.at += length;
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
                ..Script::default()
            };
            // Line breaks separate an array's items, not commands.
            Reader::new(
                &inner.replace('\n', " "),
                &mut vars,
                &mut inside,
                self.depth + 1,
            )
            .run();
            self.out.expanded = inside.expanded;
            self.out.copied = inside.copied;
            self.out.cut_short |= inside.cut_short;
            let last = inside.commands.pop();
            // Substitutions inside the array are commands; its own items come last.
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
            Redirect::None => self.command.words.push(word),
            Redirect::Drop => {}
            Redirect::Input => self.command.stdin_file = Some(word),
            Redirect::HereString => self.command.stdin = Some(word),
            Redirect::HereDocument { strip_tabs } => self.pending.push((word, strip_tabs)),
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
            for (delimiter, strip_tabs) in bodies {
                self.command.stdin = Some(self.here_document(&delimiter, strip_tabs));
            }
            let body_end = self.at;
            self.chars.drain(line_end..body_end);
            self.at = resume;
        }
        let command = std::mem::take(&mut self.command);
        // A line break or `(` right after a pipe does not end it.
        self.command.piped = pipes || (command.words.is_empty() && command.piped);
        if command.words.is_empty() && command.stdin.is_none() && command.stdin_file.is_none() {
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
        let declares = words.first().is_some_and(|word| {
            matches!(
                word.as_str(),
                "export" | "declare" | "local" | "readonly" | "typeset"
            )
        });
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
        self.out.commands.push(command);
    }

    /// Reads a here-document's body. `at` is at the line break before it, and ends at the one
    /// after its delimiter.
    fn here_document(&mut self, delimiter: &str, strip_tabs: bool) -> String {
        let body = self.document_lines(delimiter, strip_tabs);
        // Substitutions in the body run too, whatever reads it.
        if (body.contains("$(") || body.contains('`'))
            && let Some(mut vars) = self.subshell()
        {
            Reader::new(&body, &mut vars, self.out, self.depth + 1).double_quoted(None);
        }
        body
    }

    /// The lines from the next one to `delimiter`.
    fn document_lines(&mut self, delimiter: &str, strip_tabs: bool) -> String {
        let mut body = String::new();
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
                break;
            }
            body.push_str(line);
            body.push('\n');
        }
        self.at = self.at.min(self.chars.len());
        body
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
        assert_eq!(commands("cat <<EOF\n$(claude -p x)\nEOF")[0][0], "claude");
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
