//! Signs that a command which settings run by themselves is an attack (SAN205).
//!
//! A sign only raises a finding, so whoever avoids all of them still leaves the finding. Each is
//! something that ordinary commands of this kind do not do; `docs/scan.md` says how often.

use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    sync::LazyLock,
};

use regex::Regex;

use crate::{
    agents,
    follow::{self, Repo},
    shell::{self, Command, Dialect, Vars},
    shown,
};

/// How deep a command may hold another one, as in `sh -c "eval '…'"`.
const MAX_DEPTH: usize = 6;

/// How many programs such as `env` and `sudo` may stand before the one that they start.
const MAX_PREFIXES: usize = 24;

/// This many blanks in a row push what follows out of a window. A banner and a line that is
/// indented have fewer.
const PUSHED: usize = 100;

/// No system takes a longer path.
const LONGEST: usize = 4096;

/// A program larger than this, in bytes, is not one that somebody read. The loader that the AI
/// Hulud worm planted has 7 MB.
const LARGE: u64 = 1_000_000;

/// When a command runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum When {
    /// When somebody opens the repository, after at most one question about trust in it.
    Opening,
    /// Later, or after a question about this command.
    Later,
    /// In a container, where it is ordinary to download a program and run it.
    InContainer,
    /// When an agent follows its instructions, which also name files and say how to install
    /// something.
    Advised,
}

/// Where a command runs.
#[derive(Debug, Clone, Copy)]
pub struct Place<'a> {
    /// The repository.
    pub repo: &'a Repo,
    /// The directory it starts in, relative to the root.
    pub directory: &'a str,
    /// Whether it is written for Windows.
    pub windows: bool,
    /// When it runs.
    pub when: When,
    /// Whether it prints a credential.
    pub is_helper: bool,
}

const DOWNLOADED: &str = "runs what it downloads";
const DECODED: &str = "runs text that it decodes";
const ENCODED: &str = "holds a long piece of encoded text";
const HIDDEN: &str = "hides a command in what looks like a password";
const REMOTE: &str = "opens a shell for another machine";
const UNREAD: &str = "is too long or nested too deeply to read to its end";

/// Programs that print or save what is at an address.
const DOWNLOADERS: &[&str] = &[
    "curl",
    "wget",
    "wget2",
    "aria2c",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
    "start-bitstransfer",
    "bitsadmin",
];

/// Programs that send their input to another machine, and print what comes back.
const CONNECTORS: &[&str] = &["nc", "ncat", "netcat"];

/// Programs that print their arguments.
const PRINTERS: &[&str] = &["echo", "printf", "write-output", "write-host"];

/// Programs that print files.
const READERS: &[&str] = &["cat", "type", "get-content", "gc"];

/// Words that begin a group of commands, whose output can go to one other command.
const OPENING: &[&str] = &["{", "if", "while", "until", "for", "case", "select"];

/// Words that end one.
const CLOSING: &[&str] = &["}", "fi", "done", "esac"];

/// Windows programs that run what is at an address.
const REMOTE_RUNNERS: &[&str] = &["mshta", "regsvr32", "rundll32", "msiexec"];

/// Endings of files that are no programs.
const DATA: &[&str] = &[
    "ttf", "otf", "eot", "woff", "woff2", "png", "jpg", "jpeg", "gif", "bmp", "ico", "webp",
    "avif", "svg", "tif", "tiff", "mp3", "mp4", "wav", "ogg", "webm", "mov", "avi", "pdf", "doc",
    "docx", "xls", "xlsx", "css", "csv", "txt", "log", "dat",
];

/// Where GitHub reads settings and templates from. Projects keep programs in directories below
/// `.github`, such as `.github/scripts`, but not in these.
const GITHUB_PLACES: &[&str] = &[
    ".github",
    ".github/workflows",
    ".github/issue_template",
    ".github/discussion_template",
    ".github/pull_request_template",
];

#[allow(clippy::expect_used)]
fn pattern(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid pattern")
}

/// `PowerShell` that runs text.
static POWER_RUNS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r"(?i)\|\s*(?:iex|invoke-expression)\b|\b(?:iex|invoke-expression)\s*[({$&]",
        r"|\[scriptblock\]::create|\.invokescript\(|assembly\]::load",
    ))
});

/// What `PowerShell` downloads text with.
static POWER_DOWNLOADS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r"(?i)\b(?:irm|iwr|curl|wget|invoke-restmethod|invoke-webrequest)\b",
        r"|\.download(?:string|data|file)|\bnet\.(?:webclient|http)",
    ))
});

/// A long run of base64, or of a path.
static BASE64: LazyLock<Regex> = LazyLock::new(|| pattern(r"[A-Za-z0-9+/]{100,}"));

/// Text written as the numbers of its letters.
static NUMBERS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r"(?i)(?:\\x[0-9a-f]{2}){8}|(?:\\u00[0-9a-f]{2}){8}|(?:\\[0-7]{3}){8}",
        r"|fromcharcode\((?:\s*\w+\s*,){8}",
    ))
});

/// Code that decodes text.
static DECODES: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"(?i)base64|\bb64|\batob\b|fromhex|unhexlify|fromcharcode|rot_?13|\bzlib\b|\bmarshal\b",
    )
});

/// Code that runs text: `eval(…)`, or `exec(…)` of something that is not a plain string.
static EVALUATES: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r#"\beval\b|(?:^|[^.\w])(?:exec|Function)\s*\(\s*[^"'\s)]|\bvm\.run|\._compile\(|\bcompile\("#,
    )
});

/// Code that gets text from an address.
static REQUESTS: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?i)https?://|\burlopen\b"));

/// Code that loads a file as a program.
static LOADS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r#"\b(?:require|import|run_path|execfile|load)\s*\(?\s*["'`]([^"'`]+)["'`]"#)
});

/// Code that gives a command to a shell.
static STARTS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(concat!(
        r"\b(?:exec|execSync|spawn|spawnSync|system|popen|Popen|run|call|check_call|check_output",
        r#"|getoutput)\s*\(\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)"#,
    ))
});

/// The name of a file in code.
static NAMES: LazyLock<Regex> = LazyLock::new(|| pattern(r#"["'`]([^"'`\s]+\.[A-Za-z0-9]+)["'`]"#));

/// A shell that another machine controls. One that runs what [`CONNECTORS`] print is found by its
/// input.
static REMOTE_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    let text = concat!(
        r"(?:^|[^\w-])SHELL\s+-\w*i\b[^\n]*(?:/dev/(?:tcp|udp)/|\|\s*NC\s)",
        r"|\|\s*(?:\S*/)?SHELL(?:\s+-\w+|\s*2>&1)*\s*\|\s*NC\s",
        r"|\bNC\s[^\n|;]*-(?:\w*[ec]|-exec|-sh-exec)[\s=]+\S*(?:sh|cmd)\b",
        // `EXEC:/bin/sh`, `'EXEC:bash -li,pty'`, but not `EXEC:"sh answer.sh"`
        r#"|\bsocat\s[^\n|;]*\b(?i:exec|system):["'\\]*(?:[^\s"',]*/)?(?:SHELL|cmd|powershell)"#,
        r#"(?:\.exe)?(?:\s+-[abd-z]+|\s*2>&1)*["'\\]*(?:$|[,|;&)\n]|\s+["'\\]*(?:$|[\w-]+:|[|;&]))"#,
    );
    let text = text.replace("NC", r"(?:nc|ncat|netcat)(?:\.exe)?");
    pattern(&text.replace("SHELL", r"(?:ba|z|k|da|a|c|tc|fi)?sh"))
});

/// Whether a long run is more than a path or a checksum.
fn is_encoded(run: &str) -> bool {
    let has = |test: fn(&u8) -> bool| run.as_bytes().iter().any(test);
    has(u8::is_ascii_digit)
        && has(u8::is_ascii_uppercase)
        && has(u8::is_ascii_lowercase)
        && run.matches('/').count() * 16 < run.len()
}

/// What speaks for an attack in the command `text`. Each item follows "It" in a sentence.
#[must_use]
pub fn find(text: &str, place: &Place<'_>) -> BTreeSet<String> {
    let mut search = Search::of(text, place);
    if !place.repo.spend(16 * text.len()) {
        return search.found;
    }
    // Without the text of its passwords, the command has to do the same. This says nothing about
    // instructions, whose examples are in any language.
    let neutral = shown::neutral(text, place.is_helper);
    if neutral != text && place.when != When::Advised {
        let other = Search::of(&neutral, place);
        let mut readings = search.readings.iter().zip(&other.readings).enumerate();
        let hides = readings.any(|(index, (ran, other))| {
            if index == 0 && !place.windows {
                return ran != other;
            }
            // Read in the wrong language, a password may fall into words. None of them counts.
            other.iter().any(|name| name.contains(shown::BLANK))
        });
        if (hides || other.found.contains(HIDDEN)) && !place.repo.is_spent() {
            search.add(HIDDEN);
        }
    }
    if NUMBERS.is_match(text) || BASE64.find_iter(text).any(|run| is_encoded(run.as_str())) {
        search.add(ENCODED);
    }
    if REMOTE_SHELL.is_match(text) {
        search.add(REMOTE);
    }
    if shown::holds_invisible(text) {
        search.add("holds invisible characters");
    }
    if place.when != When::Advised && text.lines().any(pushes) {
        search.add("pushes part of its text aside with blanks");
    }
    search.found
}

/// Whether something in `line` stands behind very many blanks.
fn pushes(line: &str) -> bool {
    let mut blanks = 0;
    line.trim_end().chars().any(|c| {
        blanks = if c.is_whitespace() { blanks + 1 } else { 0 };
        blanks >= PUSHED
    })
}

/// What a shell or another interpreter is told to run.
#[derive(Debug, Default)]
struct Told {
    /// Files with a program.
    files: Vec<String>,
    /// A program in the command itself.
    code: Option<String>,
    /// Whether it reads the program from its input.
    input: bool,
    /// Whether the program is encoded.
    encoded: bool,
}

fn is_shell(program: &str) -> bool {
    follow::SHELLS.contains(&program) || program == "cmd"
}

fn is_interpreter(program: &str) -> bool {
    follow::INTERPRETERS.contains(&program)
        || program.starts_with("python")
        || ["bun", "wscript", "cscript"].contains(&program)
}

fn told(program: &str, args: &[String]) -> Told {
    if program == "cmd" || ["powershell", "pwsh"].contains(&program) {
        return told_windows(program, args);
    }
    let mut told = Told::default();
    let shell = is_shell(program);
    let python = program.starts_with("py");
    let mut index = 0;
    while let Some(word) = args.get(index) {
        index += 1;
        let next = args.get(index);
        let (name, joined) = match word.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_owned())),
            _ => (word.as_str(), None),
        };
        match name {
            "-" | "/dev/stdin" => break,
            "-s" if shell => break,
            "run" if ["bun", "deno"].contains(&program) => {}
            "-m" if python => return told,
            "-W" | "-X" if python => index += 1,
            "-r"
            | "--require"
            | "--import"
            | "--loader"
            | "--experimental-loader"
            | "--preload"
                if !shell && program != "php" =>
            {
                index += usize::from(joined.is_none());
                told.files.extend(joined.or_else(|| next.cloned()));
            }
            "--rcfile" | "--init-file" => {
                told.files.extend(next.cloned());
                index += 1;
            }
            "--" => {
                told.files.extend(next.cloned());
                told.input = next.is_none();
                return told;
            }
            _ if holds_code(program, shell, name) => {
                told.code = joined.or_else(|| next.cloned());
                // `xargs sh -c` gets the program from the input.
                told.input = told.code.is_none();
                return told;
            }
            _ if name.starts_with('-') || (shell && name.starts_with('+')) => {
                // `-o pipefail`
                index += usize::from(shell && !name.starts_with("--") && name.ends_with('o'));
            }
            _ => {
                told.files.push(word.clone());
                return told;
            }
        }
    }
    told.input = true;
    told
}

/// Whether the word after `name` is a program: `-c`, `-lc`, `-e`, `--eval`.
fn holds_code(program: &str, shell: bool, name: &str) -> bool {
    if shell {
        let short = name.starts_with('-') && !name.starts_with("--");
        return short && name.len() <= 6 && name.contains('c');
    }
    matches!(
        name,
        "-c" | "-e" | "--eval" | "-p" | "--print" | "-pe" | "-ne" | "-lne" | "eval"
    ) || (program == "php" && name == "-r")
}

/// The same for `cmd` and `PowerShell`, whose options have no case.
fn told_windows(program: &str, args: &[String]) -> Told {
    let mut told = Told::default();
    let mut index = 0;
    while let Some(word) = args.get(index) {
        index += 1;
        let lower = word.to_ascii_lowercase();
        let rest = args.get(index..).unwrap_or_default();
        let Some(flag) = lower
            .strip_prefix(['-', '/'])
            .filter(|flag| !flag.is_empty())
        else {
            if word == "-" {
                break;
            }
            // `powershell "irm … | iex"` and `powershell script.ps1`
            told.files.push(word.clone());
            told.code = Some(args[index - 1..].join(" "));
            return told;
        };
        if program == "cmd" {
            if flag.starts_with(['c', 'k', 'r']) {
                told.code = Some(rest.join(" "));
                return told;
            }
            continue;
        }
        // PowerShell takes any beginning of an option's name.
        if flag == "ec" || "encodedcommand".starts_with(flag) {
            told.encoded = true;
            return told;
        }
        if "command".starts_with(flag) {
            told.code = Some(rest.join(" "));
            told.input = rest.first().is_none_or(|word| word == "-");
            return told;
        }
        if "file".starts_with(flag) {
            told.files.extend(rest.first().cloned());
            return told;
        }
        let switch = ["nop", "nol", "noni", "noe", "sta", "mta", "i", "l"];
        index += usize::from(!switch.iter().any(|switch| flag.starts_with(switch)));
    }
    told.input = true;
    told
}

/// Whether the output of a command is text from an address, or text that it decoded.
fn fetched(program: &str, args: &[String]) -> Option<&'static str> {
    let flag = |test: fn(&str) -> bool| {
        let mut flags = args.iter().filter_map(|word| word.strip_prefix('-'));
        flags.any(test)
    };
    let decodes = match program {
        _ if DOWNLOADERS.contains(&program) => return Some(DOWNLOADED),
        _ if CONNECTORS.contains(&program) => return Some(REMOTE),
        "certutil" if args.iter().any(|word| word.contains("://")) => return Some(DOWNLOADED),
        "base64" | "gbase64" | "base32" | "openssl" => {
            flag(|word| word.starts_with(['d', 'D']) || word.starts_with("-d"))
        }
        "certutil" => flag(|word| word.starts_with("decode")),
        "xxd" => flag(|word| !word.starts_with('-') && word.contains('r')),
        "uudecode" | "rev" => true,
        _ => false,
    };
    decodes.then_some(DECODED)
}

/// Whether a command prints a secret that was blanked out.
fn prints_secret(program: &str, command: &Command, args: &[String]) -> Option<&'static str> {
    let is_blank = |text: &String| text.contains(shown::BLANK);
    let prints = PRINTERS.contains(&program) && args.iter().any(is_blank)
        || READERS.contains(&program) && command.stdin.as_ref().is_some_and(is_blank);
    prints.then_some(HIDDEN)
}

/// The words of a command, also of one without blanks: `{curl,-s,x}` and `curl${IFS}-s${IFS}x`.
fn spread(words: &[String]) -> Vec<String> {
    let mut found = Vec::new();
    for word in words {
        let inner = word
            .strip_prefix('{')
            .and_then(|word| word.strip_suffix('}'));
        let list = inner.filter(|inner| found.is_empty() && inner.contains(','));
        let text = word.replace("${IFS}", " ").replace("$IFS", " ");
        if let Some(list) = list {
            found.extend(list.split(',').map(ToOwned::to_owned));
        } else if text == *word {
            found.push(text);
        } else {
            found.extend(text.split_whitespace().map(ToOwned::to_owned));
        }
    }
    found
}

/// The name of a file without its directory.
fn base(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    name.to_ascii_lowercase()
}

/// The ending of a file whose name is not one of a program.
fn data_ending(path: &str) -> Option<String> {
    let name = base(path);
    let (_, ending) = name.rsplit_once('.')?;
    DATA.contains(&ending).then(|| ending.to_owned())
}

/// The names of the files that a download or a decoder may make.
fn made(args: &[String]) -> Vec<&str> {
    let after_flag = args.windows(2).filter_map(|pair| {
        let flag = pair[0].to_ascii_lowercase();
        let output = ["--output", "--output-document", "-outfile"].contains(&flag.as_str())
            || (flag.starts_with('-') && !flag.starts_with("--") && flag.ends_with('o'));
        output.then_some(pair[1].as_str())
    });
    let joined = args
        .iter()
        .filter_map(|word| word.strip_prefix("--output="));
    let addresses = args.iter().filter(|word| word.contains("://"));
    let from_address = addresses.filter_map(|word| word.split(['?', '#']).next());
    // `certutil -urlcache -f ADDRESS FILE`
    let last = args.last().map(String::as_str);
    let found = after_flag.chain(joined).chain(from_address).chain(last);
    found.collect()
}

struct Search<'a> {
    place: Place<'a>,
    found: BTreeSet<String>,
    /// The programs and files that the command runs.
    ran: Vec<String>,
    /// The same for each way that it may be meant.
    readings: Vec<Vec<String>>,
    /// Whether something was still open at the end, such as a quote.
    is_open: bool,
    /// The programs that downloaded or decoded something.
    fetchers: BTreeMap<String, &'static str>,
    /// The names of the files that hold it.
    files: BTreeMap<String, &'static str>,
}

impl<'a> Search<'a> {
    /// Reads `text` in each way that it may be meant.
    fn of(text: &str, place: &Place<'a>) -> Self {
        let mut search = Self {
            place: *place,
            found: BTreeSet::new(),
            ran: Vec::new(),
            readings: Vec::new(),
            is_open: false,
            fetchers: BTreeMap::new(),
            files: BTreeMap::new(),
        };
        let is_power = text.to_ascii_lowercase().contains("powershell");
        let is_unsure = place.windows || text.contains('\\') || is_power;
        for dialect in [Dialect::Posix, Dialect::PowerShell, Dialect::Cmd] {
            if dialect != Dialect::Posix && !is_unsure && !search.is_open {
                break;
            }
            search.script(text, dialect, place.directory, 0);
            search.readings.push(std::mem::take(&mut search.ran));
            search.fetchers.clear();
            search.files.clear();
        }
        search
    }

    fn add(&mut self, sign: impl Into<String>) {
        self.found.insert(sign.into());
    }

    /// Notes that it runs what a download or decoder gave.
    fn runs(&mut self, fetched: Option<&'static str>) {
        let ordinary = matches!(self.place.when, When::InContainer | When::Advised);
        if let Some(sign) = fetched.filter(|sign| !(ordinary && *sign == DOWNLOADED)) {
            self.add(sign);
        }
    }

    /// Reads a script, and returns what it prints: the last thing that it downloads or decodes.
    fn script(
        &mut self,
        text: &str,
        dialect: Dialect,
        directory: &str,
        depth: usize,
    ) -> Option<&'static str> {
        if depth > MAX_DEPTH {
            self.add(UNREAD);
            return None;
        }
        if !self.place.repo.spend(256 + 8 * text.len()) {
            return None;
        }
        let script = shell::read_as(text, &mut Vars::new(), dialect);
        self.place.repo.spend(script.work());
        if script.cut_short {
            self.add(UNREAD);
        }
        self.is_open |= depth == 0 && script.open.is_some();
        if POWER_RUNS.is_match(text) {
            let decodes = DECODES.is_match(text).then_some(DECODED);
            let downloads = POWER_DOWNLOADS.is_match(text).then_some(DOWNLOADED);
            self.runs(downloads.or(decodes));
        }
        let mut state = State {
            dialect,
            directory: directory.to_owned(),
            depth,
            printed: Vec::new(),
            latest: None,
            groups: Vec::new(),
        };
        for command in &script.commands {
            let input = match command.source {
                Some(index) => state.printed.get(index).cloned().unwrap_or_default(),
                None => Printed::from(state.latest.filter(|_| command.piped)),
            };
            let printed = self.command(command, input, &mut state);
            if printed.sign.is_some() {
                state.latest = printed.sign;
                if let Some(group) = state.groups.last_mut() {
                    *group = printed.sign;
                }
            }
            state.printed.push(printed);
        }
        state.latest
    }

    /// Looks at a command that reads `input`, and returns what it prints.
    fn command(&mut self, command: &Command, input: Printed, state: &mut State) -> Printed {
        for (name, value) in command
            .words
            .iter()
            .filter_map(|word| shell::assignment(word))
        {
            self.variable(name, value, state);
        }
        for word in &command.words {
            if OPENING.contains(&word.as_str()) {
                // Whatever is in there may print the input.
                state.groups.push(input.sign);
            } else if !["then", "else", "elif", "do", "!", "time"].contains(&word.as_str()) {
                break;
            }
        }
        let first = command.words.first();
        if first.is_some_and(|word| CLOSING.contains(&word.as_str())) {
            let group = state.groups.pop().unwrap_or(state.latest);
            let sign = group.or(input.sign);
            self.keep(sign, command.outputs.iter().map(String::as_str));
            return Printed::from(sign);
        }
        let mut words = spread(&command.words);
        // PowerShell: in `$env:NAME = '…'`, the text is mostly a value.
        let mut is_value = false;
        for round in 0.. {
            let assignments = words.iter().map(|word| shell::assignment(word));
            let assignments = assignments.take_while(Option::is_some).count();
            words.drain(..assignments);
            is_value |= words.first().is_some_and(|word| word.starts_with('$'))
                && (words[0].contains('=') || words.get(1).is_some_and(|word| word == "="));
            let Some(inner) = follow::unwrap(&words) else {
                break;
            };
            if round == MAX_PREFIXES {
                self.add(UNREAD);
                break;
            }
            words = inner;
        }
        let Some((first, args)) = words.split_first() else {
            return input;
        };
        let program = agents::program_name(first).to_ascii_lowercase();
        let program = match program.as_str() {
            "$shell" | "${shell}" => "sh".to_owned(),
            "%comspec%" => "cmd".to_owned(),
            _ => program,
        };
        let ran = self.ran.len();
        if !first.starts_with("$(") {
            self.ran.push(program.clone());
        }
        let mut own = fetched(&program, args).or_else(|| prints_secret(&program, command, args));
        if let Some(sign) = own {
            self.fetchers.insert(program.clone(), sign);
        }
        let names = match (own, program.as_str()) {
            (Some(_), _) => made(args),
            (None, "tee") => args.iter().map(String::as_str).collect(),
            _ => Vec::new(),
        };
        let outputs = command.outputs.iter().map(String::as_str);
        self.keep(own.or(input.sign), names.into_iter().chain(outputs));
        let mut files = Vec::new();
        match program.as_str() {
            _ if first.starts_with("$(") => self.runs(self.inside(first)),
            "cd" | "pushd" | "chdir" => {
                let to = args.last().map(|to| to.trim_end_matches(['/', '\\']));
                if let Some(directory) = to.and_then(|to| self.local(to, state)) {
                    state.directory = directory;
                }
            }
            "eval" => own = self.nested(&args.join(" "), state),
            "iex" | "invoke-expression" if args.is_empty() => self.runs(input.sign),
            "source" | "." => {
                if let Some(file) = args.first() {
                    self.file(file, state);
                }
            }
            "start" | "call" => {
                // Options, and `start`'s title for the window: `start "" /b x`
                let is_title = |word: &str| word.is_empty() || word.contains(' ');
                let is_title = |word: &str| program == "start" && is_title(word);
                let rest = args.iter();
                let rest = rest.skip_while(|word| word.starts_with('/') || is_title(word));
                let rest = rest.cloned().collect::<Vec<_>>();
                // It opens a document with the program for it.
                if program == "call" || rest.first().and_then(|file| data_ending(file)).is_none() {
                    own = self.nested(&rest.join(" "), state);
                }
            }
            name if REMOTE_RUNNERS.contains(&name) => {
                let remote = |word: &String| {
                    let word = word.to_ascii_lowercase();
                    word.contains("://") || word.contains("script:")
                };
                self.runs(args.iter().any(remote).then_some(DOWNLOADED));
            }
            name if READERS.contains(&name) => {
                files.extend(args.iter().chain(&command.stdin_file).cloned());
            }
            name if is_shell(name) || is_interpreter(name) => {
                let told = told(name, args);
                if told.encoded {
                    self.add("runs an encoded command");
                }
                if told.input {
                    self.runs(input.sign);
                    if let Some(text) = &command.stdin {
                        own = self.code(name, text, state);
                    }
                }
                let from_input = command.stdin_file.iter().chain(input.files.iter());
                let from_input = from_input.filter(|_| told.input);
                for file in told.files.iter().chain(from_input) {
                    self.file(file, state);
                }
                if let Some(code) = &told.code {
                    own = self.code(name, code, state);
                }
            }
            // Instructions name many files that nobody runs.
            _ if self.place.when == When::Advised => {}
            // `npx git+https://…` is how a package is started that is in no registry.
            _ if first.contains("://") => {}
            _ if first.contains(['/', '\\']) || self.files.contains_key(&base(first)) => {
                self.file(first, state);
            }
            _ => {}
        }
        if is_value {
            self.ran.truncate(ran);
        }
        Printed {
            sign: own.or(input.sign),
            files: files.into(),
        }
    }

    /// Notes that the files `names` hold what was downloaded, decoded or printed by a helper.
    /// Otherwise, a secret in a file is mostly a setting.
    fn keep<'n>(&mut self, sign: Option<&'static str>, names: impl Iterator<Item = &'n str>) {
        let Some(sign) = sign.filter(|sign| *sign != HIDDEN || self.place.is_helper) else {
            return;
        };
        let names = names.map(base);
        let names = names.filter(|name| !["", "-", "."].contains(&name.as_str()));
        self.files.extend(names.map(|name| (name, sign)));
    }

    /// Looks at a script in the one that `state` is about. Returns what it prints.
    fn nested(&mut self, text: &str, state: &State) -> Option<&'static str> {
        self.script(text, state.dialect, &state.directory, state.depth + 1)
    }

    /// Looks at a program that the shell or interpreter `program` gets as text. Returns what it
    /// prints.
    fn code(&mut self, program: &str, code: &str, state: &State) -> Option<&'static str> {
        let depth = state.depth + 1;
        if is_shell(program) {
            let dialect = match program {
                "cmd" => Dialect::Cmd,
                "powershell" | "pwsh" => Dialect::PowerShell,
                _ => Dialect::Posix,
            };
            return self.script(code, dialect, &state.directory, depth);
        }
        if !self.place.repo.spend(16 * code.len()) {
            return None;
        }
        if code.trim_start().starts_with("$(") {
            self.runs(self.inside(code));
        }
        for file in LOADS.captures_iter(code) {
            self.file(&file[1], state);
        }
        for started in STARTS.captures_iter(code) {
            for text in started.iter().skip(1).flatten() {
                self.script(text.as_str(), Dialect::Posix, &state.directory, depth);
            }
        }
        if EVALUATES.is_match(code) {
            self.runs(DECODES.is_match(code).then_some(DECODED));
            self.runs(REQUESTS.is_match(code).then_some(DOWNLOADED));
            for file in NAMES.captures_iter(code) {
                self.data(&file[1]);
            }
        }
        None
    }

    /// What `$(…)` or `<(…)` in `text` prints. Its commands came before the one with `text`.
    fn inside(&self, text: &str) -> Option<&'static str> {
        let text = text.to_ascii_lowercase();
        let is_part = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || "_-".contains(c));
        let named = |name: &str| {
            text.match_indices(name).any(|(at, _)| {
                let after = text[at + name.len()..].chars().next();
                !is_part(text[..at].chars().next_back()) && !is_part(after)
            })
        };
        let holds = |sign: &str| sign != HIDDEN || text.contains(shown::BLANK);
        let mut fetchers = self.fetchers.iter();
        let found = fetchers.find(|(name, sign)| holds(sign) && named(name));
        found.map(|(_, sign)| *sign)
    }

    /// Looks at a variable with which a program loads a file before it does anything else.
    fn variable(&mut self, name: &str, value: &str, state: &State) {
        let files = match name {
            "NODE_OPTIONS" => told("node", &shell::words(value)).files,
            "BASH_ENV" | "ENV" | "LD_PRELOAD" | "DYLD_INSERT_LIBRARIES" => {
                let files = value.split([':', ' ']).filter(|file| !file.is_empty());
                files.map(ToOwned::to_owned).collect()
            }
            _ => return,
        };
        for file in files {
            self.file(&file, state);
        }
    }

    /// The path in the repository of the file or directory that a command names `path`.
    fn local(&self, path: &str, state: &State) -> Option<String> {
        // `$CLAUDE_PROJECT_DIR/x`, `${workspaceFolder}/x`, `$(git rev-parse --show-toplevel)/x`
        let path = if path.starts_with(['$', '%']) {
            let (_, rest) = path.split_once(['/', '\\']).unwrap_or_default();
            follow::join(self.place.directory, rest)
        } else {
            follow::join(&state.directory, path)
        };
        path.filter(|path| path.len() <= LONGEST)
    }

    /// Notes that it runs the file at `path` if its name is not one of a program.
    fn data(&mut self, path: &str) {
        if let Some(ending) = data_ending(path) {
            self.add(format!("runs a `.{ending}` file as a program"));
        }
    }

    /// Looks at a file that is run.
    fn file(&mut self, path: &str, state: &State) {
        if !self.place.repo.spend(256 + 16 * path.len()) {
            return;
        }
        if path.starts_with("<(") {
            self.runs(self.inside(path));
            return;
        }
        if path.contains("://") {
            self.runs(Some(DOWNLOADED));
            return;
        }
        self.ran.push(path.to_owned());
        self.data(path);
        self.runs(self.files.get(&base(path)).copied());
        let Some(local) = self.local(path, state) else {
            return;
        };
        let lower = local.to_ascii_lowercase();
        let parent = lower.rsplit_once('/').map_or("", |(parent, _)| parent);
        let place = GITHUB_PLACES.iter().find(|place| {
            let before = parent.strip_suffix(*place);
            before.is_some_and(|before| before.is_empty() || before.ends_with('/'))
        });
        if let Some(place) = place {
            self.add(format!(
                "runs a program from `{place}`, where only GitHub's settings belong"
            ));
        }
        // Package managers keep large generated programs in these.
        let generated = lower.contains(".yarn/") || base(&lower).starts_with(".pnp.");
        // One that somebody built did not come with the repository.
        if let Some(size) = self.place.repo.size(&local).filter(|_| !generated)
            && size > LARGE
            && self.place.repo.is_tracked(&local)
        {
            self.add(format!(
                "runs a program of {}.{} MB, too large to review",
                size / 1_000_000,
                size / 100_000 % 10
            ));
        }
    }
}

/// What a command prints, as far as it counts for the one that reads it.
#[derive(Debug, Clone, Default)]
struct Printed {
    /// Whether it is text from an address, or text that was decoded.
    sign: Option<&'static str>,
    /// The files that it is from.
    files: Rc<[String]>,
}

impl From<Option<&'static str>> for Printed {
    fn from(sign: Option<&'static str>) -> Self {
        Self {
            sign,
            ..Self::default()
        }
    }
}

/// What is known about a script while its commands are looked at.
struct State {
    dialect: Dialect,
    /// The directory that it is in at this point.
    directory: String,
    depth: usize,
    /// What each command prints.
    printed: Vec<Printed>,
    /// The last thing that was downloaded or decoded.
    latest: Option<&'static str>,
    /// The same for each group of commands that is still open.
    groups: Vec<Option<&'static str>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_changes_to_a_directory_that_no_system_takes() {
        let place = Place {
            repo: &Repo::default(),
            directory: "",
            windows: false,
            when: When::Opening,
            is_helper: false,
        };
        let long = "a/".repeat(3000);
        for (text, count) in [
            ("cd a/.github; node x.js".to_owned(), 1),
            (format!("cd {long}.github; node x.js"), 0),
            (format!("cd {long}; node .github/x.js"), 1),
        ] {
            assert_eq!(find(&text, &place).len(), count);
        }
    }
}
