//! Whether a person, rather than an agent, is at this terminal: what `sanitaire guard approve` and
//! `sanitaire tui` check before they approve or release anything.
//!
//! An agent's tools run with `CLAUDECODE` set and without a terminal, and the hook denies agent
//! commands that run these programs by name. But an agent can clear the variable, borrow a
//! terminal (a pseudo-terminal from `script` or `expect`, or the Claude app's terminal panel, which
//! agents can type into) and rename the binary. None of that changes which programs started the
//! process, so the last check walks up the parent processes: if Claude Code or the Claude app is
//! among them, an agent could be the one at this terminal. A process that detaches from its
//! parents, or a terminal multiplexer the agent can drive, can still get past it; the sandbox,
//! which keeps agents from writing the guard's state, is the boundary (see docs/guard.md).

use std::io::IsTerminal;

/// Why a person may not be the one at this terminal, if they may not.
#[must_use]
pub fn absent_reason() -> Option<String> {
    if std::env::var_os("CLAUDECODE").is_some() {
        return Some("CLAUDECODE is set, so this runs inside a Claude Code session".to_owned());
    }
    if !std::io::stdin().is_terminal() {
        return Some("standard input is not a terminal".to_owned());
    }
    claude_ancestor(std::process::id(), process)
}

/// Walks up from `pid` with `lookup`, which gives a process's parent and command line, and says
/// which Claude program started it, if one did. Fails closed when not even `pid` can be read.
fn claude_ancestor(mut pid: u32, lookup: impl Fn(u32) -> Option<(u32, String)>) -> Option<String> {
    for depth in 0..64 {
        let Some((parent, command)) = lookup(pid) else {
            return (depth == 0)
                .then(|| "could not tell which programs started this terminal".to_owned());
        };
        if let Some(name) = claude(&command) {
            return Some(format!(
                "{name} started this terminal, and agents can type into it"
            ));
        }
        if parent <= 1 || parent == pid {
            return None;
        }
        pid = parent;
    }
    None
}

/// The Claude program a command line runs, if it is one: the Claude app, or Claude Code, whether
/// a native binary or `node …/claude`.
fn claude(command: &str) -> Option<&'static str> {
    let mut found = None;
    for token in command.split_whitespace().take(2) {
        for part in token.split('/') {
            let part = part.to_ascii_lowercase();
            if part == "claude.app" {
                return Some("the Claude app");
            }
            if part == "claude" || part.starts_with("claude-code") || part == "@anthropic-ai" {
                found = Some("Claude Code");
            }
        }
    }
    found
}

#[cfg(target_os = "linux")]
fn process(pid: u32) -> Option<(u32, String)> {
    // `pid (comm) state ppid …`, where comm may hold spaces and parentheses.
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let parent = stat
        .rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let command = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let command = String::from_utf8_lossy(&command).replace('\0', " ");
    Some((parent, command.trim().to_owned()))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process(pid: u32) -> Option<(u32, String)> {
    let output = std::process::Command::new("ps")
        .args(["-o", "ppid=", "-o", "command=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().next()?.trim_start();
    let (parent, command) = line.split_once(char::is_whitespace)?;
    Some((parent.parse().ok()?, command.trim().to_owned()))
}

// No portable way to read another process's command line without unsafe code: on Windows only
// `CLAUDECODE` and the terminal are checked.
#[cfg(not(unix))]
fn process(_pid: u32) -> Option<(u32, String)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table<'a>(rows: &'a [(u32, u32, &'a str)]) -> impl Fn(u32) -> Option<(u32, String)> + 'a {
        move |pid| {
            rows.iter()
                .find(|(id, _, _)| *id == pid)
                .map(|(_, parent, command)| (*parent, (*command).to_owned()))
        }
    }

    #[test]
    fn a_terminal_the_claude_app_or_claude_code_started_is_not_a_persons() {
        // The Claude app's terminal panel.
        let panel = [
            (40, 30, "sanitaire guard approve 1a2b-3c4d"),
            (30, 20, "-zsh"),
            (
                20,
                1,
                "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper",
            ),
        ];
        assert_eq!(
            claude_ancestor(40, table(&panel)).as_deref(),
            Some("the Claude app started this terminal, and agents can type into it")
        );
        // A renamed copy in a pseudo-terminal, with the environment cleared, under the Bash tool.
        let borrowed = [
            (90, 80, "/tmp/x tui"),
            (80, 70, "script -q /dev/null /tmp/x tui"),
            (70, 60, "/bin/zsh -c env -i script -q /dev/null /tmp/x tui"),
            (
                60,
                1,
                "node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            ),
        ];
        assert!(
            claude_ancestor(90, table(&borrowed))
                .unwrap()
                .starts_with("Claude Code")
        );
        let native = [
            (5, 4, "sanitaire tui"),
            (4, 3, "bash"),
            (3, 1, "/home/dev/.local/share/claude/versions/2.1.283"),
        ];
        assert!(claude_ancestor(5, table(&native)).is_some());
    }

    #[test]
    fn a_terminal_a_person_opened_is() {
        let terminal = [
            (12, 11, "sanitaire guard approve 1a2b-3c4d"),
            (11, 10, "-zsh"),
            (
                10,
                1,
                "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            ),
        ];
        assert_eq!(claude_ancestor(12, table(&terminal)), None);
        // A script under a directory called `.claude` is not Claude.
        let hook = [
            (7, 6, "sanitaire tui"),
            (6, 1, "/home/dev/.claude/scripts/notify.sh"),
        ];
        assert_eq!(claude_ancestor(7, table(&hook)), None);
    }

    #[test]
    fn not_being_able_to_look_fails_closed() {
        assert!(claude_ancestor(1234, |_| None).is_some());
        // An ancestor that cannot be read, past the first, ends the walk.
        let partial = [(5, 4, "sanitaire tui"), (4, 3, "zsh")];
        assert_eq!(claude_ancestor(5, table(&partial)), None);
    }

    #[test]
    fn this_process_can_be_looked_up() {
        #[cfg(unix)]
        assert!(process(std::process::id()).is_some_and(|(parent, _)| parent > 0));
    }
}
