//! The TUI's state and what each key does.

use std::time::{SystemTime, UNIX_EPOCH};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use sanitaire_guard::{Env, ops, session::Approval};

use crate::data::{Detail, SessionView, Sessions, short};
use crate::theme::compromised;

/// The views of the selected session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    /// Agents, why they are exposed, and what waits for you.
    Overview,
    /// Calls the guard held, denied or sent to you, and what people did.
    Stopped,
    /// The evidence log.
    Timeline,
    /// Files exposed sessions wrote, and credentials to rotate.
    Files,
}

impl Tab {
    /// Every tab, in order.
    pub const ALL: [Self; 4] = [Self::Overview, Self::Stopped, Self::Timeline, Self::Files];

    /// The tab's title.
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Stopped => "Stopped",
            Self::Timeline => "Timeline",
            Self::Files => "Files",
        }
    }

    fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|tab| *tab == self)
            .unwrap_or_default()
    }
}

/// Where the arrow keys move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    /// The session list.
    Sessions,
    /// The selected session's approval requests.
    Waiting,
}

/// A dialog over everything else.
#[derive(Debug, Clone, PartialEq)]
pub enum Dialog {
    /// Approve one held action: type the number shown to confirm.
    Approve {
        /// The session.
        key: String,
        /// The request.
        approval: Box<Approval>,
        /// The number to type.
        challenge: String,
        /// What was typed so far.
        typed: String,
    },
    /// Release a session after review: type the number shown to confirm.
    Release {
        /// The session.
        key: String,
        /// The number to type.
        challenge: String,
        /// What was typed so far.
        typed: String,
    },
    /// The result of checking a session's evidence log in full.
    Verified {
        /// The session.
        key: String,
        /// How many entries the log has.
        entries: usize,
        /// Whether a signed checkpoint covered it.
        checkpointed: bool,
        /// What is wrong, if anything.
        problems: Vec<String>,
    },
    /// The keys.
    Help,
}

/// A line in the footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The text.
    pub text: String,
    /// Whether it reports a failure.
    pub failure: bool,
}

/// The TUI.
#[derive(Debug)]
pub struct App {
    /// The guard's state directory and home.
    pub env: Env,
    /// Every session.
    pub sessions: Sessions,
    /// The selected session's details.
    pub detail: Option<Detail>,
    selected: Option<String>,
    /// The selected session's view.
    pub tab: Tab,
    /// Where the arrow keys move.
    pub focus: Focus,
    /// The highlighted approval request, when the focus is on them.
    pub waiting_index: usize,
    /// The open dialog.
    pub dialog: Option<Dialog>,
    /// The footer's message.
    pub message: Option<Message>,
    /// Why approving and releasing are off, if they are.
    pub read_only: Option<String>,
    /// Now, in milliseconds since the Unix epoch.
    pub now_ms: u64,
    /// Set when the user quits.
    pub quit: bool,
}

impl App {
    /// A TUI over `env`'s state directory. `read_only` says why approving and releasing are off,
    /// if they are.
    #[must_use]
    pub fn new(env: Env, read_only: Option<String>) -> Self {
        let mut app = Self {
            env,
            sessions: Sessions::default(),
            detail: None,
            selected: None,
            tab: Tab::Overview,
            focus: Focus::Sessions,
            waiting_index: 0,
            dialog: None,
            message: None,
            read_only,
            now_ms: 0,
            quit: false,
        };
        app.refresh();
        app
    }

    /// Rereads what changed.
    pub fn refresh(&mut self) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
        self.refresh_at(now_ms);
    }

    /// Rereads what changed, as of `now_ms`.
    pub fn refresh_at(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
        self.env.now_ms = now_ms;
        self.sessions = Sessions::load(&self.env, &self.sessions);
        let known = self
            .selected
            .as_ref()
            .is_some_and(|key| self.sessions.list.iter().any(|view| &view.key == key));
        if !known {
            self.selected = self.sessions.list.first().map(|view| view.key.clone());
        }
        let previous = self.detail.take();
        self.detail = self
            .selected_view()
            .map(|view| Detail::load(&self.env, view, previous));
        let waiting = self
            .selected_view()
            .map_or(0, |view| view.waiting(self.now_ms).len());
        if waiting == 0 {
            self.focus = Focus::Sessions;
        }
        self.waiting_index = self.waiting_index.min(waiting.saturating_sub(1));
    }

    /// The selected session.
    #[must_use]
    pub fn selected_view(&self) -> Option<&SessionView> {
        let key = self.selected.as_ref()?;
        self.sessions.list.iter().find(|view| &view.key == key)
    }

    /// The selected session's position in the list.
    #[must_use]
    pub fn selected_index(&self) -> Option<usize> {
        let key = self.selected.as_ref()?;
        self.sessions.list.iter().position(|view| &view.key == key)
    }

    /// Handles one key press.
    pub fn handle(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.dialog.is_some() {
            self.handle_dialog(key);
            return;
        }
        self.message = None;
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Up | KeyCode::Char('k') => self.step(-1),
            KeyCode::Down | KeyCode::Char('j') => self.step(1),
            KeyCode::Home | KeyCode::Char('g') => self.select_at(0),
            KeyCode::End | KeyCode::Char('G') => self.select_at(usize::MAX),
            KeyCode::Tab => self.tab = Tab::ALL[(self.tab.index() + 1) % Tab::ALL.len()],
            KeyCode::BackTab => {
                self.tab = Tab::ALL[(self.tab.index() + Tab::ALL.len() - 1) % Tab::ALL.len()]
            }
            KeyCode::Char(digit @ '1'..='4') => self.tab = Tab::ALL[digit as usize - '1' as usize],
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => self.focus_waiting(),
            KeyCode::Left | KeyCode::Esc | KeyCode::Char('h') => self.focus = Focus::Sessions,
            KeyCode::Char('a') => self.ask_approve(),
            KeyCode::Char('r') => self.ask_release(),
            KeyCode::Char('v') => self.verify(),
            KeyCode::Char('?') => self.dialog = Some(Dialog::Help),
            _ => {}
        }
    }

    fn step(&mut self, delta: isize) {
        if self.focus == Focus::Waiting {
            let count = self
                .selected_view()
                .map_or(0, |view| view.waiting(self.now_ms).len());
            self.waiting_index = self
                .waiting_index
                .saturating_add_signed(delta)
                .min(count.saturating_sub(1));
            return;
        }
        let Some(index) = self.selected_index() else {
            return;
        };
        self.select_at(index.saturating_add_signed(delta));
    }

    fn select_at(&mut self, index: usize) {
        if self.sessions.list.is_empty() {
            return;
        }
        let index = index.min(self.sessions.list.len() - 1);
        let key = self.sessions.list[index].key.clone();
        if self.selected.as_ref() != Some(&key) {
            self.selected = Some(key);
            self.waiting_index = 0;
            self.focus = Focus::Sessions;
            self.detail = self
                .selected_view()
                .map(|view| Detail::load(&self.env, view, None));
        }
    }

    fn focus_waiting(&mut self) {
        let waiting = self
            .selected_view()
            .map_or(0, |view| view.waiting(self.now_ms).len());
        if waiting > 0 {
            self.tab = Tab::Overview;
            self.focus = Focus::Waiting;
        }
    }

    fn say(&mut self, text: impl Into<String>, failure: bool) {
        self.message = Some(Message {
            text: text.into(),
            failure,
        });
    }

    fn ask_approve(&mut self) {
        if let Some(why) = &self.read_only {
            let text = format!("approving is off: {why}");
            self.say(text, true);
            return;
        }
        let Some(view) = self.selected_view() else {
            return;
        };
        let key = view.key.clone();
        let waiting: Vec<Approval> = view.waiting(self.now_ms).into_iter().cloned().collect();
        let chosen = match (self.focus, waiting.len()) {
            (_, 0) => None,
            (Focus::Waiting, _) => waiting.get(self.waiting_index).cloned(),
            (Focus::Sessions, 1) => waiting.first().cloned(),
            (Focus::Sessions, _) => {
                self.focus_waiting();
                self.say("choose a request with ↑↓, then press a", false);
                return;
            }
        };
        let Some(approval) = chosen else {
            self.say("nothing in this session is waiting for approval", false);
            return;
        };
        self.dialog = Some(Dialog::Approve {
            key,
            approval: Box::new(approval),
            challenge: challenge(),
            typed: String::new(),
        });
    }

    fn ask_release(&mut self) {
        if let Some(why) = &self.read_only {
            let text = format!("releasing is off: {why}");
            self.say(text, true);
            return;
        }
        let Some((key, releasable)) = self.selected_view().map(|view| {
            let releasable = view
                .state
                .agents
                .values()
                .any(|agent| compromised(agent.compartment));
            (view.key.clone(), releasable)
        }) else {
            return;
        };
        if !releasable {
            self.say(
                "nothing to release: no agent in this session is exposed, infected or quarantined",
                false,
            );
            return;
        }
        self.dialog = Some(Dialog::Release {
            key,
            challenge: challenge(),
            typed: String::new(),
        });
    }

    fn verify(&mut self) {
        let Some(key) = self.selected_view().map(|view| view.key.clone()) else {
            return;
        };
        match ops::report(&self.env, &key) {
            Ok(report) => {
                self.dialog = Some(Dialog::Verified {
                    key,
                    entries: report.log_entries,
                    checkpointed: report.checkpointed,
                    problems: report.problems,
                });
            }
            Err(error) => self.say(format!("could not check the session: {error}"), true),
        }
    }

    fn handle_dialog(&mut self, key: KeyEvent) {
        enum Next {
            Stay,
            Cancel,
            Confirm,
            Close,
        }
        let next = match self.dialog.as_mut() {
            Some(Dialog::Approve { typed, .. } | Dialog::Release { typed, .. }) => match key.code {
                KeyCode::Esc => Next::Cancel,
                KeyCode::Backspace => {
                    typed.pop();
                    Next::Stay
                }
                KeyCode::Char(digit) if digit.is_ascii_digit() && typed.len() < 4 => {
                    typed.push(digit);
                    Next::Stay
                }
                KeyCode::Enter => Next::Confirm,
                _ => Next::Stay,
            },
            Some(Dialog::Verified { .. } | Dialog::Help) => {
                if matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q' | '?')
                ) {
                    Next::Close
                } else {
                    Next::Stay
                }
            }
            None => Next::Stay,
        };
        match next {
            Next::Stay => {}
            Next::Cancel => {
                self.dialog = None;
                self.say("cancelled; nothing changed", false);
            }
            Next::Confirm => self.confirm(),
            Next::Close => self.dialog = None,
        }
    }

    fn confirm(&mut self) {
        let Some(dialog) = self.dialog.take() else {
            return;
        };
        match dialog {
            Dialog::Approve {
                approval,
                challenge,
                typed,
                ..
            } => {
                if typed != challenge {
                    self.say("the number did not match; nothing was approved", true);
                    return;
                }
                match ops::approve_via(&self.env, &approval.code, "tui") {
                    Ok(_) => self.say(
                        format!(
                            "approved {} once; the agent can retry that exact call now",
                            approval.code
                        ),
                        false,
                    ),
                    Err(error) => self.say(format!("not approved: {error}"), true),
                }
            }
            Dialog::Release {
                key,
                challenge,
                typed,
            } => {
                if typed != challenge {
                    self.say("the number did not match; nothing was released", true);
                    return;
                }
                match ops::release(&self.env, &key) {
                    Ok(released) => self.say(
                        format!(
                            "released {} in session {}; /clear in Claude Code also discards what it read",
                            plural(released.len(), "agent"),
                            short(&key)
                        ),
                        false,
                    ),
                    Err(error) => self.say(format!("not released: {error}"), true),
                }
            }
            other => self.dialog = Some(other),
        }
        self.refresh();
    }
}

/// Four random digits for a person to type: piped keystrokes cannot know them.
fn challenge() -> String {
    let mut bytes = [0u8; 4];
    if getrandom::getrandom(&mut bytes).is_err() {
        // Without randomness, fall back to the clock; the dialog still needs a person to read it.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        bytes = nanos.to_le_bytes();
    }
    format!("{:04}", u32::from_le_bytes(bytes) % 10_000)
}

/// `1 agent`, `2 agents`.
#[must_use]
pub fn plural(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}
