//! `sanitaire tui`: watch the guard's sessions live in a terminal.
//!
//! The left column lists sessions, most recently active first, each marked with its worst agent's
//! compartment. The right side shows the selected session in four views: its agents and why each
//! is exposed, with the actions waiting for a person; everything the guard stopped; the evidence
//! log; and the files and credentials exposure touched.
//!
//! Approving and releasing ask for a number shown only on screen, so keystrokes piped in blindly
//! cannot do either, and both are off inside a Claude Code session. The hook also denies agent
//! commands that open the TUI, as it denies `sanitaire guard approve`.

pub mod app;
pub mod data;
pub mod demo;
pub mod svg;
pub mod theme;
pub mod view;

use std::io::IsTerminal;
use std::time::{Duration, Instant};

use ratatui::{
    Terminal,
    backend::TestBackend,
    crossterm::event::{self, Event, KeyEventKind},
};
use sanitaire_guard::Env;

pub use app::App;
pub use theme::Theme;

/// How often the TUI rereads the state directory.
pub const REFRESH: Duration = Duration::from_secs(1);

/// Why approving and releasing should be off in this process, if they should: whatever runs in a
/// terminal Claude Code or the Claude app started could be an agent's
/// ([`sanitaire_guard::person`]).
#[must_use]
pub fn read_only_reason() -> Option<String> {
    sanitaire_guard::person::absent_reason()
}

/// Runs the TUI until the user quits.
///
/// # Errors
/// Fails if standard input or output is not a terminal, or the terminal cannot be drawn on.
pub fn run(env: Env) -> Result<(), String> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(
            "sanitaire tui needs a terminal; scripts can use `sanitaire guard status --json`"
                .to_owned(),
        );
    }
    let mut app = App::new(env, read_only_reason());
    let theme = Theme::detect();
    let mut terminal = ratatui::try_init().map_err(|error| error.to_string())?;
    let result = event_loop(&mut terminal, &mut app, theme);
    ratatui::restore();
    result
}

fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    app: &mut App,
    theme: Theme,
) -> Result<(), String> {
    let mut refreshed = Instant::now();
    loop {
        terminal
            .draw(|frame| view::draw(frame, app, theme))
            .map_err(|error| error.to_string())?;
        if event::poll(REFRESH.saturating_sub(refreshed.elapsed()))
            .map_err(|error| error.to_string())?
            && let Event::Key(key) = event::read().map_err(|error| error.to_string())?
            && key.kind == KeyEventKind::Press
        {
            app.handle(key);
        }
        if app.quit {
            return Ok(());
        }
        if refreshed.elapsed() >= REFRESH {
            app.refresh();
            refreshed = Instant::now();
        }
    }
}

/// One frame of `app` as an SVG image, `width` columns by `height` rows.
#[must_use]
pub fn snapshot(app: &App, width: u16, height: u16) -> String {
    // Drawing into memory cannot fail.
    let Ok(mut terminal) = Terminal::new(TestBackend::new(width, height));
    let Ok(_) = terminal.draw(|frame| view::draw(frame, app, Theme::truecolor()));
    svg::to_svg(terminal.backend().buffer())
}
