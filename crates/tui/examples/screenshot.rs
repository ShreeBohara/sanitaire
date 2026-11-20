//! Renders the demo state the way `sanitaire tui` shows it.
//!
//! ```bash
//! cargo run -p sanitaire-tui --example screenshot -- docs/assets/tui.svg   # the documentation's image
//! cargo run -p sanitaire-tui --example screenshot -- --text [KEYS]         # a frame as plain text
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use ratatui::{
    Terminal,
    backend::TestBackend,
    crossterm::event::{KeyCode, KeyEvent},
};
use sanitaire_tui::{App, Theme, demo, view};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = tempfile::tempdir().unwrap();
    let demo = demo::build(root.path()).unwrap();
    let mut app = App::new(demo.env.clone(), None);
    app.refresh_at(demo.now_ms);
    if args.first().map(String::as_str) == Some("--text") {
        // Keys to press first: `>` is Enter, `<` is Esc, anything else that character.
        for key in args.get(1).map(String::as_str).unwrap_or_default().chars() {
            let code = match key {
                '>' => KeyCode::Enter,
                '<' => KeyCode::Esc,
                other => KeyCode::Char(other),
            };
            app.handle(KeyEvent::from(code));
        }
        let Ok(mut terminal) = Terminal::new(TestBackend::new(120, 36));
        let Ok(_) = terminal.draw(|frame| view::draw(frame, &app, Theme::truecolor()));
        let buffer = terminal.backend().buffer();
        for y in 0..buffer.area.height {
            let line: String = (0..buffer.area.width)
                .map(|x| buffer[(x, y)].symbol().to_owned())
                .collect();
            println!("{}", line.trim_end());
        }
        return;
    }
    let path = args
        .first()
        .expect("usage: screenshot FILE.svg | --text [KEYS]");
    std::fs::write(path, sanitaire_tui::snapshot(&app, 120, 36)).unwrap();
    println!("wrote {path}");
}
