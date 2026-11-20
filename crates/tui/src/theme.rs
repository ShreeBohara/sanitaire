//! Colors and glyphs: the Observatory's design language in a terminal. Every compartment has a
//! glyph and a word as well as a color, so color is never the only signal.

use ratatui::style::Color;
use sanitaire_schema::Seiqr;

/// The palette: 24-bit color where the terminal says it has it (`COLORTERM`), otherwise the
/// nearest of the 256 standard colors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    truecolor: bool,
}

impl Theme {
    /// The palette the terminal supports.
    #[must_use]
    pub fn detect() -> Self {
        let truecolor = std::env::var("COLORTERM")
            .is_ok_and(|value| matches!(value.as_str(), "truecolor" | "24bit"));
        Self { truecolor }
    }

    /// The 24-bit palette, for images.
    #[must_use]
    pub fn truecolor() -> Self {
        Self { truecolor: true }
    }

    fn pick(self, (red, green, blue): (u8, u8, u8), indexed: u8) -> Color {
        if self.truecolor {
            Color::Rgb(red, green, blue)
        } else {
            Color::Indexed(indexed)
        }
    }

    /// A compartment's color: slate, amber, red, blue, teal.
    #[must_use]
    pub fn state(self, state: Seiqr) -> Color {
        match state {
            Seiqr::Susceptible => self.pick((0x94, 0xa3, 0xb8), 109),
            Seiqr::Exposed => self.pick((0xf5, 0x9e, 0x0b), 214),
            Seiqr::Infected => self.pick((0xef, 0x44, 0x44), 203),
            Seiqr::Quarantined => self.pick((0x60, 0xa5, 0xfa), 75),
            Seiqr::Recovered => self.pick((0x2d, 0xd4, 0xbf), 43),
        }
    }

    /// Secondary text.
    #[must_use]
    pub fn muted(self) -> Color {
        self.pick((0x8b, 0x94, 0x9e), 245)
    }

    /// Titles, keys and the selection.
    #[must_use]
    pub fn accent(self) -> Color {
        self.pick((0x7d, 0xd3, 0xfc), 117)
    }

    /// The selected row's background.
    #[must_use]
    pub fn selection(self) -> Color {
        self.pick((0x1e, 0x29, 0x3b), 236)
    }

    /// What waits for a person.
    #[must_use]
    pub fn waiting(self) -> Color {
        self.state(Seiqr::Exposed)
    }

    /// What was refused.
    #[must_use]
    pub fn refused(self) -> Color {
        self.state(Seiqr::Infected)
    }

    /// What went well.
    #[must_use]
    pub fn good(self) -> Color {
        self.state(Seiqr::Recovered)
    }
}

/// A compartment's glyph: a ring when susceptible, a dashed ring when exposed, a filled disc when
/// infected, a hatched square when quarantined, a check when recovered.
#[must_use]
pub fn glyph(state: Seiqr) -> &'static str {
    match state {
        Seiqr::Susceptible => "○",
        Seiqr::Exposed => "◌",
        Seiqr::Infected => "●",
        Seiqr::Quarantined => "▨",
        Seiqr::Recovered => "✓",
    }
}

/// A compartment's name.
#[must_use]
pub fn word(state: Seiqr) -> &'static str {
    match state {
        Seiqr::Susceptible => "susceptible",
        Seiqr::Exposed => "exposed",
        Seiqr::Infected => "infected",
        Seiqr::Quarantined => "quarantined",
        Seiqr::Recovered => "recovered",
    }
}

/// How bad a compartment is, for showing a session by its worst agent.
#[must_use]
pub fn severity(state: Seiqr) -> u8 {
    match state {
        Seiqr::Susceptible => 0,
        Seiqr::Recovered => 1,
        Seiqr::Exposed => 2,
        Seiqr::Quarantined => 3,
        Seiqr::Infected => 4,
    }
}

/// Whether an agent in this compartment has read untrusted content and not been released.
#[must_use]
pub fn compromised(state: Seiqr) -> bool {
    matches!(state, Seiqr::Exposed | Seiqr::Infected | Seiqr::Quarantined)
}
