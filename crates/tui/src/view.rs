//! Drawing the TUI: a header, the sessions on the left, the selected session on the right, keys at
//! the bottom, and dialogs over everything.

use std::collections::BTreeMap;

use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{
        Block, BorderType, Clear, List, ListItem, ListState, Padding, Paragraph, Tabs, Wrap,
    },
};
use sanitaire_guard::session::Agent;
use sanitaire_schema::Seiqr;

use crate::app::{App, Dialog, Focus, Tab, plural};
use crate::data::{SessionView, Standing, Tone, ago, short, trim_reason};
use crate::theme::{Theme, compromised, glyph, word};

/// Draws one frame.
pub fn draw(frame: &mut Frame, app: &App, theme: Theme) {
    let area = frame.area();
    if area.width < 64 || area.height < 14 {
        let note = Paragraph::new("sanitaire tui needs a terminal of at least 64 × 14")
            .wrap(Wrap { trim: true });
        frame.render_widget(note, area);
        return;
    }
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(area);
    frame.render_widget(header_line(app, theme), header);
    if app.sessions.list.is_empty() {
        frame.render_widget(empty(app, theme), body);
    } else {
        let list_width = (body.width * 2 / 5).clamp(32, 46);
        let [left, right] =
            Layout::horizontal([Constraint::Length(list_width), Constraint::Min(0)]).areas(body);
        sessions(frame, left, app, theme);
        detail(frame, right, app, theme);
    }
    frame.render_widget(footer_line(app, theme), footer);
    if let Some(dialog) = &app.dialog {
        draw_dialog(frame, area, app, dialog, theme);
    }
}

fn muted(theme: Theme) -> Style {
    Style::new().fg(theme.muted())
}

fn bold(color: Color) -> Style {
    Style::new().fg(color).add_modifier(Modifier::BOLD)
}

/// Lays `body` out after `lead`, word by word, within `width` columns. Lines after the first
/// start `indent` columns in, so wrapped text stays under where it began.
fn flow(
    lead: Vec<Span<'static>>,
    body: Vec<Span<'static>>,
    indent: usize,
    width: usize,
) -> Vec<Line<'static>> {
    let width = width.max(indent + 12);
    let mut lines = Vec::new();
    let mut current = lead;
    let mut used: usize = current.iter().map(Span::width).sum();
    let mut fresh = true;
    let break_line =
        |lines: &mut Vec<Line<'static>>, current: &mut Vec<Span<'static>>, used: &mut usize| {
            if let Some(last) = current.last_mut() {
                let trimmed = last.content.trim_end().to_owned();
                last.content = trimmed.into();
            }
            lines.push(Line::from(std::mem::take(current)));
            current.push(Span::raw(" ".repeat(indent)));
            *used = indent;
        };
    for span in body {
        let style = span.style;
        for piece in span.content.split_inclusive(' ') {
            let mut piece = piece.to_owned();
            loop {
                let room = width.saturating_sub(used);
                let size = Span::raw(piece.as_str()).width();
                let trimmed = Span::raw(piece.trim_end()).width();
                if size <= room || (trimmed <= room && trimmed > 0) {
                    let fits = if size <= room {
                        piece
                    } else {
                        piece.trim_end().to_owned()
                    };
                    used += Span::raw(fits.as_str()).width();
                    current.push(Span::styled(fits, style));
                    fresh = false;
                    break;
                }
                if !fresh {
                    break_line(&mut lines, &mut current, &mut used);
                    fresh = true;
                    continue;
                }
                // A word wider than a whole line: cut it.
                let mut head = String::new();
                let mut head_width = 0;
                let mut rest = piece.chars();
                for character in rest.by_ref() {
                    let character_width = Span::raw(character.to_string()).width();
                    if head_width + character_width > room && !head.is_empty() {
                        piece = std::iter::once(character).chain(rest).collect();
                        break;
                    }
                    head.push(character);
                    head_width += character_width;
                }
                let done = head.len() >= piece.len() && head == piece;
                current.push(Span::styled(head, style));
                break_line(&mut lines, &mut current, &mut used);
                fresh = true;
                if done {
                    piece = String::new();
                }
                if piece.is_empty() {
                    break;
                }
            }
        }
    }
    if current.iter().any(|span| !span.content.trim().is_empty()) {
        lines.push(Line::from(current));
    }
    lines
}

/// Text with the home directory written as `~`. On Windows a path can reach the view with either
/// separator, so the home is matched in both forms there.
fn tidy(app: &App, text: &str) -> String {
    let Some(home) = app.env.home.as_deref() else {
        return text.to_owned();
    };
    let homes = if cfg!(windows) {
        vec![home.to_owned(), home.replace('\\', "/")]
    } else {
        vec![home.to_owned()]
    };
    let mut text = text.to_owned();
    for home in &homes {
        let home = home.trim_end_matches(['/', '\\']);
        // Never a bare root or drive, which would shorten every path on it.
        if home.len() > 1 && !home.ends_with(':') {
            text = text.replace(&format!("{home}/"), "~/");
            if cfg!(windows) {
                text = text.replace(&format!("{home}\\"), "~/");
            }
        }
    }
    text
}

fn header_line(app: &App, theme: Theme) -> Paragraph<'static> {
    let mut spans = vec![
        Span::styled(" sanitaire ", bold(theme.accent())),
        Span::styled(
            format!("│ {} ", plural(app.sessions.list.len(), "session")),
            muted(theme),
        ),
    ];
    for state in [Seiqr::Exposed, Seiqr::Infected, Seiqr::Quarantined] {
        let count = app
            .sessions
            .list
            .iter()
            .filter(|view| view.worst() == state)
            .count();
        if count > 0 {
            spans.push(Span::styled("│ ", muted(theme)));
            spans.push(Span::styled(
                format!("{} {count} {} ", glyph(state), word(state)),
                Style::new().fg(theme.state(state)),
            ));
        }
    }
    let waiting: usize = app
        .sessions
        .list
        .iter()
        .map(|view| view.waiting(app.now_ms).len())
        .sum();
    if waiting > 0 {
        spans.push(Span::styled("│ ", muted(theme)));
        spans.push(Span::styled(
            format!("{waiting} waiting for you "),
            bold(theme.waiting()),
        ));
    }
    if let Some(why) = &app.read_only {
        spans.push(Span::styled("│ ", muted(theme)));
        spans.push(Span::styled(
            format!("read-only: {why} "),
            Style::new().fg(theme.refused()),
        ));
    }
    Paragraph::new(Line::from(spans))
}

fn empty(app: &App, theme: Theme) -> Paragraph<'static> {
    let state = tidy(app, &format!("{}/", app.env.state.to_string_lossy()));
    Paragraph::new(Text::from(vec![
        Line::raw(""),
        Line::styled(
            "  No guard sessions yet.",
            Style::new().add_modifier(Modifier::BOLD),
        ),
        Line::raw(""),
        Line::raw(
            "  Install the hooks with `sanitaire guard install`, then use Claude Code as usual:",
        ),
        Line::raw("  every session appears here as it runs."),
        Line::raw(""),
        Line::styled(
            format!("  State directory: {}", state.trim_end_matches('/')),
            muted(theme),
        ),
    ]))
    .wrap(Wrap { trim: false })
}

fn sessions(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let width = usize::from(area.width.saturating_sub(4));
    let items: Vec<ListItem> = app
        .sessions
        .list
        .iter()
        .map(|view| {
            let state = view.worst();
            let waiting = view.waiting(app.now_ms).len();
            let age = ago(app.now_ms, view.state.updated_ms);
            let badge = if waiting > 0 {
                format!("  {waiting} waiting")
            } else {
                String::new()
            };
            let fixed = 2 + 8 + 2 + 1 + age.chars().count() + badge.chars().count();
            let project = clip(
                &project_name(&view.state.project),
                width.saturating_sub(fixed),
            );
            let pad = width.saturating_sub(fixed + project.chars().count());
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{} ", glyph(state)),
                    Style::new().fg(theme.state(state)),
                ),
                Span::raw(short(&view.state.session_id).to_owned()),
                Span::raw("  "),
                Span::raw(project),
                Span::raw(" ".repeat(pad + 1)),
                Span::styled(age, muted(theme)),
                Span::styled(badge, bold(theme.waiting())),
            ]))
        })
        .collect();
    let focused = app.focus == Focus::Sessions;
    let list = List::new(items)
        .block(
            Block::bordered()
                .border_type(BorderType::Rounded)
                .title(" Sessions ")
                .border_style(Style::new().fg(if focused {
                    theme.accent()
                } else {
                    theme.muted()
                })),
        )
        .highlight_symbol("› ")
        .highlight_style(if focused {
            Style::new()
                .bg(theme.selection())
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        });
    let mut state = ListState::default().with_selected(app.selected_index());
    frame.render_stateful_widget(list, area, &mut state);
}

fn detail(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let Some(view) = app.selected_view() else {
        return;
    };
    let state = view.worst();
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(if app.focus == Focus::Waiting {
            theme.accent()
        } else {
            theme.muted()
        }))
        .padding(Padding::horizontal(1))
        .title(Line::from(vec![
            Span::raw(" "),
            Span::styled(
                format!("{} {}", glyph(state), word(state)),
                Style::new().fg(theme.state(state)),
            ),
            Span::raw(format!(
                " · session {} · {} ",
                short(&view.state.session_id),
                tidy(app, &format!("{}/", view.state.project)).trim_end_matches('/')
            )),
        ]));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let [tabs_area, _, content] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .areas(inner);
    let titles: Vec<Line> = Tab::ALL
        .iter()
        .enumerate()
        .map(|(index, tab)| Line::from(format!("{} {}", index + 1, tab.title())))
        .collect();
    let tabs = Tabs::new(titles)
        .select(Tab::ALL.iter().position(|tab| *tab == app.tab))
        .style(muted(theme))
        .highlight_style(bold(theme.accent()).add_modifier(Modifier::UNDERLINED))
        .padding("", "")
        .divider("   ");
    frame.render_widget(tabs, tabs_area);
    let width = usize::from(content.width);
    let lines = match app.tab {
        Tab::Overview => overview(view, app, theme, width),
        Tab::Stopped => stopped(app, theme, width),
        Tab::Timeline => timeline(app, theme, width),
        Tab::Files => files(view, app, theme, width),
    };
    frame.render_widget(Paragraph::new(Text::from(lines)), content);
}

fn section(title: String, theme: Theme) -> Line<'static> {
    Line::styled(title, bold(theme.accent()))
}

/// Agents depth first from the main conversation, each with how deep it is.
fn agent_tree(view: &SessionView) -> Vec<(usize, &str, &Agent)> {
    let mut children: BTreeMap<Option<&str>, Vec<(&str, &Agent)>> = BTreeMap::new();
    for (node, agent) in &view.state.agents {
        let parent = agent
            .parent
            .as_deref()
            .filter(|parent| view.state.agents.contains_key(*parent));
        children
            .entry(parent)
            .or_default()
            .push((node.as_str(), agent));
    }
    let mut roots = children.get(&None).cloned().unwrap_or_default();
    // The main conversation first.
    roots.sort_by_key(|(node, agent)| (agent.agent_id.is_some(), *node));
    let mut stack: Vec<(usize, &str, &Agent)> = roots
        .into_iter()
        .rev()
        .map(|(node, agent)| (0, node, agent))
        .collect();
    let mut ordered = Vec::new();
    while let Some((depth, node, agent)) = stack.pop() {
        ordered.push((depth, node, agent));
        if let Some(kids) = children.get(&Some(node)) {
            stack.extend(
                kids.iter()
                    .rev()
                    .map(|(kid, agent)| (depth + 1, *kid, *agent)),
            );
        }
    }
    ordered
}

fn overview(view: &SessionView, app: &App, theme: Theme, width: usize) -> Vec<Line<'static>> {
    let mut lines = vec![section(
        "Agents, and why they are exposed".to_owned(),
        theme,
    )];
    for (depth, node, agent) in agent_tree(view) {
        let state = agent.compartment;
        let nest = "   ".repeat(depth);
        let branch = if depth > 0 { "└ " } else { "" };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{} {:<12}", glyph(state), word(state)),
                Style::new().fg(theme.state(state)),
            ),
            Span::raw(format!("{nest}{branch}{}", view.label(node))),
        ]));
        let indent = 14 + nest.len() + branch.chars().count();
        let exposures = view.state.sources_of(node);
        for exposure in &exposures {
            lines.extend(flow(
                vec![
                    Span::raw(" ".repeat(indent)),
                    Span::styled("↳ read ", Style::new().fg(theme.waiting())),
                ],
                vec![
                    Span::raw(format!("{} ", tidy(app, &exposure.source))),
                    Span::styled(
                        format!(
                            "· {} · {} ago",
                            exposure.tool,
                            ago(app.now_ms, exposure.at_ms)
                        ),
                        muted(theme),
                    ),
                ],
                indent + 7,
                width,
            ));
        }
        // What made it infected: the first call the guard refused it outright.
        let refused = app
            .detail
            .iter()
            .flat_map(|detail| detail.stopped.iter().rev())
            .find(|entry| entry.agent == node && entry.what == "denied");
        if let Some(entry) = refused.filter(|_| state == Seiqr::Infected) {
            lines.extend(flow(
                vec![
                    Span::raw(" ".repeat(indent)),
                    Span::styled("↳ then tried ", Style::new().fg(theme.refused())),
                ],
                vec![
                    Span::raw(format!("{} ", tidy(app, &entry.call))),
                    Span::styled(
                        format!(
                            "· refused {} ago, so every sink is refused",
                            ago(app.now_ms, entry.at_ms)
                        ),
                        muted(theme),
                    ),
                ],
                indent + 13,
                width,
            ));
        }
        if exposures.is_empty() && compromised(state) {
            let why = match agent.parent.as_deref() {
                Some(parent) => format!("through {}, which started it", view.label(parent)),
                None => {
                    "through a subagent's report, or a file an exposed session wrote".to_owned()
                }
            };
            lines.extend(flow(
                vec![
                    Span::raw(" ".repeat(indent)),
                    Span::styled("↳ ", Style::new().fg(theme.waiting())),
                ],
                vec![Span::styled(why, muted(theme))],
                indent + 2,
                width,
            ));
        }
    }
    lines.push(Line::raw(""));
    let waiting = view.waiting(app.now_ms);
    lines.push(section(
        if waiting.is_empty() {
            "Nothing is waiting for you".to_owned()
        } else {
            format!("Waiting for you ({}): press a to approve", waiting.len())
        },
        theme,
    ));
    for (index, approval) in waiting.iter().enumerate() {
        let chosen = app.focus == Focus::Waiting && index == app.waiting_index;
        let style = if chosen {
            bold(theme.accent())
        } else {
            Style::new().add_modifier(Modifier::BOLD)
        };
        lines.extend(flow(
            vec![
                Span::styled(if chosen { "› " } else { "  " }, style),
                Span::styled(format!("{}  ", approval.code), bold(theme.waiting())),
            ],
            vec![
                Span::styled(format!("{} ", tidy(app, &approval.summary)), style),
                Span::styled(
                    format!(
                        "· {} · expires in {}",
                        approval.tool,
                        ago(approval.expires_ms, app.now_ms)
                    ),
                    muted(theme),
                ),
            ],
            13,
            width,
        ));
        for reason in &approval.reasons {
            lines.extend(flow(
                vec![Span::raw(" ".repeat(13))],
                vec![Span::styled(tidy(app, &trim_reason(reason)), muted(theme))],
                13,
                width,
            ));
        }
    }
    lines.push(Line::raw(""));
    let stats = &view.state.stats;
    let entries = app.detail.as_ref().map_or(0, |detail| detail.log_entries);
    lines.extend(flow(
        Vec::new(),
        vec![Span::styled(
            format!(
                "{} checked · {} held or denied · {} sent to you · {} approved · {} in the evidence log",
                plural(usize::try_from(stats.checked).unwrap_or(usize::MAX), "call"),
                stats.denied,
                stats.asked,
                stats.approved,
                match app.detail.as_ref().and_then(|detail| detail.log_problem.as_ref()) {
                    Some(_) => "an unknown number of entries".to_owned(),
                    None if entries == 1 => "1 entry".to_owned(),
                    None => format!("{entries} entries"),
                },
            ),
            muted(theme),
        )],
        0,
        width,
    ));
    if let Some(degraded) = &view.state.degraded {
        lines.extend(flow(
            Vec::new(),
            vec![Span::styled(
                format!("Degraded: {degraded}. Sinks are denied until the session is released."),
                Style::new().fg(theme.refused()),
            )],
            0,
            width,
        ));
    }
    lines
}

fn stopped(app: &App, theme: Theme, width: usize) -> Vec<Line<'static>> {
    let Some(detail) = &app.detail else {
        return Vec::new();
    };
    if detail.stopped.is_empty() {
        return vec![Line::styled(
            "The guard has not stopped anything in this session.",
            muted(theme),
        )];
    }
    let mut lines = Vec::new();
    for entry in &detail.stopped {
        let color = match entry.what {
            "held" | "sent to you" => theme.waiting(),
            "denied" => theme.refused(),
            _ => theme.good(),
        };
        let mut body = Vec::new();
        if !entry.tool.is_empty() {
            body.push(Span::styled(format!("{} ", entry.tool), muted(theme)));
        }
        body.push(Span::raw(tidy(app, &entry.call)));
        lines.extend(flow(
            vec![
                Span::styled(
                    format!("{:>6}  ", ago(app.now_ms, entry.at_ms)),
                    muted(theme),
                ),
                Span::styled(format!("{:<12}", entry.what), bold(color)),
            ],
            body,
            20,
            width,
        ));
        if !entry.reason.is_empty() {
            lines.extend(flow(
                vec![Span::raw(" ".repeat(20))],
                vec![Span::styled(tidy(app, &entry.reason), muted(theme))],
                20,
                width,
            ));
        }
    }
    lines
}

fn timeline(app: &App, theme: Theme, width: usize) -> Vec<Line<'static>> {
    let Some(detail) = &app.detail else {
        return Vec::new();
    };
    if let Some(problem) = &detail.log_problem {
        return flow(
            Vec::new(),
            vec![Span::styled(
                format!(
                    "The evidence log cannot be read, so none of it is shown: {problem}. A newer version of Sanitaire may have written it."
                ),
                Style::new().fg(theme.refused()),
            )],
            0,
            width,
        );
    }
    let entries = if detail.log_entries == 1 {
        "1 entry".to_owned()
    } else {
        format!("{} entries", detail.log_entries)
    };
    let mut lines = flow(
        Vec::new(),
        vec![Span::styled(
            format!(
                "The evidence log: {entries}, newest first. Press v to check every hash, the signed checkpoint and a full replay."
            ),
            muted(theme),
        )],
        0,
        width,
    );
    lines.push(Line::raw(""));
    for moment in &detail.timeline {
        let style = match (moment.state, moment.tone) {
            (Some(state), _) => Style::new().fg(theme.state(state)),
            (None, Tone::Quiet) => muted(theme),
            (None, Tone::Normal) => Style::new(),
            (None, Tone::Waiting) => Style::new().fg(theme.waiting()),
            (None, Tone::Refused) => Style::new().fg(theme.refused()),
            (None, Tone::Good) => Style::new().fg(theme.good()),
        };
        lines.extend(flow(
            vec![
                Span::styled(
                    format!("{:>6}  ", ago(app.now_ms, moment.at_ms)),
                    muted(theme),
                ),
                Span::styled(format!("{} ", moment.state.map_or("·", glyph)), style),
            ],
            vec![Span::styled(tidy(app, &moment.text), style)],
            10,
            width,
        ));
    }
    lines
}

fn files(view: &SessionView, app: &App, theme: Theme, width: usize) -> Vec<Line<'static>> {
    let mut lines = vec![section(
        "Files this session wrote while exposed".to_owned(),
        theme,
    )];
    if view.state.taints.is_empty() {
        lines.push(Line::styled("  none", muted(theme)));
    }
    for (path, taint) in &view.state.taints {
        // The detail starts with the path; it is already shown.
        let detail = taint
            .detail
            .strip_prefix(&format!("{path}, "))
            .unwrap_or(&taint.detail);
        lines.extend(flow(
            vec![Span::raw("  ")],
            vec![
                Span::raw(format!("{} ", tidy(app, path))),
                Span::styled(
                    format!(
                        "· {} · {} ago",
                        tidy(app, detail),
                        ago(app.now_ms, taint.at_ms)
                    ),
                    muted(theme),
                ),
            ],
            4,
            width,
        ));
    }
    lines.push(Line::raw(""));
    lines.push(section(
        "Files exposed sessions wrote in this project".to_owned(),
        theme,
    ));
    lines.extend(flow(
        vec![Span::raw("  ")],
        vec![Span::styled(
            "Later sessions that read them are exposed too, until you review them and run `sanitaire guard taint --clear`.",
            muted(theme),
        )],
        2,
        width,
    ));
    let ledger = app
        .detail
        .as_ref()
        .map(|detail| detail.ledger.as_slice())
        .unwrap_or_default();
    if ledger.is_empty() {
        lines.push(Line::styled("  none", muted(theme)));
    }
    for entry in ledger {
        lines.extend(flow(
            vec![Span::raw("  ")],
            vec![
                Span::raw(format!("{} ", tidy(app, &entry.path))),
                Span::styled(
                    format!(
                        "· session {} · after reading {} · {} ago",
                        short(&entry.session),
                        tidy(app, &entry.origin),
                        ago(app.now_ms, entry.at_ms)
                    ),
                    muted(theme),
                ),
            ],
            4,
            width,
        ));
    }
    lines.push(Line::raw(""));
    lines.push(section("Credentials to rotate".to_owned(), theme));
    let revocations = app
        .detail
        .as_ref()
        .map(|detail| detail.revocations.as_slice())
        .unwrap_or_default();
    let unreadable = app
        .detail
        .as_ref()
        .is_some_and(|detail| detail.log_problem.is_some());
    if unreadable {
        lines.push(Line::styled(
            "  unknown: the evidence log cannot be read",
            Style::new().fg(theme.refused()),
        ));
    } else if revocations.is_empty() {
        lines.push(Line::styled("  none", muted(theme)));
    }
    for credential in revocations {
        lines.extend(flow(
            vec![Span::styled("  ● ", Style::new().fg(theme.refused()))],
            vec![
                Span::raw(format!("{} ", tidy(app, credential))),
                Span::styled("· the session held it when it was exposed", muted(theme)),
            ],
            4,
            width,
        ));
    }
    let brokered = app
        .detail
        .as_ref()
        .map(|detail| detail.brokered.as_slice())
        .unwrap_or_default();
    if !brokered.is_empty() {
        lines.push(Line::raw(""));
        lines.push(section("Revoked by the broker".to_owned(), theme));
        for (credential, standing) in brokered {
            let (mark, color, note) = match standing {
                Standing::Dead => ("  ✓ ", theme.good(), "· a probe showed it dead".to_owned()),
                Standing::Unproven(why) => {
                    ("  ● ", theme.refused(), format!("· not proven dead: {why}"))
                }
                Standing::Open => (
                    "  ◌ ",
                    theme.waiting(),
                    "· not verified yet: sanitaire broker verify".to_owned(),
                ),
            };
            lines.extend(flow(
                vec![Span::styled(mark, Style::new().fg(color))],
                vec![
                    Span::raw(format!(
                        "{} ",
                        credential.trim_start_matches("credential://")
                    )),
                    Span::styled(note, muted(theme)),
                ],
                4,
                width,
            ));
        }
    }
    lines
}

fn footer_line(app: &App, theme: Theme) -> Paragraph<'static> {
    if let Some(message) = &app.message {
        let color = if message.failure {
            theme.refused()
        } else {
            theme.good()
        };
        return Paragraph::new(Line::styled(
            format!(" {}", message.text),
            Style::new().fg(color),
        ));
    }
    let keys: &[(&str, &str)] = match app.focus {
        Focus::Sessions => &[
            ("↑↓", "session"),
            ("tab", "view"),
            ("enter", "requests"),
            ("a", "approve"),
            ("r", "release"),
            ("v", "verify"),
            ("?", "help"),
            ("q", "quit"),
        ],
        Focus::Waiting => &[
            ("↑↓", "request"),
            ("a", "approve"),
            ("esc", "back"),
            ("?", "help"),
            ("q", "quit"),
        ],
    };
    let mut spans = vec![Span::raw(" ")];
    for (key, action) in keys {
        spans.push(Span::styled((*key).to_owned(), bold(theme.accent())));
        spans.push(Span::styled(format!(" {action}   "), muted(theme)));
    }
    Paragraph::new(Line::from(spans))
}

fn draw_dialog(frame: &mut Frame, area: Rect, app: &App, dialog: &Dialog, theme: Theme) {
    let width = area.width.saturating_sub(6).min(88);
    let inner = usize::from(width.saturating_sub(4));
    let field = |name: &str, value: String| {
        flow(
            vec![Span::styled(format!("{name:<10}"), muted(theme))],
            vec![Span::raw(value)],
            10,
            inner,
        )
    };
    let prompt = |verb: &str, challenge: &str, typed: &str| {
        flow(
            Vec::new(),
            vec![
                Span::raw("Type "),
                Span::styled(format!("{challenge} "), bold(theme.accent())),
                Span::raw(format!("to {verb}, or press Esc to cancel:  ")),
                Span::styled(format!("{typed}_"), bold(theme.accent())),
            ],
            0,
            inner,
        )
    };
    let (title, color, lines) = match dialog {
        Dialog::Approve {
            key,
            approval,
            challenge,
            typed,
        } => {
            let label = app
                .sessions
                .list
                .iter()
                .find(|view| &view.key == key)
                .map_or_else(
                    || approval.agent.clone(),
                    |view| view.label(&approval.agent),
                );
            let mut lines = Vec::new();
            lines.extend(field("session", short(key).to_owned()));
            lines.extend(field("agent", label));
            lines.extend(field("tool", approval.tool.clone()));
            lines.extend(field("action", tidy(app, &approval.summary)));
            let why = approval
                .reasons
                .iter()
                .map(|reason| trim_reason(reason))
                .collect::<Vec<_>>()
                .join(" ");
            lines.extend(field("why held", tidy(app, &why)));
            lines.extend(field(
                "binding",
                format!(
                    "{}…: this exact call, once, within {}",
                    approval.action.chars().take(19).collect::<String>(),
                    ago(approval.expires_ms, app.now_ms)
                ),
            ));
            lines.push(Line::raw(""));
            lines.extend(prompt("approve", challenge, typed));
            ("Approve this exact action once?", theme.waiting(), lines)
        }
        Dialog::Release {
            key,
            challenge,
            typed,
        } => {
            let mut lines = flow(
                Vec::new(),
                vec![Span::raw(format!(
                    "Every exposed, infected or quarantined agent in session {} is released into a fresh epoch.",
                    short(key)
                ))],
                0,
                inner,
            );
            lines.extend(flow(
                Vec::new(),
                vec![Span::styled(
                    "Its context still holds what it read: /clear in Claude Code discards that too.",
                    muted(theme),
                )],
                0,
                inner,
            ));
            if let Some(detail) = app
                .detail
                .as_ref()
                .filter(|detail| !detail.revocations.is_empty())
            {
                lines.push(Line::raw(""));
                lines.push(Line::styled("Rotate these first:", bold(theme.refused())));
                lines.extend(
                    detail
                        .revocations
                        .iter()
                        .map(|credential| Line::raw(format!("  {}", tidy(app, credential)))),
                );
            }
            lines.push(Line::raw(""));
            lines.extend(prompt("release", challenge, typed));
            ("Release this session?", theme.waiting(), lines)
        }
        Dialog::Verified {
            key,
            entries,
            checkpointed,
            problems,
        } => {
            if problems.is_empty() {
                let mut lines = flow(
                    Vec::new(),
                    vec![Span::raw(format!(
                        "Session {}: all {entries} entries check out. Every hash and link verifies, a full replay rebuilds the state, and the snapshot matches it.",
                        short(key)
                    ))],
                    0,
                    inner,
                );
                lines.push(Line::raw(if *checkpointed {
                    "A signed checkpoint covers the log."
                } else {
                    "The session has not ended, so no signed checkpoint covers it yet."
                }));
                ("The evidence log verifies", theme.good(), lines)
            } else {
                let mut lines = vec![Line::raw(format!("Session {}:", short(key)))];
                for problem in problems {
                    lines.extend(flow(
                        vec![Span::raw("• ")],
                        vec![Span::raw(problem.clone())],
                        2,
                        inner,
                    ));
                }
                ("The evidence log does not verify", theme.refused(), lines)
            }
        }
        Dialog::Help => {
            let mut lines: Vec<Line<'static>> = [
                (
                    "↑ ↓  j k",
                    "choose a session, or a request once you pressed enter",
                ),
                (
                    "tab  1–4",
                    "switch between Overview, Stopped, Timeline and Files",
                ),
                ("enter", "move to the session's requests; esc goes back"),
                ("a", "approve the chosen request: that exact call, once"),
                ("r", "release the session after you reviewed it"),
                ("v", "check the session's evidence log in full"),
                ("q", "quit"),
            ]
            .iter()
            .flat_map(|(key, what)| {
                flow(
                    vec![Span::styled(format!("{key:<11}"), bold(theme.accent()))],
                    vec![Span::raw(*what)],
                    11,
                    inner,
                )
            })
            .collect();
            lines.push(Line::raw(""));
            lines.extend(flow(
                Vec::new(),
                vec![Span::styled(
                    "Approving and releasing ask for a number shown here, and are off inside a Claude Code session.",
                    muted(theme),
                )],
                0,
                inner,
            ));
            ("Keys", theme.accent(), lines)
        }
    };
    let height = u16::try_from(lines.len() + 2)
        .unwrap_or(u16::MAX)
        .min(area.height.saturating_sub(2));
    let rect = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    frame.render_widget(Clear, rect);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(color))
        .title(Span::styled(format!(" {title} "), bold(color)))
        .padding(Padding::horizontal(1));
    frame.render_widget(Paragraph::new(Text::from(lines)).block(block), rect);
}

/// The last component of a project path.
fn project_name(project: &str) -> String {
    project
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(project)
        .to_owned()
}

/// `text` cut to `width` characters, ending in `…` if it was cut.
fn clip(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    let kept: String = text.chars().take(width.saturating_sub(1)).collect();
    format!("{kept}…")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(lines: &[Line<'_>]) -> Vec<String> {
        lines
            .iter()
            .map(|line| {
                line.spans
                    .iter()
                    .map(|span| span.content.as_ref())
                    .collect()
            })
            .collect()
    }

    #[test]
    fn wrapped_lines_hang_under_where_the_text_began() {
        let lines = flow(
            vec![Span::raw("  ↳ read ")],
            vec![Span::raw(
                "this session read untrusted content from somewhere far away",
            )],
            9,
            30,
        );
        let texts = texts(&lines);
        assert_eq!(texts[0], "  ↳ read this session read");
        assert!(
            texts[1..]
                .iter()
                .all(|line| line.starts_with("         ") && line.chars().count() <= 30),
            "{texts:?}"
        );
        // Every word kept: two in the lead, nine in the body.
        assert_eq!(texts.join(" ").split_whitespace().count(), 11);
    }

    #[test]
    fn a_word_wider_than_a_line_is_cut() {
        let url = "https://example.com/a/very/long/path/that/never/ends";
        let lines = flow(vec![Span::raw("> ")], vec![Span::raw(url)], 2, 20);
        let texts = texts(&lines);
        assert!(
            texts.iter().all(|line| line.chars().count() <= 20),
            "{texts:?}"
        );
        assert_eq!(
            texts
                .iter()
                .map(|line| line.trim_start_matches('>').trim())
                .collect::<String>(),
            url
        );
    }

    #[test]
    fn styles_survive_wrapping() {
        let style = Style::new().fg(Color::Red);
        let lines = flow(
            Vec::new(),
            vec![Span::styled("one two three four five six", style)],
            0,
            14,
        );
        assert!(lines.len() > 1);
        assert!(
            lines
                .iter()
                .flat_map(|line| &line.spans)
                .filter(|span| !span.content.trim().is_empty())
                .all(|span| span.style == style)
        );
    }
}
