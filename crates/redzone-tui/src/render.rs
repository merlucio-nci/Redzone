use std::fmt::Write as _;

use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use redzone_monitor::{BugGroup, Snapshot};

use crate::error::TuiError;
use crate::state::UiState;

pub fn render(frame: &mut Frame, snapshot: &Snapshot, state: &mut UiState) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Min(5),
            Constraint::Length(5),
        ])
        .split(area);

    render_header(frame, chunks[0], snapshot);
    render_stats(frame, chunks[1], snapshot);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(chunks[2]);
    render_groups(frame, body[0], snapshot, state);
    render_details(frame, body[1], snapshot, *state);
    render_notices(frame, chunks[3], snapshot);
}

pub fn render_to_string(snapshot: &Snapshot) -> Result<String, TuiError> {
    let backend = TestBackend::new(120, 40);
    let mut terminal = Terminal::new(backend)?;
    let mut state = UiState::default();
    terminal.draw(|frame| render(frame, snapshot, &mut state))?;
    let buffer = terminal.backend().buffer();
    let width = usize::from(buffer.area.width);
    let mut output = String::new();
    for row in buffer.content.chunks(width) {
        for cell in row {
            output.push_str(cell.symbol());
        }
        output.push('\n');
    }
    Ok(output)
}

#[must_use]
pub fn hexdump(bytes: &[u8]) -> String {
    let mut output = String::new();
    for (offset, chunk) in bytes.chunks(16).enumerate() {
        let _ = write!(output, "{:08x}  ", offset * 16);
        for index in 0..16 {
            if let Some(byte) = chunk.get(index) {
                let _ = write!(output, "{byte:02x} ");
            } else {
                output.push_str("   ");
            }
        }
        output.push(' ');
        for byte in chunk {
            let character = if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '.'
            };
            output.push(character);
        }
        output.push('\n');
    }
    output
}

fn render_header(frame: &mut Frame, area: Rect, snapshot: &Snapshot) {
    let campaign = &snapshot.campaign;
    let mut lines = vec![
        Line::from(format!(
            "Campaign {}  target={}  status={}  provenance={}",
            campaign.id,
            campaign.target,
            campaign.status.as_str(),
            campaign.provenance.as_str()
        )),
        Line::from(format!("Findings {}", snapshot.findings.display())),
    ];
    if let Some(hardening) = &snapshot.hardening {
        lines.push(Line::from(format!("Hardening {}", hardening.summary)));
    }
    let block = Block::default()
        .title("redzone")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_stats(frame: &mut Frame, area: Rect, snapshot: &Snapshot) {
    let totals = &snapshot.totals;
    let edges = snapshot.stats.as_ref().map_or_else(
        || totals.latest_edges.unwrap_or(0),
        |stats| stats.edges_found,
    );
    let lines = vec![
        Line::from(format!(
            "Execs {}  Edges {}  Crashes {}  Groups {}  Unkeyed {}",
            totals.execs_done, edges, totals.crashes, totals.groups, totals.unkeyed
        )),
        Line::from(format!(
            "Severity exploitable={} probably={} info_leak={} not={} undefined={} unknown={}",
            totals.exploitable,
            totals.probably_exploitable,
            totals.info_leak,
            totals.not_exploitable,
            totals.undefined,
            totals.unknown
        )),
        Line::from(format!(
            "Coverage instance={} points={} latest_edges={}",
            snapshot.coverage.instance.as_deref().unwrap_or("none"),
            snapshot.coverage.points.len(),
            snapshot.coverage.latest_edges.unwrap_or(0)
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title("Stats")),
        area,
    );
}

fn render_groups(frame: &mut Frame, area: Rect, snapshot: &Snapshot, state: &mut UiState) {
    if snapshot.groups.is_empty() {
        state.selected_group = 0;
    } else {
        state.selected_group = state.selected_group.min(snapshot.groups.len() - 1);
    }

    let items: Vec<ListItem> = if snapshot.groups.is_empty() {
        vec![ListItem::new("No keyed bug groups")]
    } else {
        snapshot
            .groups
            .iter()
            .enumerate()
            .map(|(index, group)| {
                let marker = if index == state.selected_group {
                    ">"
                } else {
                    " "
                };
                let style = if index == state.selected_group {
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(Line::from(format!(
                    "{marker} [{} | {}] {} ({} crash{})",
                    group.classification.severity,
                    group.primitive,
                    group.summary,
                    group.crash_count,
                    if group.crash_count == 1 { "" } else { "es" }
                )))
                .style(style)
            })
            .collect()
    };

    let list = List::new(items).block(Block::default().borders(Borders::ALL).title("Bugs"));
    frame.render_widget(list, area);
}

fn render_details(frame: &mut Frame, area: Rect, snapshot: &Snapshot, state: UiState) {
    let Some(group) = snapshot.groups.get(state.selected_group) else {
        let text = format!(
            "No keyed group selected.\nUnkeyed crashes: {}\n\nUse j/k or arrow keys to move, q to quit.",
            snapshot.unkeyed.len()
        );
        frame.render_widget(
            Paragraph::new(text)
                .block(Block::default().borders(Borders::ALL).title("Details"))
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    };

    let mut text = group_details(group);
    text.push_str("\nHexdump:\n");
    text.push_str(&hexdump(&group.poc_preview));
    let block = Block::default().borders(Borders::ALL).title("Details");
    frame.render_widget(
        Paragraph::new(text).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn group_details(group: &BugGroup) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "Summary: {}", group.summary);
    let _ = writeln!(text, "Severity: {}", group.classification.severity);
    let _ = writeln!(text, "Primitive: {}", group.primitive);
    let _ = writeln!(
        text,
        "Decided by: {}",
        group.classification.decided_by.as_str()
    );
    let _ = writeln!(
        text,
        "Security relevant: {}",
        if group.security_relevant { "yes" } else { "no" }
    );
    let _ = writeln!(text, "Reason: {}", group.security_reason);
    let _ = writeln!(text, "Stack hash: {}", group.stack_hash);
    let _ = writeln!(
        text,
        "Input: {} bytes ({} preview){}",
        group.input_size,
        group.poc_preview.len(),
        if group.crash_count > 1 {
            format!(", {} crashes", group.crash_count)
        } else {
            String::new()
        }
    );
    if let Some(heap) = &group.heap_summary {
        let _ = writeln!(text, "Heap: {heap}");
    }
    text.push_str("Frames:\n");
    for (index, frame) in group.frames.iter().enumerate() {
        let file = frame.file.as_deref().unwrap_or("<unknown>");
        let line = frame.line.unwrap_or(0);
        let _ = writeln!(text, "#{index} {} {file}:{line}", frame.function);
    }
    text
}

fn render_notices(frame: &mut Frame, area: Rect, snapshot: &Snapshot) {
    let lines: Vec<Line> = if snapshot.notices.is_empty() {
        vec![Line::from("No notices.")]
    } else {
        snapshot
            .notices
            .iter()
            .map(|notice| Line::from(format!("{}: {}", notice.code.as_str(), notice.message)))
            .collect()
    };
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title("Notices"))
            .wrap(Wrap { trim: true }),
        area,
    );
}
