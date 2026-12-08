use std::sync::{Arc, RwLock};
use std::time::Duration;

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind};
use redzone_monitor::Snapshot;

use crate::error::TuiError;
use crate::render::render;
use crate::state::UiState;

pub fn run(snapshot: &Arc<RwLock<Snapshot>>) -> Result<(), TuiError> {
    let mut terminal = ratatui::init();
    let result = run_loop(&mut terminal, snapshot);
    ratatui::restore();
    result
}

fn run_loop(
    terminal: &mut ratatui::DefaultTerminal,
    snapshot: &Arc<RwLock<Snapshot>>,
) -> Result<(), TuiError> {
    let mut state = UiState::default();
    loop {
        let current = snapshot.read().map_err(|_| TuiError::Lock)?;
        terminal.draw(|frame| render(frame, &current, &mut state))?;
        let group_count = current.groups.len();
        drop(current);

        if event::poll(Duration::from_secs(1))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Down | KeyCode::Char('j') => state.next(group_count),
                KeyCode::Up | KeyCode::Char('k') => state.previous(group_count),
                _ => {}
            }
        }
    }
    Ok(())
}
