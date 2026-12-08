#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UiState {
    pub selected_group: usize,

    pub detail_scroll: u16,
}

impl UiState {
    pub fn next(&mut self, group_count: usize) {
        if group_count == 0 {
            self.selected_group = 0;
        } else {
            self.selected_group = (self.selected_group + 1).min(group_count - 1);
        }
        self.detail_scroll = 0;
    }

    pub fn previous(&mut self, _group_count: usize) {
        self.selected_group = self.selected_group.saturating_sub(1);
        self.detail_scroll = 0;
    }
}
