use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::SurfaceError;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitDiff {
    files: BTreeMap<PathBuf, Vec<(u32, u32)>>,
}

impl GitDiff {
    pub fn from_range(root: &Path, range: &str) -> Result<Self, SurfaceError> {
        if range.trim().is_empty()
            || range.starts_with('-')
            || range
                .chars()
                .any(|character| character.is_control() || matches!(character, '\0' | '\r' | '\n'))
        {
            return Err(SurfaceError::GitDiff {
                range: range.to_owned(),
                reason: "range must not start with `-` or contain control characters".to_owned(),
            });
        }
        let output = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["diff", "-U0", "--no-color", range, "--"])
            .output()
            .map_err(|source| SurfaceError::GitDiff {
                range: range.to_owned(),
                reason: source.to_string(),
            })?;
        if !output.status.success() {
            return Err(SurfaceError::GitDiff {
                range: range.to_owned(),
                reason: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }
        Ok(Self::parse(&String::from_utf8_lossy(&output.stdout)))
    }

    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut files = BTreeMap::new();
        let mut current: Option<PathBuf> = None;
        for line in text.lines() {
            if let Some(path) = line.strip_prefix("+++ b/") {
                let path = path.trim();
                if path != "/dev/null" {
                    current = Some(PathBuf::from(path));
                    files.entry(PathBuf::from(path)).or_insert_with(Vec::new);
                }
            } else if let Some(hunk) = line.strip_prefix("@@ ") {
                let Some(path) = current.as_ref() else {
                    continue;
                };
                if let Some(range) = parse_hunk(hunk) {
                    files.entry(path.clone()).or_default().push(range);
                }
            }
        }
        Self { files }
    }

    #[must_use]
    pub fn touches(&self, file: &Path, line: u32) -> bool {
        self.files.iter().any(|(changed, ranges)| {
            file.ends_with(changed)
                && (ranges.is_empty()
                    || ranges
                        .iter()
                        .any(|(start, end)| line >= *start && line <= *end))
        })
    }

    #[must_use]
    pub fn touches_file(&self, file: &Path) -> bool {
        self.files.keys().any(|changed| file.ends_with(changed))
    }

    #[must_use]
    pub fn touches_range(&self, file: &Path, start: u32, end: u32) -> bool {
        self.files.iter().any(|(changed, ranges)| {
            file.ends_with(changed)
                && (ranges.is_empty()
                    || ranges.iter().any(|(change_start, change_end)| {
                        start <= *change_end && end >= *change_start
                    }))
        })
    }

    #[must_use]
    pub fn file_count(&self) -> usize {
        self.files.len()
    }
}

fn parse_hunk(hunk: &str) -> Option<(u32, u32)> {
    let plus = hunk.split_whitespace().find(|part| part.starts_with('+'))?;
    let plus = plus.trim_start_matches('+');
    let mut parts = plus.split(',');
    let start = parts.next()?.parse::<u32>().ok()?;
    let count = parts
        .next()
        .and_then(|count| count.parse::<u32>().ok())
        .unwrap_or(1);
    if count == 0 {
        Some((start, start))
    } else {
        Some((start, start.saturating_add(count - 1)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_changed_line_ranges() {
        let text = "\
diff --git a/src/a.c b/src/a.c
--- a/src/a.c
+++ b/src/a.c
@@ -10,2 +10,4 @@
+new
diff --git a/src/b.c b/src/b.c
--- a/src/b.c
+++ b/src/b.c
@@ -3 +3 @@
-old
+new
";
        let diff = GitDiff::parse(text);
        assert_eq!(diff.file_count(), 2);
        assert!(diff.touches(Path::new("/repo/src/a.c"), 12));
        assert!(!diff.touches(Path::new("/repo/src/a.c"), 30));
        assert!(diff.touches(Path::new("/repo/src/b.c"), 3));
    }

    #[test]
    fn range_option_injection_is_rejected() {
        for range in ["--output=/tmp/x", "-R", "main..HEAD\n", "main\0..HEAD"] {
            assert!(
                GitDiff::from_range(Path::new("."), range).is_err(),
                "expected rejection for {range:?}"
            );
        }
    }
}
