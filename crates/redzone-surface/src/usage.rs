use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_FILES: usize = 300;
const MAX_SNIPPET_LINES: usize = 45;
const MAX_SNIPPET_BYTES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageExample {
    pub path: PathBuf,

    pub line: u32,

    pub snippet: String,
}

#[must_use]
pub fn mine_usage_examples(root: &Path, symbol: &str, max_examples: usize) -> Vec<UsageExample> {
    if symbol.is_empty() || max_examples == 0 {
        return Vec::new();
    }
    let mut files = Vec::new();
    for directory in [
        "tests",
        "test",
        "examples",
        "example",
        "fuzz",
        "fuzzers",
        "samples",
        "bench",
        "benchmarks",
    ] {
        collect_sources(&root.join(directory), &mut files);
        if files.len() >= MAX_FILES {
            break;
        }
    }
    files.sort();
    files.truncate(MAX_FILES);

    let mut examples = Vec::new();
    for file in files {
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        if let Some(line) = find_call_line(&text, symbol) {
            let snippet = snippet_around(&text, line);
            examples.push(UsageExample {
                path: file,
                line: u32::try_from(line + 1).unwrap_or(u32::MAX),
                snippet,
            });
            if examples.len() >= max_examples {
                break;
            }
        }
    }
    examples
}

fn collect_sources(path: &Path, files: &mut Vec<PathBuf>) {
    if files.len() >= MAX_FILES {
        return;
    }
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_symlink() {
        return;
    }
    if metadata.is_file() {
        if metadata.len() <= MAX_FILE_BYTES && is_source_file(path) {
            files.push(path.to_path_buf());
        }
        return;
    }
    if !metadata.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    children.sort();
    for child in children {
        collect_sources(&child, files);
        if files.len() >= MAX_FILES {
            break;
        }
    }
}

fn is_source_file(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            matches!(extension, "c" | "cc" | "cpp" | "cxx" | "c++" | "h" | "hpp")
        })
}

fn find_call_line(text: &str, symbol: &str) -> Option<usize> {
    for (index, line) in text.lines().enumerate() {
        let bytes = line.as_bytes();
        let mut offset = 0;
        while let Some(found) = line[offset..].find(symbol) {
            let start = offset + found;
            let end = start + symbol.len();
            let boundary_before =
                start == 0 || !bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_';
            let mut after = end;
            while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                after += 1;
            }
            let boundary_after = after < bytes.len() && bytes[after] == b'(';
            if boundary_before && boundary_after {
                return Some(index);
            }
            offset = end;
            if offset >= line.len() {
                break;
            }
        }
    }
    None
}

fn snippet_around(text: &str, line: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = line.saturating_sub(20);
    let end = (line + 21).min(lines.len());
    let mut snippet = lines[start..end]
        .iter()
        .take(MAX_SNIPPET_LINES)
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    if snippet.len() > MAX_SNIPPET_BYTES {
        snippet = snippet.chars().take(MAX_SNIPPET_BYTES).collect();
    }
    snippet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mines_initialization_call_and_cleanup_from_tests() {
        let root = tempfile::tempdir().unwrap();
        let tests = root.path().join("tests");
        fs::create_dir_all(&tests).unwrap();
        fs::write(
            tests.join("test_api.c"),
            "static void run(void) {\n    ctx *c = ctx_new();\n    ctx_parse(c, \"x\");\n    ctx_free(c);\n}\n",
        )
        .unwrap();
        let examples = mine_usage_examples(root.path(), "ctx_parse", 2);
        assert_eq!(examples.len(), 1);
        assert!(examples[0].snippet.contains("ctx_new"));
        assert!(examples[0].snippet.contains("ctx_parse"));
        assert!(examples[0].snippet.contains("ctx_free"));
        assert_eq!(examples[0].line, 3);
    }

    #[test]
    fn skips_symbol_prefix_matches_and_oversized_files() {
        let root = tempfile::tempdir().unwrap();
        let tests = root.path().join("tests");
        fs::create_dir_all(&tests).unwrap();
        fs::write(
            tests.join("test_api.c"),
            "int my_ctx_parse(void);\nint ctx_parse_extra(void);\nint call(void) { return ctx_parse(0); }\n",
        )
        .unwrap();
        let examples = mine_usage_examples(root.path(), "ctx_parse", 2);
        assert_eq!(examples.len(), 1);
        assert_eq!(examples[0].line, 3);

        fs::write(
            tests.join("big.c"),
            "x".repeat(usize::try_from(MAX_FILE_BYTES).unwrap() + 1),
        )
        .unwrap();
        assert!(mine_usage_examples(root.path(), "ctx_parse", 2).len() <= 1);
    }

    #[test]
    fn missing_directories_are_not_errors() {
        let root = tempfile::tempdir().unwrap();
        assert!(mine_usage_examples(root.path(), "parse", 2).is_empty());
    }
}
