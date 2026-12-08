use std::fmt;
use std::path::Path;
use std::process::Command;

use redzone_core::{SanitizerReport, TreeProvenance};
use serde::{Deserialize, Serialize};

use crate::error::ReportError;

pub const BENCHMARK_SYMBOLS: &[&str] = &["magma_log"];

pub const BENCHMARK_SYMBOL_PREFIXES: &[&str] = &["__magma_"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceArm {
    Tree,

    Stack,
}

impl ProvenanceArm {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tree => "tree",
            Self::Stack => "stack",
        }
    }
}

impl fmt::Display for ProvenanceArm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisclosureStatus {
    pub disclosable: bool,

    pub arms: Vec<ProvenanceArm>,

    pub banner: Option<String>,
}

impl DisclosureStatus {
    #[must_use]
    pub const fn is_disclosable(&self) -> bool {
        self.disclosable
    }
}

#[must_use]
pub fn is_benchmark_canary_symbol(name: &str) -> bool {
    let name = name.split('@').next().unwrap_or(name);
    BENCHMARK_SYMBOLS.contains(&name)
        || BENCHMARK_SYMBOL_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

#[must_use]
pub fn symbol_table_has_benchmark_canary(nm_output: &str) -> bool {
    nm_output.lines().any(|line| {
        line.split_whitespace()
            .last()
            .is_some_and(is_benchmark_canary_symbol)
    })
}

#[must_use]
pub fn stack_has_benchmark_canary(reports: &[&SanitizerReport]) -> bool {
    reports.iter().any(|report| {
        report
            .frames
            .iter()
            .any(|frame| is_benchmark_canary_symbol(&frame.function))
    })
}

#[must_use]
pub fn resolve_disclosure(tree: TreeProvenance, stack_canary: bool) -> DisclosureStatus {
    let tree_triggered = tree == TreeProvenance::Benchmark;
    let mut arms = Vec::new();
    if tree_triggered {
        arms.push(ProvenanceArm::Tree);
    }
    if stack_canary {
        arms.push(ProvenanceArm::Stack);
    }

    if arms.is_empty() {
        return DisclosureStatus {
            disclosable: true,
            arms,
            banner: None,
        };
    }

    let detail = match (tree_triggered, stack_canary) {
        (true, true) => {
            "synthetic benchmark canaries were found in both the target symbol table and a crash \
             stack frame"
        }
        (true, false) => {
            "synthetic benchmark canary found in the target symbol table (`magma_log` or \
             `__magma_*`)"
        }
        (false, true) => {
            "synthetic benchmark canary found in a crash stack frame (`magma_log` or `__magma_*`)"
        }
        (false, false) => {
            return DisclosureStatus {
                disclosable: true,
                arms,
                banner: None,
            };
        }
    };

    DisclosureStatus {
        disclosable: false,
        arms,
        banner: Some(format!("NOT DISCLOSABLE: {detail}.")),
    }
}

pub fn scan_binary_for_benchmark_canary(path: &Path) -> Result<bool, ReportError> {
    let output = Command::new("nm")
        .arg("--defined-only")
        .arg(path)
        .output()
        .map_err(|source| ReportError::ToolFailed {
            tool: "nm",
            reason: format!("could not start nm for {}: {source}", path.display()),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ReportError::ToolFailed {
            tool: "nm",
            reason: format!(
                "nm exited with status {} for {}: {}",
                output.status,
                path.display(),
                stderr.trim()
            ),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim().is_empty() {
        return Err(ReportError::ToolFailed {
            tool: "nm",
            reason: format!(
                "nm produced no symbols for {}; benchmark absence cannot be proven",
                path.display()
            ),
        });
    }

    Ok(symbol_table_has_benchmark_canary(&stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NM_MAGMA: &str = include_str!("../tests/fixtures/nm_magma.txt");
    const NM_CLEAN: &str = include_str!("../tests/fixtures/nm_clean.txt");
    const OOB_WRITE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_write.txt"
    ));

    #[test]
    fn detects_canaries_in_real_nm_output() {
        assert!(symbol_table_has_benchmark_canary(NM_MAGMA));
        assert!(!symbol_table_has_benchmark_canary(NM_CLEAN));
    }

    #[test]
    fn canary_matching_is_exact_or_prefixed() {
        assert!(is_benchmark_canary_symbol("magma_log"));
        assert!(is_benchmark_canary_symbol("magma_log@@GLIBC_2.2.5"));
        assert!(is_benchmark_canary_symbol("__magma_flag"));
        assert!(!is_benchmark_canary_symbol("magma_clean"));
        assert!(!is_benchmark_canary_symbol("png_read_row"));
    }

    #[test]
    fn detects_canary_in_a_crash_stack() {
        let raw = OOB_WRITE.replace("oob_write", "magma_log");
        let report = SanitizerReport::parse(&raw);
        assert!(stack_has_benchmark_canary(&[&report]));
    }

    #[test]
    fn clean_stack_is_not_flagged() {
        let report = SanitizerReport::parse(OOB_WRITE);
        assert!(!stack_has_benchmark_canary(&[&report]));
    }

    #[test]
    fn tree_and_stack_arms_are_independent() {
        let clean = resolve_disclosure(TreeProvenance::Field, false);
        assert!(clean.disclosable);
        assert!(clean.arms.is_empty());
        assert!(clean.banner.is_none());

        let tree = resolve_disclosure(TreeProvenance::Benchmark, false);
        assert!(!tree.disclosable);
        assert_eq!(tree.arms, vec![ProvenanceArm::Tree]);
        assert!(tree.banner.as_deref().unwrap().contains("symbol table"));

        let stack = resolve_disclosure(TreeProvenance::Field, true);
        assert!(!stack.disclosable);
        assert_eq!(stack.arms, vec![ProvenanceArm::Stack]);
        assert!(stack.banner.as_deref().unwrap().contains("stack frame"));

        let both = resolve_disclosure(TreeProvenance::Benchmark, true);
        assert!(!both.disclosable);
        assert_eq!(both.arms, vec![ProvenanceArm::Tree, ProvenanceArm::Stack]);
        assert!(both.banner.as_deref().unwrap().contains("both"));
    }

    #[test]
    fn unknown_provenance_does_not_block_disclosure() {
        let status = resolve_disclosure(TreeProvenance::Unknown, false);
        assert!(status.disclosable);
        assert!(status.banner.is_none());
    }

    #[test]
    fn missing_nm_binary_is_an_actionable_error() {
        let error =
            scan_binary_for_benchmark_canary(Path::new("/nonexistent/redzone-target")).unwrap_err();
        assert!(matches!(error, ReportError::ToolFailed { tool: "nm", .. }));
    }
}
