#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
pub mod advisory;
pub mod bundle;
pub mod cwe;
pub mod error;
pub mod provenance;
pub mod sarif;

pub use advisory::Advisory;
pub use bundle::{Bundle, write_bundle, write_bundle_with};
pub use cwe::{Cwe, cwe_for_report};
pub use error::ReportError;
pub use provenance::{
    DisclosureStatus, ProvenanceArm, is_benchmark_canary_symbol, resolve_disclosure,
    scan_binary_for_benchmark_canary, stack_has_benchmark_canary,
    symbol_table_has_benchmark_canary,
};
pub use sarif::render_sarif;
