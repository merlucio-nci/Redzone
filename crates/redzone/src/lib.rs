#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
use std::fmt::Write as _;

use redzone_autopsy::AutopsyError;
use redzone_build::BuildError;
use redzone_core::CoreError;
use redzone_dashboard::DashboardError;
use redzone_fuzz::FuzzError;
use redzone_harness::HarnessError;
use redzone_ingest::IngestError;
use redzone_llm::LlmError;
use redzone_monitor::{MonitorError, Snapshot};
use redzone_report::ReportError;
use redzone_surface::SurfaceError;
use redzone_tui::TuiError;
use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CliError {
    #[error("store error: {source}. Check the database path and locks.")]
    Store {
        #[from]
        source: CoreError,
    },

    #[error("monitor error: {source}. Check the campaign and findings directory.")]
    Monitor {
        #[from]
        source: MonitorError,
    },

    #[error("fuzz error: {source}. Check the target, seeds, and AFL++ installation.")]
    Fuzz {
        #[from]
        source: FuzzError,
    },

    #[error("report error: {source}. Check the campaign, crash groups, and output path.")]
    Report {
        #[from]
        source: ReportError,
    },

    #[error("autopsy error: {source}. Check the target binary and crash inputs.")]
    Autopsy {
        #[from]
        source: AutopsyError,
    },

    #[error(
        "LLM error: {source}. Check the local endpoint and model, or pass --allow-remote for an explicit HTTP LAN host."
    )]
    Llm {
        #[from]
        source: LlmError,
    },

    #[error("surface error: {source}. Check the source tree and compile database.")]
    Surface {
        #[from]
        source: SurfaceError,
    },

    #[error("harness error: {source}. Check the entry point, header, and seed corpus.")]
    Harness {
        #[from]
        source: HarnessError,
    },

    #[error("ingest error: {source}. Check the source path/URL and work directory.")]
    Ingest {
        #[from]
        source: IngestError,
    },

    #[error("build error: {source}. Check the build log and installed toolchain.")]
    Build {
        #[from]
        source: BuildError,
    },

    #[error("TUI error: {source}. Run from an interactive terminal.")]
    Tui {
        #[from]
        source: TuiError,
    },

    #[error("dashboard error: {source}. Check the bind address and port.")]
    Dashboard {
        #[from]
        source: DashboardError,
    },

    #[error("JSON error: {source}. This is a bug in the CLI.")]
    Json {
        #[from]
        source: serde_json::Error,
    },

    #[error("I/O error: {source}. Check the path and permissions.")]
    Io {
        #[from]
        source: std::io::Error,
    },
}

#[must_use]
pub fn render_crashes(snapshot: &Snapshot) -> String {
    let mut out = String::new();
    let campaign = &snapshot.campaign;
    let totals = &snapshot.totals;
    let _ = writeln!(
        out,
        "campaign: {} target={} status={} provenance={}",
        campaign.id,
        campaign.target,
        campaign.status.as_str(),
        campaign.provenance.as_str()
    );
    let _ = writeln!(
        out,
        "crashes={} groups={} unkeyed={}",
        totals.crashes, totals.groups, totals.unkeyed
    );
    let _ = writeln!(
        out,
        "severity: exploitable={} probably={} info_leak={} not={} undefined={} unknown={}",
        totals.exploitable,
        totals.probably_exploitable,
        totals.info_leak,
        totals.not_exploitable,
        totals.undefined,
        totals.unknown
    );
    if let Some(stats) = &snapshot.stats {
        let _ = writeln!(
            out,
            "stats: execs={} edges={} saved_crashes={} saved_hangs={} instances={}",
            stats.execs_done,
            stats.edges_found,
            stats.saved_crashes,
            stats.saved_hangs,
            stats.instances
        );
    } else {
        out.push_str("stats: unavailable\n");
    }
    let _ = writeln!(
        out,
        "coverage: instance={} points={} latest_edges={}",
        snapshot.coverage.instance.as_deref().unwrap_or("none"),
        snapshot.coverage.points.len(),
        snapshot.coverage.latest_edges.unwrap_or(0)
    );

    out.push_str("groups:\n");
    if snapshot.groups.is_empty() {
        out.push_str("  (none)\n");
    }
    for group in &snapshot.groups {
        let hash = group.stack_hash.get(..12).unwrap_or(&group.stack_hash);
        let _ = writeln!(
            out,
            "  [{}] severity={} primitive={} crashes={} security_relevant={} hash={} summary={}",
            group.representative_id,
            group.classification.severity.as_str(),
            group.primitive,
            group.crash_count,
            if group.security_relevant { "yes" } else { "no" },
            hash,
            group.summary
        );
    }

    out.push_str("unkeyed:\n");
    if snapshot.unkeyed.is_empty() {
        out.push_str("  (none)\n");
    }
    for crash in &snapshot.unkeyed {
        let _ = writeln!(
            out,
            "  crash={} severity={} input={} summary={}",
            crash.crash_id,
            crash.classification.severity.as_str(),
            crash.input_size,
            crash.summary
        );
    }

    out.push_str("notices:\n");
    if snapshot.notices.is_empty() {
        out.push_str("  (none)\n");
    }
    for notice in &snapshot.notices {
        let _ = writeln!(out, "  {}: {}", notice.code.as_str(), notice.message);
    }
    out
}

#[must_use]
pub fn render_coverage(snapshot: &Snapshot) -> String {
    let mut out = String::new();
    let campaign = &snapshot.campaign;
    let totals = &snapshot.totals;
    let _ = writeln!(
        out,
        "campaign: {} target={} status={} provenance={}",
        campaign.id,
        campaign.target,
        campaign.status.as_str(),
        campaign.provenance.as_str()
    );
    let _ = writeln!(
        out,
        "coverage: instance={} points={} latest_edges={}",
        snapshot.coverage.instance.as_deref().unwrap_or("none"),
        snapshot.coverage.points.len(),
        snapshot.coverage.latest_edges.unwrap_or(0)
    );
    let _ = writeln!(
        out,
        "crashes={} groups={} unkeyed={}",
        totals.crashes, totals.groups, totals.unkeyed
    );
    if let Some(stats) = &snapshot.stats {
        let _ = writeln!(
            out,
            "stats: execs={} edges={} saved_crashes={} saved_hangs={} instances={}",
            stats.execs_done,
            stats.edges_found,
            stats.saved_crashes,
            stats.saved_hangs,
            stats.instances
        );
    } else {
        out.push_str("stats: unavailable\n");
    }
    out.push_str("points:\n");
    if snapshot.coverage.points.is_empty() {
        out.push_str("  (none)\n");
    }
    for point in &snapshot.coverage.points {
        let _ = writeln!(
            out,
            "  t={} edges={} execs={}",
            point.relative_time, point.edges_found, point.total_execs
        );
    }
    out.push_str("notices:\n");
    if snapshot.notices.is_empty() {
        out.push_str("  (none)\n");
    }
    for notice in &snapshot.notices {
        let _ = writeln!(out, "  {}: {}", notice.code.as_str(), notice.message);
    }
    out
}
