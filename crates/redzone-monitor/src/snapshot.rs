use std::path::Path;

use redzone_autopsy::{inspect_binary, parse_heap};
use redzone_core::hash::surviving_frames;
use redzone_core::{CampaignId, Crash, CrashGroup, Store};
use redzone_fuzz::{CoverageCurve, CoverageNotice, collect_stats, combine_stats, load_coverage};
use redzone_triage::{
    Classification, DecidedBy as TriageDecidedBy, Severity as TriageSeverity, assess_group,
    classify,
};

use crate::error::MonitorError;
use crate::model::{
    BugGroup, CampaignStatus, CampaignView, ClassificationView, CoveragePointView, CoverageView,
    DecidedBy, FrameView, HardeningView, Notice, NoticeCode, POC_PREVIEW_LIMIT, Provenance,
    Severity, Snapshot, StatsView, Totals, UnkeyedCrashView,
};

impl Snapshot {
    pub fn read(
        store: &Store,
        campaign_id: CampaignId,
        findings: &Path,
    ) -> Result<Self, MonitorError> {
        let campaign = store
            .campaign(campaign_id)
            .map_err(MonitorError::from_store)?;
        let crashes = store
            .crashes_for_campaign(campaign_id)
            .map_err(MonitorError::from_store)?;
        let groups = redzone_core::group_crashes(&crashes);
        let (keyed, unkeyed) = build_groups(&groups);
        let findings_exists = findings.is_dir();
        let mut notices = Vec::new();
        let stats = load_stats(findings, findings_exists, &mut notices)?;
        let coverage = load_curve(findings, findings_exists, &mut notices)?;
        add_crash_notices(&crashes, &unkeyed, &mut notices);

        let totals = totals_for(&keyed, &unkeyed, stats.as_ref(), &coverage);
        let target = Path::new(&campaign.target);
        let hardening = target
            .is_file()
            .then(|| inspect_binary(target).ok())
            .flatten()
            .map(|hardening| HardeningView::from(&hardening));
        let campaign = CampaignView {
            id: campaign.id,
            target: campaign.target,
            status: campaign_status(campaign.status),
            provenance: provenance(campaign.tree_provenance),
            created_at: campaign.created_at,
        };

        Ok(Self {
            campaign,
            findings: findings.to_path_buf(),
            stats,
            coverage,
            groups: keyed,
            unkeyed,
            notices,
            totals,
            hardening,
        })
    }
}

fn build_groups(groups: &[CrashGroup<'_>]) -> (Vec<BugGroup>, Vec<UnkeyedCrashView>) {
    let mut keyed = Vec::new();
    let mut unkeyed = Vec::new();
    for group in groups {
        let Some(representative) = group.representative() else {
            continue;
        };
        let reports: Vec<_> = group.crashes.iter().map(|crash| crash.report()).collect();
        let report_refs: Vec<_> = reports.iter().collect();
        let Some(report) = report_refs.first().copied() else {
            continue;
        };
        let raw_classification = classify(report);
        let primitive = raw_classification.primitive.to_string();
        let classification = classification_view(raw_classification);
        let assessment = assess_group(&report_refs);
        let frames: Vec<FrameView> = surviving_frames(report)
            .into_iter()
            .take(5)
            .map(FrameView::from)
            .collect();
        let summary = summary_for(report, &frames);
        let preview = preview(&representative.input);
        let crash_ids = group.crashes.iter().map(|crash| crash.id).collect();
        let heap = parse_heap(&report.raw);
        let heap_summary = heap.chunk_size.map(|_| heap.summary());

        if let Some(stack_hash) = group.stack_hash() {
            keyed.push(BugGroup {
                stack_hash: stack_hash.to_owned(),
                crash_ids,
                crash_count: group.len(),
                representative_id: representative.id,
                input_size: representative.input.len(),
                poc_preview: preview,
                summary,
                classification,
                primitive: primitive.clone(),
                security_relevant: assessment.security_relevant,
                security_reason: assessment.reason,
                heap_summary,
                frames,
            });
        } else {
            unkeyed.push(UnkeyedCrashView {
                crash_id: representative.id,
                input_size: representative.input.len(),
                poc_preview: preview,
                summary,
                classification,
                primitive: primitive.clone(),
                security_relevant: assessment.security_relevant,
                security_reason: assessment.reason,
                heap_summary,
                frames,
            });
        }
    }
    (keyed, unkeyed)
}

fn load_stats(
    findings: &Path,
    findings_exists: bool,
    notices: &mut Vec<Notice>,
) -> Result<Option<StatsView>, MonitorError> {
    if !findings_exists {
        push_notice(
            notices,
            NoticeCode::FindingsMissing,
            format!(
                "Findings directory `{}` does not exist; stats and coverage are unavailable.",
                findings.display()
            ),
        );
        return Ok(None);
    }
    let instance_stats = collect_stats(findings)?;
    if instance_stats.is_empty() {
        push_notice(
            notices,
            NoticeCode::NoFuzzerStats,
            "No instance has written fuzzer_stats yet; the campaign may still be starting.",
        );
        Ok(None)
    } else {
        Ok(Some(StatsView::from(combine_stats(&instance_stats))))
    }
}

fn load_curve(
    findings: &Path,
    findings_exists: bool,
    notices: &mut Vec<Notice>,
) -> Result<CoverageView, MonitorError> {
    let coverage = if findings_exists {
        coverage_view(load_coverage(findings)?)
    } else {
        CoverageView {
            instance: None,
            points: Vec::new(),
            latest_edges: None,
            notice: Some(NoticeCode::NoCurveRecorded),
        }
    };
    if coverage.points.is_empty() {
        push_notice(
            notices,
            NoticeCode::NoCurveRecorded,
            "No coverage curve has been recorded yet.",
        );
    }
    if coverage.notice == Some(NoticeCode::ResumedCampaign) {
        push_notice(
            notices,
            NoticeCode::ResumedCampaign,
            "Coverage dropped between adjacent plot rows; this campaign was resumed.",
        );
    }
    Ok(coverage)
}

fn add_crash_notices(crashes: &[Crash], unkeyed: &[UnkeyedCrashView], notices: &mut Vec<Notice>) {
    if crashes.is_empty() {
        push_notice(
            notices,
            NoticeCode::NoCrashes,
            "No crashes have been harvested for this campaign.",
        );
    }
    if !unkeyed.is_empty() {
        push_notice(
            notices,
            NoticeCode::UnkeyedCrashes,
            format!(
                "{} crash(es) could not be keyed and are reported individually.",
                unkeyed.len()
            ),
        );
    }
}

fn classification_view(classification: Classification) -> ClassificationView {
    ClassificationView {
        severity: severity(classification.severity),
        decided_by: decided_by(classification.decided_by),
        short_description: classification.short_description,
        reason: classification.reason,
    }
}

fn severity(value: TriageSeverity) -> Severity {
    match value {
        TriageSeverity::Exploitable => Severity::Exploitable,
        TriageSeverity::ProbablyExploitable => Severity::ProbablyExploitable,
        TriageSeverity::InfoLeak => Severity::InfoLeak,
        TriageSeverity::NotExploitable => Severity::NotExploitable,
        TriageSeverity::Undefined => Severity::Undefined,
        TriageSeverity::Unknown => Severity::Unknown,
    }
}

fn decided_by(value: TriageDecidedBy) -> DecidedBy {
    match value {
        TriageDecidedBy::Casr => DecidedBy::Casr,
        TriageDecidedBy::Redzone => DecidedBy::Redzone,
    }
}

fn campaign_status(value: redzone_core::CampaignStatus) -> CampaignStatus {
    match value {
        redzone_core::CampaignStatus::Running => CampaignStatus::Running,
        redzone_core::CampaignStatus::Completed => CampaignStatus::Completed,
        redzone_core::CampaignStatus::Stopped => CampaignStatus::Stopped,
        redzone_core::CampaignStatus::Failed => CampaignStatus::Failed,
        redzone_core::CampaignStatus::Unknown => CampaignStatus::Unknown,
    }
}

fn provenance(value: redzone_core::TreeProvenance) -> Provenance {
    match value {
        redzone_core::TreeProvenance::Field => Provenance::Field,
        redzone_core::TreeProvenance::Benchmark => Provenance::Benchmark,
        redzone_core::TreeProvenance::Unknown => Provenance::Unknown,
    }
}

fn coverage_view(curve: CoverageCurve) -> CoverageView {
    let notice = curve.notice.map(|notice| match notice {
        CoverageNotice::NoCurveRecorded => NoticeCode::NoCurveRecorded,
        CoverageNotice::ResumedCampaign => NoticeCode::ResumedCampaign,
    });
    CoverageView {
        instance: curve.instance,
        latest_edges: curve.points.last().map(|point| point.edges_found),
        points: curve
            .points
            .into_iter()
            .map(|point| CoveragePointView {
                relative_time: point.relative_time,
                edges_found: point.edges_found,
                total_execs: point.total_execs,
            })
            .collect(),
        notice,
    }
}

fn summary_for(report: &redzone_core::SanitizerReport, frames: &[FrameView]) -> String {
    let class = report.class.to_string();
    if let Some(frame) = frames.first() {
        let file = frame.file.as_deref().unwrap_or("<unknown>");
        let line = frame.line.unwrap_or(0);
        format!("{class} in {} ({file}:{line})", frame.function)
    } else {
        class
    }
}

fn preview(input: &[u8]) -> Vec<u8> {
    input.iter().take(POC_PREVIEW_LIMIT).copied().collect()
}

fn totals_for(
    groups: &[BugGroup],
    unkeyed: &[UnkeyedCrashView],
    stats: Option<&StatsView>,
    coverage: &CoverageView,
) -> Totals {
    let mut totals = Totals {
        crashes: groups.iter().map(|group| group.crash_count).sum::<usize>() + unkeyed.len(),
        groups: groups.len(),
        unkeyed: unkeyed.len(),
        ..Totals::default()
    };
    for group in groups {
        count_severity(&mut totals, group.classification.severity);
        if group.security_relevant {
            totals.security_relevant_groups += 1;
        }
    }
    for crash in unkeyed {
        count_severity(&mut totals, crash.classification.severity);
    }
    if let Some(stats) = stats {
        totals.execs_done = stats.execs_done;
        totals.saved_crashes = stats.saved_crashes;
        totals.saved_hangs = stats.saved_hangs;
    }
    totals.latest_edges = coverage.latest_edges;
    totals
}

fn count_severity(totals: &mut Totals, severity: Severity) {
    match severity {
        Severity::Exploitable => totals.exploitable += 1,
        Severity::ProbablyExploitable => totals.probably_exploitable += 1,
        Severity::InfoLeak => totals.info_leak += 1,
        Severity::NotExploitable => totals.not_exploitable += 1,
        Severity::Undefined => totals.undefined += 1,
        Severity::Unknown => totals.unknown += 1,
    }
}

fn push_notice(notices: &mut Vec<Notice>, code: NoticeCode, message: impl Into<String>) {
    if !notices.iter().any(|notice| notice.code == code) {
        notices.push(Notice {
            code,
            message: message.into(),
        });
    }
}

impl From<&redzone_core::Frame> for FrameView {
    fn from(frame: &redzone_core::Frame) -> Self {
        Self {
            function: frame.function.clone(),
            file: frame.file.clone(),
            line: frame.line,
            column: frame.column,
        }
    }
}

impl From<redzone_fuzz::CombinedStats> for StatsView {
    fn from(stats: redzone_fuzz::CombinedStats) -> Self {
        Self {
            execs_done: stats.execs_done,
            edges_found: stats.edges_found,
            saved_crashes: stats.saved_crashes,
            saved_hangs: stats.saved_hangs,
            execs_per_sec: stats.execs_per_sec,
            instances: stats.instances,
        }
    }
}
