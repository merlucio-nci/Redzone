use std::fmt::Write as _;

use chrono::{SecondsFormat, Utc};
use redzone_core::hash::surviving_frames;
use redzone_core::{CrashGroup, Frame, SanitizerReport, TreeProvenance};
use redzone_triage::{Classification, DecidedBy, Severity, assess_group, classify};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cwe::{Cwe, cwe_for_report};
use crate::error::ReportError;
use crate::provenance::{DisclosureStatus, resolve_disclosure, stack_has_benchmark_canary};

pub const PLACEHOLDER_CONTACT: &str = "security@example.invalid";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,

    pub target: String,

    pub summary: String,

    pub stack_hash: String,

    pub cwe: Option<Cwe>,

    pub classification: Classification,

    pub security_relevant: bool,

    pub tree_provenance: TreeProvenance,

    pub disclosure: DisclosureStatus,

    pub frames: Vec<Frame>,

    pub input_sha256: String,

    pub input_size: usize,

    pub minimized: bool,

    pub created_at: String,

    pub contact: Option<String>,

    pub contact_is_placeholder: bool,

    pub notices: Vec<String>,
}

impl Advisory {
    pub fn set_input(&mut self, input: &[u8], minimized: bool) {
        self.input_sha256 = sha256_hex(input);
        self.input_size = input.len();
        self.minimized = minimized;
        if minimized {
            self.notices
                .retain(|notice| !notice.contains("unminimized crashing input"));
        }
    }

    pub fn draft(
        target: &str,
        group: &CrashGroup<'_>,
        tree: TreeProvenance,
    ) -> Result<Self, ReportError> {
        let representative = group.representative().ok_or(ReportError::EmptyGroup)?;
        let stack_hash = group
            .stack_hash()
            .ok_or(ReportError::UnkeyedCrash {
                crash_id: representative.id,
            })?
            .to_owned();

        let reports: Vec<SanitizerReport> =
            group.crashes.iter().map(|crash| crash.report()).collect();
        let report_refs: Vec<&SanitizerReport> = reports.iter().collect();
        let report = report_refs
            .first()
            .copied()
            .ok_or(ReportError::EmptyGroup)?;

        let classification = classify(report);
        let cwe = cwe_for_report(report);
        let security_relevant = assess_group(&report_refs).security_relevant;
        let stack_canary = stack_has_benchmark_canary(&report_refs);
        let disclosure = resolve_disclosure(tree, stack_canary);
        let frames: Vec<Frame> = surviving_frames(report)
            .into_iter()
            .take(5)
            .cloned()
            .collect();
        let input_sha256 = sha256_hex(&representative.input);
        let summary = summary_for(target, report, &frames);
        let id = format!(
            "REDZONE-{}",
            stack_hash
                .get(..12)
                .unwrap_or(&stack_hash)
                .to_ascii_uppercase()
        );
        let created_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let notices = build_notices(
            tree,
            &disclosure,
            &classification,
            cwe.as_ref(),
            security_relevant,
        );
        let contact = if disclosure.disclosable {
            Some(PLACEHOLDER_CONTACT.to_owned())
        } else {
            None
        };
        let contact_is_placeholder = contact.is_some();

        Ok(Self {
            id,
            target: target.to_owned(),
            summary,
            stack_hash,
            cwe,
            classification,
            security_relevant,
            tree_provenance: tree,
            disclosure,
            frames,
            input_sha256,
            input_size: representative.input.len(),
            minimized: false,
            created_at,
            contact,
            contact_is_placeholder,
            notices,
        })
    }

    #[must_use]
    pub fn with_contact(mut self, contact: impl Into<String>) -> Self {
        if self.disclosure.disclosable {
            self.contact = Some(contact.into());
            self.contact_is_placeholder = false;
            self.notices
                .retain(|notice| !notice.contains("The contact is a placeholder"));
        }
        self
    }

    #[must_use]
    pub const fn is_disclosable(&self) -> bool {
        self.disclosure.disclosable
    }

    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.classification.severity
    }

    #[must_use]
    pub const fn decided_by(&self) -> DecidedBy {
        self.classification.decided_by
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        self.write_banner(&mut out);
        self.write_header(&mut out);
        self.write_summary_and_impact(&mut out);
        self.write_stack_trace(&mut out);
        self.write_reproducer(&mut out);
        self.write_disclosure(&mut out);
        self.write_notices(&mut out);
        out
    }

    fn write_banner(&self, out: &mut String) {
        if let Some(banner) = &self.disclosure.banner {
            let _ = writeln!(out, "> **{banner}**\n");
        }
    }

    fn write_header(&self, out: &mut String) {
        let _ = writeln!(out, "# {}\n", self.summary);
        let _ = writeln!(out, "**Advisory ID:** `{}`  ", self.id);
        let _ = writeln!(out, "**Status:** DRAFT - no advisory was filed  ");
        let _ = writeln!(out, "**Target:** `{}`  ", self.target);
        let _ = writeln!(out, "**Stack hash:** `{}`  ", self.stack_hash);
        let _ = writeln!(
            out,
            "**Provenance:** {}  ",
            provenance_label(self.tree_provenance)
        );
        let cwe_label = self.cwe.as_ref().map_or_else(
            || "Unknown".to_owned(),
            |cwe| format!("{}: {}", cwe.id_string(), cwe.title),
        );
        let _ = writeln!(out, "**CWE:** {cwe_label}  ");
        let _ = writeln!(
            out,
            "**Severity:** {} (decided by {})  ",
            self.classification.severity, self.classification.decided_by
        );
        let _ = writeln!(
            out,
            "**Security relevant:** {}  ",
            if self.security_relevant { "yes" } else { "no" }
        );
        let _ = writeln!(
            out,
            "**Disclosure:** {}  ",
            if self.disclosure.disclosable {
                "DISCLOSABLE DRAFT"
            } else {
                "NOT DISCLOSABLE"
            }
        );
    }

    fn write_summary_and_impact(&self, out: &mut String) {
        let _ = writeln!(out, "\n## Summary\n\n{}", self.summary);
        let _ = writeln!(
            out,
            "\n## Affected versions\n\nUnknown. This advisory was produced from fuzzing a single \
             build; an affected version range cannot be proven from that evidence."
        );
        let _ = writeln!(
            out,
            "\n## Severity and impact\n\n- Severity: `{}`\n- Decided by: `{}`\n- CVSS: Unknown; no \
             score is guessed.\n- Attacker reachability: Unknown.\n\n{}",
            self.classification.severity,
            self.classification.decided_by,
            self.classification.reason
        );
    }

    fn write_stack_trace(&self, out: &mut String) {
        let _ = writeln!(out, "\n## Stack trace\n\n```text");
        for (index, frame) in self.frames.iter().enumerate() {
            let file = frame.file.as_deref().unwrap_or("<unknown>");
            let line = frame.line.unwrap_or(0);
            let column = frame
                .column
                .map_or_else(String::new, |column| format!(":{column}"));
            let _ = writeln!(out, "#{index} {} {file}:{line}{column}", frame.function);
        }
        let _ = writeln!(out, "```");
    }

    fn write_reproducer(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "\n## Reproducer\n\n- `poc.bin`: {} bytes, SHA-256 `{}`\n- Run `./reproduce.sh \
             <target-binary>` from this directory.\n- `report.txt` contains the original sanitizer \
             report.\n- Minimized: {}",
            self.input_size,
            self.input_sha256,
            if self.minimized {
                "yes"
            } else {
                "no (raw crashing input)"
            }
        );
    }

    fn write_disclosure(&self, out: &mut String) {
        let _ = writeln!(out, "\n## Disclosure");
        if self.disclosure.disclosable {
            let _ = writeln!(
                out,
                "\nThis is a draft. No advisory was filed. Coordinate with the vendor before \
                 publishing."
            );
            if let Some(contact) = &self.contact {
                let qualifier = if self.contact_is_placeholder {
                    " (placeholder; replace with `--contact` before filing)"
                } else {
                    ""
                };
                let _ = writeln!(out, "\n**Contact:** `{contact}`{qualifier}");
            }
        } else {
            let _ = writeln!(
                out,
                "\nFiling routes and contacts are omitted because the two-arm provenance guard \
                 marked this advisory NOT DISCLOSABLE."
            );
        }
    }

    fn write_notices(&self, out: &mut String) {
        let _ = writeln!(out, "\n## Notices\n");
        for notice in &self.notices {
            let _ = writeln!(out, "- {notice}");
        }
        let _ = writeln!(
            out,
            "\n---\nGenerated by redzone-report. Unprovable fields are marked unknown; no advisory \
             was filed automatically."
        );
    }

    pub fn to_json(&self) -> Result<String, ReportError> {
        let frames = serde_json::to_value(&self.frames)?;
        let classification = serde_json::to_value(&self.classification)?;
        let cwe = self.cwe.as_ref().map(|cwe| {
            serde_json::json!({
                "id": cwe.id,
                "title": cwe.title,
            })
        });
        let arms: Vec<&str> = self
            .disclosure
            .arms
            .iter()
            .map(|arm| arm.as_str())
            .collect();
        let contact = self.contact.as_ref().map(|contact| {
            serde_json::json!({
                "email": contact,
                "placeholder": self.contact_is_placeholder,
            })
        });

        let redzone = serde_json::json!({
            "target": self.target,
            "stack_hash": self.stack_hash,
            "cwe": cwe,
            "classification": classification,
            "security_relevant": self.security_relevant,
            "provenance": self.tree_provenance.as_str(),
            "provenance_arms": arms,
            "disclosable": self.disclosure.disclosable,
            "disclosure_banner": self.disclosure.banner,
            "frames": frames,
            "reproducer": {
                "input_size": self.input_size,
                "sha256": self.input_sha256,
                "minimized": self.minimized,
            },
            "affects": {
                "versions": "unknown",
                "cvss": serde_json::Value::Null,
                "reachability": "unknown",
            },
            "contact": contact,
            "notices": self.notices,
            "created_at": self.created_at,
        });

        let summary = if self.disclosure.disclosable {
            self.summary.clone()
        } else {
            format!("[NOT DISCLOSABLE] {}", self.summary)
        };

        let osv = serde_json::json!({
            "schema_version": "1.6.0",
            "id": self.id,
            "modified": self.created_at,
            "published": self.created_at,
            "summary": summary,
            "details": self.to_markdown(),
            "affected": [{
                "package": {
                    "name": self.target,
                    "ecosystem": "GIT"
                }
            }],
            "references": [],
            "database_specific": {
                "redzone": redzone
            }
        });

        Ok(serde_json::to_string_pretty(&osv)?)
    }
}

fn summary_for(target: &str, report: &SanitizerReport, frames: &[Frame]) -> String {
    let class = report.class.to_string();
    if let Some(frame) = frames.first() {
        let file = frame.file.as_deref().unwrap_or("<unknown>");
        let line = frame.line.unwrap_or(0);
        format!("{target}: {class} in {} ({file}:{line})", frame.function)
    } else {
        format!("{target}: {class}")
    }
}

fn provenance_label(tree: TreeProvenance) -> &'static str {
    match tree {
        TreeProvenance::Field => "field",
        TreeProvenance::Benchmark => "benchmark",
        TreeProvenance::Unknown => "unknown",
    }
}

fn build_notices(
    tree: TreeProvenance,
    disclosure: &DisclosureStatus,
    classification: &Classification,
    cwe: Option<&Cwe>,
    security_relevant: bool,
) -> Vec<String> {
    let mut notices = vec![
        "Affected versions are unknown: fuzzing a single build cannot prove a version range."
            .to_owned(),
        "CVSS is not assigned; no score is guessed.".to_owned(),
        "Attacker reachability is unknown.".to_owned(),
        "poc.bin is the unminimized crashing input; run `redzone minimize` before filing."
            .to_owned(),
    ];

    if tree == TreeProvenance::Unknown {
        notices.push(
            "Target provenance is unknown; verify this is not a synthetic benchmark before \
             disclosure."
                .to_owned(),
        );
    }
    if !disclosure.disclosable {
        notices.push(
            "This advisory is NOT DISCLOSABLE because a synthetic benchmark canary was detected."
                .to_owned(),
        );
    }
    if cwe.is_none() {
        notices.push("No CWE mapping is available for this bug class.".to_owned());
    }
    if classification.severity == Severity::Unknown {
        notices.push(
            "Triage could not classify this crash; review the raw report manually.".to_owned(),
        );
    }
    if !security_relevant {
        notices.push(
            "Group-level near-null rule: all crashes share a consistent small offset; this is \
             likely a null dereference, not an attacker-influenced fault."
                .to_owned(),
        );
    }
    if disclosure.disclosable {
        notices.push(
            "The contact is a placeholder; replace it with --contact before filing.".to_owned(),
        );
    }

    notices
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provenance::ProvenanceArm;
    use redzone_core::hash::stack_hash;
    use redzone_core::{Crash, CrashId, GroupKey, group_crashes};

    const OOB_WRITE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_write.txt"
    ));
    const UNSYMBOLIZED: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/unsymbolized.txt"
    ));

    fn crash(raw: &str, id: CrashId, input: &[u8]) -> Crash {
        let report = SanitizerReport::parse(raw);
        Crash {
            id,
            campaign_id: 1,
            input: input.to_vec(),
            sanitizer_report: raw.to_owned(),
            stack_hash: stack_hash(&report),
        }
    }

    fn draft(raw: &str, tree: TreeProvenance) -> Advisory {
        let crashes = vec![crash(raw, 1, b"seed")];
        let groups = group_crashes(&crashes);
        Advisory::draft("libpng", &groups[0], tree).unwrap()
    }

    fn with_stack_canary(raw: &str) -> String {
        raw.replacen(
            "    #1 ",
            "    #1 0x0 in magma_log /src/magma.c:1:1\n    #2 ",
            1,
        )
    }

    #[test]
    fn drafts_a_disclosable_advisory_from_real_evidence() {
        let advisory = draft(OOB_WRITE, TreeProvenance::Field);
        assert!(advisory.id.starts_with("REDZONE-"));
        assert_eq!(advisory.stack_hash.len(), 64);
        assert_eq!(advisory.cwe.as_ref().unwrap().id, 787);
        assert_eq!(advisory.classification.severity, Severity::Exploitable);
        assert_eq!(advisory.frames[0].function, "oob_write");
        assert_eq!(advisory.input_size, 4);
        assert_eq!(advisory.input_sha256.len(), 64);
        assert!(advisory.is_disclosable());
        assert!(advisory.contact_is_placeholder);
        assert_eq!(advisory.contact.as_deref(), Some(PLACEHOLDER_CONTACT));
        assert!(!advisory.minimized);
        assert!(
            advisory
                .notices
                .iter()
                .any(|notice| notice.contains("Affected versions"))
        );
        assert!(advisory.to_markdown().contains("Affected versions"));
        assert!(advisory.to_markdown().contains("CWE-787"));
        assert!(advisory.to_markdown().contains("DISCLOSABLE DRAFT"));
        assert!(advisory.to_markdown().contains("security@example.invalid"));
    }

    #[test]
    fn minimized_input_clears_the_unminimized_notice() {
        let mut advisory = draft(OOB_WRITE, TreeProvenance::Field);
        assert!(
            advisory
                .notices
                .iter()
                .any(|notice| notice.contains("unminimized crashing input"))
        );
        advisory.set_input(b"MIN", true);
        assert!(advisory.minimized);
        assert_eq!(advisory.input_size, 3);
        assert!(
            !advisory
                .notices
                .iter()
                .any(|notice| notice.contains("unminimized crashing input"))
        );
        assert!(
            !advisory
                .to_markdown()
                .contains("unminimized crashing input")
        );
    }

    #[test]
    fn benchmark_tree_provenance_blocks_disclosure() {
        let advisory = draft(OOB_WRITE, TreeProvenance::Benchmark);
        assert!(!advisory.is_disclosable());
        assert_eq!(advisory.disclosure.arms, vec![ProvenanceArm::Tree]);
        assert!(
            advisory
                .disclosure
                .banner
                .as_deref()
                .unwrap()
                .contains("NOT DISCLOSABLE")
        );
        assert!(advisory.contact.is_none());
        let markdown = advisory.to_markdown();
        assert!(markdown.starts_with("> **NOT DISCLOSABLE"));
        assert!(markdown.contains("Filing routes and contacts are omitted"));
        assert!(!markdown.contains("security@example.invalid"));

        let json: serde_json::Value = serde_json::from_str(&advisory.to_json().unwrap()).unwrap();
        assert!(
            json["summary"]
                .as_str()
                .unwrap()
                .starts_with("[NOT DISCLOSABLE]")
        );
        assert_eq!(json["database_specific"]["redzone"]["disclosable"], false);
        assert!(
            json["database_specific"]["redzone"]["disclosure_banner"]
                .as_str()
                .unwrap()
                .contains("NOT DISCLOSABLE")
        );
    }

    #[test]
    fn stack_canary_blocks_disclosure_even_for_field_provenance() {
        let raw = with_stack_canary(OOB_WRITE);
        let advisory = draft(&raw, TreeProvenance::Field);
        assert!(!advisory.is_disclosable());
        assert_eq!(advisory.disclosure.arms, vec![ProvenanceArm::Stack]);
        assert!(advisory.to_markdown().contains("stack frame"));
    }

    #[test]
    fn both_arms_are_reported() {
        let raw = with_stack_canary(OOB_WRITE);
        let advisory = draft(&raw, TreeProvenance::Benchmark);
        assert_eq!(
            advisory.disclosure.arms,
            vec![ProvenanceArm::Tree, ProvenanceArm::Stack]
        );
        assert!(
            advisory
                .disclosure
                .banner
                .as_deref()
                .unwrap()
                .contains("both")
        );
    }

    #[test]
    fn unknown_provenance_is_recorded_as_a_notice() {
        let advisory = draft(OOB_WRITE, TreeProvenance::Unknown);
        assert!(advisory.is_disclosable());
        assert!(
            advisory
                .notices
                .iter()
                .any(|notice| notice.contains("provenance is unknown"))
        );
    }

    #[test]
    fn unkeyed_crash_cannot_be_bundled() {
        let crashes = vec![crash(UNSYMBOLIZED, 7, b"x")];
        let groups = group_crashes(&crashes);
        assert!(groups[0].is_unkeyed());
        let error = Advisory::draft("libpng", &groups[0], TreeProvenance::Field).unwrap_err();
        assert!(matches!(error, ReportError::UnkeyedCrash { crash_id: 7 }));
    }

    #[test]
    fn empty_group_is_a_named_error() {
        let group = CrashGroup {
            key: GroupKey::StackHash("abc".to_owned()),
            crashes: Vec::new(),
        };
        let error = Advisory::draft("libpng", &group, TreeProvenance::Field).unwrap_err();
        assert!(matches!(error, ReportError::EmptyGroup));
    }

    #[test]
    fn osv_json_never_invents_versions_or_cvss() {
        let advisory = draft(OOB_WRITE, TreeProvenance::Field);
        let json: serde_json::Value = serde_json::from_str(&advisory.to_json().unwrap()).unwrap();
        assert_eq!(json["schema_version"], "1.6.0");
        assert_eq!(json["affected"][0]["package"]["name"], "libpng");
        assert!(json["affected"][0].get("ranges").is_none());
        assert_eq!(
            json["database_specific"]["redzone"]["affects"]["versions"],
            "unknown"
        );
        assert!(json["database_specific"]["redzone"]["affects"]["cvss"].is_null());
        assert_eq!(
            json["database_specific"]["redzone"]["affects"]["reachability"],
            "unknown"
        );
    }

    #[test]
    fn with_contact_replaces_the_placeholder() {
        let advisory = draft(OOB_WRITE, TreeProvenance::Field).with_contact("security@example.org");
        assert_eq!(advisory.contact.as_deref(), Some("security@example.org"));
        assert!(!advisory.contact_is_placeholder);
        assert!(advisory.to_markdown().contains("security@example.org"));
    }
}
