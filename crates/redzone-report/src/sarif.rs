use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::advisory::Advisory;
use crate::error::ReportError;

pub fn render_sarif(advisories: &[&Advisory]) -> Result<String, ReportError> {
    let mut rules: Vec<Value> = Vec::new();
    let mut rule_indices: BTreeMap<String, usize> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::new();
    let mut omitted = 0_usize;

    for advisory in advisories {
        let Some(frame) = target_frame(advisory) else {
            omitted += 1;
            continue;
        };
        let rule = rule_for(advisory);
        let rule_index = ensure_rule(&mut rules, &mut rule_indices, &rule);
        results.push(result_for(advisory, &rule, rule_index, frame));
    }

    let notifications = omission_notifications(omitted);
    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "redzone",
                    "semanticVersion": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "toolExecutionNotifications": notifications
            }],
            "results": results
        }]
    });

    Ok(serde_json::to_string_pretty(&sarif)?)
}

struct SarifRule {
    id: String,
    name: String,
    description: String,
    cwe: Option<u32>,
    level: &'static str,
}

fn target_frame(advisory: &Advisory) -> Option<&redzone_core::Frame> {
    if !advisory.is_disclosable() {
        return None;
    }
    let frame = advisory.frames.first()?;
    if frame.file.is_some() && frame.line.is_some() {
        Some(frame)
    } else {
        None
    }
}

fn rule_for(advisory: &Advisory) -> SarifRule {
    match &advisory.cwe {
        Some(cwe) => SarifRule {
            id: format!("CWE-{}", cwe.id),
            name: format!("CWE-{}", cwe.id),
            description: cwe.title.clone(),
            cwe: Some(cwe.id),
            level: sarif_level(advisory),
        },
        None => SarifRule {
            id: "REDZONE-UNMAPPED".to_owned(),
            name: "REDZONE-UNMAPPED".to_owned(),
            description: "Unmapped bug class".to_owned(),
            cwe: None,
            level: sarif_level(advisory),
        },
    }
}

fn ensure_rule(
    rules: &mut Vec<Value>,
    rule_indices: &mut BTreeMap<String, usize>,
    rule: &SarifRule,
) -> usize {
    if let Some(index) = rule_indices.get(&rule.id) {
        return *index;
    }
    let index = rules.len();
    rules.push(json!({
        "id": rule.id.as_str(),
        "name": rule.name.as_str(),
        "shortDescription": { "text": rule.description.as_str() },
        "fullDescription": { "text": rule.description.as_str() },
        "defaultConfiguration": { "level": rule.level },
        "properties": {
            "tags": ["security"],
            "cwe": rule.cwe
        }
    }));
    rule_indices.insert(rule.id.clone(), index);
    index
}

fn result_for(
    advisory: &Advisory,
    rule: &SarifRule,
    rule_index: usize,
    frame: &redzone_core::Frame,
) -> Value {
    let file = frame.file.as_deref().unwrap_or("<unknown>");
    let line = frame.line.unwrap_or(0);
    let column = frame.column.unwrap_or(1);
    json!({
        "ruleId": rule.id.as_str(),
        "ruleIndex": rule_index,
        "level": sarif_level(advisory),
        "message": { "text": advisory.summary.as_str() },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": { "uri": file },
                "region": {
                    "startLine": line,
                    "startColumn": column
                }
            }
        }],
        "partialFingerprints": {
            "redzoneStackHash": advisory.stack_hash.as_str()
        },
        "properties": {
            "severity": advisory.severity().as_str(),
            "decidedBy": advisory.decided_by().as_str(),
            "securityRelevant": advisory.security_relevant,
            "target": advisory.target.as_str(),
            "cwe": rule.cwe
        }
    })
}

fn omission_notifications(omitted: usize) -> Value {
    if omitted == 0 {
        return json!([]);
    }
    json!([{
        "level": "note",
        "message": {
            "text": format!(
                "{omitted} advisory(ies) omitted from SARIF because they are not disclosable or \
                 lack a symbolized in-tree frame."
            )
        }
    }])
}

fn sarif_level(advisory: &Advisory) -> &'static str {
    match advisory.severity() {
        redzone_triage::Severity::Exploitable | redzone_triage::Severity::ProbablyExploitable => {
            "error"
        }
        redzone_triage::Severity::InfoLeak => "warning",
        redzone_triage::Severity::NotExploitable
        | redzone_triage::Severity::Undefined
        | redzone_triage::Severity::Unknown => "note",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redzone_core::hash::stack_hash;
    use redzone_core::{Crash, SanitizerReport, TreeProvenance, group_crashes};

    const OOB_WRITE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_write.txt"
    ));
    const OOB_READ: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../redzone-core/tests/fixtures/asan_oob_read.txt"
    ));

    fn advisory(raw: &str, id: i64, tree: TreeProvenance) -> Advisory {
        let report = SanitizerReport::parse(raw);
        let crashes = vec![Crash {
            id,
            campaign_id: 1,
            input: b"seed".to_vec(),
            sanitizer_report: raw.to_owned(),
            stack_hash: stack_hash(&report),
        }];
        let groups = group_crashes(&crashes);
        Advisory::draft("libpng", &groups[0], tree).unwrap()
    }

    #[test]
    fn sarif_contains_cwe_rules_and_top_frame_locations() {
        let write = advisory(OOB_WRITE, 1, TreeProvenance::Field);
        let read = advisory(OOB_READ, 2, TreeProvenance::Field);
        let sarif: Value = serde_json::from_str(&render_sarif(&[&write, &read]).unwrap()).unwrap();

        assert_eq!(sarif["version"], "2.1.0");
        let run = &sarif["runs"][0];
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["ruleId"], "CWE-787");
        assert_eq!(results[1]["ruleId"], "CWE-125");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[1]["level"], "warning");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            7
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["startColumn"],
            16
        );
        assert!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .ends_with("asan_oob_write.c")
        );
        assert_eq!(
            results[0]["partialFingerprints"]["redzoneStackHash"],
            write.stack_hash
        );
    }

    #[test]
    fn benchmark_advisories_are_omitted_from_sarif() {
        let field = advisory(OOB_WRITE, 1, TreeProvenance::Field);
        let benchmark = advisory(OOB_READ, 2, TreeProvenance::Benchmark);
        let sarif: Value =
            serde_json::from_str(&render_sarif(&[&field, &benchmark]).unwrap()).unwrap();
        let run = &sarif["runs"][0];
        assert_eq!(run["results"].as_array().unwrap().len(), 1);
        let notifications = run["invocations"][0]["toolExecutionNotifications"]
            .as_array()
            .unwrap();
        assert_eq!(notifications.len(), 1);
        assert!(
            notifications[0]["message"]["text"]
                .as_str()
                .unwrap()
                .contains("1 advisory")
        );
    }

    #[test]
    fn empty_input_produces_a_valid_empty_sarif_run() {
        let sarif: Value = serde_json::from_str(&render_sarif(&[]).unwrap()).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert!(sarif["runs"][0]["results"].as_array().unwrap().is_empty());
    }
}
