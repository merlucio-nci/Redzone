use std::env;
use std::error::Error;
use std::fs;

use redzone_core::hash::stack_hash;
use redzone_core::{Crash, SanitizerReport, TreeProvenance, group_crashes};
use redzone_report::{Advisory, render_sarif};

fn main() -> Result<(), Box<dyn Error>> {
    let Some(path) = env::args().nth(1) else {
        return Err("usage: draft_advisory <report.txt> [target]".into());
    };
    let target = env::args()
        .nth(2)
        .unwrap_or_else(|| "example-target".to_owned());
    let raw = fs::read_to_string(path)?;
    let report = SanitizerReport::parse(&raw);
    let hash = stack_hash(&report).ok_or("report has no symbolised stack hash")?;

    let crashes = vec![Crash {
        id: 1,
        campaign_id: 1,
        input: b"example-input".to_vec(),
        sanitizer_report: raw,
        stack_hash: Some(hash),
    }];
    let groups = group_crashes(&crashes);
    let group = groups.first().ok_or("no crash group was produced")?;
    let advisory = Advisory::draft(&target, group, TreeProvenance::Field)?;

    println!("{}", advisory.to_markdown());
    println!("\n--- OSV JSON ---\n{}", advisory.to_json()?);
    println!("\n--- SARIF ---\n{}", render_sarif(&[&advisory])?);

    Ok(())
}
