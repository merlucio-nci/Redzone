use std::env;
use std::error::Error;
use std::fs;

use redzone_core::SanitizerReport;
use redzone_triage::classify;

fn main() -> Result<(), Box<dyn Error>> {
    let Some(path) = env::args().nth(1) else {
        return Err("usage: classify_report <report.txt>".into());
    };
    let raw = fs::read_to_string(&path)?;
    let report = SanitizerReport::parse(&raw);
    let classification = classify(&report);

    println!("severity: {}", classification.severity);
    println!("decided_by: {}", classification.decided_by);
    println!("short_description: {}", classification.short_description);
    println!("reason: {}", classification.reason);
    if let Some(casr) = &classification.casr {
        println!("casr: {} / {}", casr.severity, casr.short_description);
    }

    Ok(())
}
