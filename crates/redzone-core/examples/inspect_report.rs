use std::env;
use std::error::Error;
use std::fs;

use redzone_core::SanitizerReport;
use redzone_core::hash::stack_hash;

fn main() -> Result<(), Box<dyn Error>> {
    let Some(path) = env::args().nth(1) else {
        return Err("usage: inspect_report <report.txt>".into());
    };
    let raw = fs::read_to_string(&path)?;
    let report = SanitizerReport::parse(&raw);
    let access = report.access();

    println!("kind: {}", report.kind.as_str());
    println!("class: {}", report.class);
    println!("access: {access:?}");
    println!("fault_address: {:?}", report.fault_address);
    println!("frames: {}", report.frames.len());
    println!("stack_hash: {:?}", stack_hash(&report));

    Ok(())
}
