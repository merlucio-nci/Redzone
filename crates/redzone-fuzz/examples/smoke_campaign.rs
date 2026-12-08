use std::env;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::time::Duration;

use redzone_fuzz::{
    AflOptions, DEFAULT_DICTIONARY_ROOT, load_coverage, run_campaign, select_dictionaries,
};

fn main() -> Result<(), Box<dyn Error>> {
    let target = env::args()
        .nth(1)
        .ok_or("usage: smoke_campaign <target> <seeds> <findings> [seconds] [instances]")?;
    let seeds = env::args().nth(2).ok_or("missing seeds directory")?;
    let findings = env::args().nth(3).ok_or("missing findings directory")?;
    let seconds: u64 = env::args()
        .nth(4)
        .unwrap_or_else(|| "5".to_owned())
        .parse()?;
    let instances: usize = env::args()
        .nth(5)
        .unwrap_or_else(|| "2".to_owned())
        .parse()?;

    let mut options = AflOptions::new(
        PathBuf::from(target),
        PathBuf::from(&seeds),
        PathBuf::from(&findings),
    );
    options.duration = Duration::from_secs(seconds);
    options.instances = instances;
    options.log_dir = Some(options.findings.join("logs"));
    options.env = vec![
        ("AFL_SKIP_CPUFREQ".to_owned(), "1".to_owned()),
        ("AFL_NO_AFFINITY".to_owned(), "1".to_owned()),
        (
            "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES".to_owned(),
            "1".to_owned(),
        ),
        ("AFL_NO_UI".to_owned(), "1".to_owned()),
    ];

    if let Ok(selection) =
        select_dictionaries(Path::new(&seeds), Path::new(DEFAULT_DICTIONARY_ROOT))
    {
        options.dictionaries = selection.paths;
        if let Some(warning) = selection.warning {
            eprintln!("dictionary: {warning}");
        }
    }

    let run = run_campaign(&options)?;
    println!(
        "campaign: {} instance(s), {}s, stopped_by_signal={}",
        run.instances, seconds, run.stopped_by_signal
    );
    if let Some(stats) = run.stats {
        println!(
            "stats: execs={} edges={} crashes={} hangs={} execs/sec={:.2}",
            stats.execs_done,
            stats.edges_found,
            stats.saved_crashes,
            stats.saved_hangs,
            stats.execs_per_sec
        );
    } else {
        println!("stats: unavailable");
    }
    println!("replayed crashes: {}", run.crashes.len());
    for crash in &run.crashes {
        println!(
            "  {} reproduced={} timed_out={} hash={}",
            crash.source_path.display(),
            crash.reproduced,
            crash.timed_out,
            crash.stack_hash.as_deref().unwrap_or("<unkeyed>")
        );
    }

    let curve = load_coverage(&options.findings)?;
    println!(
        "coverage: instance={:?} points={} latest_edges={:?} notice={:?}",
        curve.instance,
        curve.points.len(),
        curve.latest_edges(),
        curve.notice
    );

    Ok(())
}
