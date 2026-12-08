use std::env;
use std::error::Error;
use std::path::PathBuf;
use std::time::Duration;

use redzone_fuzz::{BenchOptions, run_bench};

fn main() -> Result<(), Box<dyn Error>> {
    let before = PathBuf::from(
        env::args()
            .nth(1)
            .ok_or("usage: bench_smoke <before> <after> <seeds> [trials] [seconds]")?,
    );
    let after = PathBuf::from(env::args().nth(2).ok_or("missing after binary")?);
    let seeds = PathBuf::from(env::args().nth(3).ok_or("missing seeds directory")?);
    let trials: usize = env::args()
        .nth(4)
        .unwrap_or_else(|| "3".to_owned())
        .parse()?;
    let seconds: u64 = env::args()
        .nth(5)
        .unwrap_or_else(|| "1".to_owned())
        .parse()?;

    let mut options = BenchOptions::new(&before, &after, &seeds);
    options.trials = trials;
    options.trial_duration = Duration::from_secs(seconds);
    options.env = vec![
        ("AFL_SKIP_CPUFREQ".to_owned(), "1".to_owned()),
        ("AFL_NO_AFFINITY".to_owned(), "1".to_owned()),
        (
            "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES".to_owned(),
            "1".to_owned(),
        ),
        ("AFL_NO_UI".to_owned(), "1".to_owned()),
    ];

    let report = run_bench(&options)?;
    print!("{}", report.to_text());
    Ok(())
}
