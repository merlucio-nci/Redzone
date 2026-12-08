use std::env;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

use redzone_fuzz::{CminOptions, TminOptions, cmin, minimize_input};

fn main() -> Result<(), Box<dyn Error>> {
    let target = PathBuf::from(
        env::args()
            .nth(1)
            .ok_or("usage: corpus_tools <target> <seeds> <workdir> <crash-input>")?,
    );
    let seeds = PathBuf::from(env::args().nth(2).ok_or("missing seeds directory")?);
    let workdir = PathBuf::from(env::args().nth(3).ok_or("missing work directory")?);
    let crash = PathBuf::from(env::args().nth(4).ok_or("missing crash input")?);
    fs::create_dir_all(&workdir)?;

    let cmin_output = workdir.join("cmin");
    if cmin_output.exists() {
        fs::remove_dir_all(&cmin_output)?;
    }
    let mut cmin_options = CminOptions::new(&target, &seeds, &cmin_output);
    cmin_options.env = afl_env();
    let cmin_result = cmin(&cmin_options)?;
    println!(
        "cmin: {} -> {} files in {}",
        cmin_result.input_count,
        cmin_result.output_count,
        cmin_result.output.display()
    );

    let tmin_output = workdir.join("tmin");
    if tmin_output.exists() {
        fs::remove_file(&tmin_output)?;
    }
    let mut tmin_options = TminOptions::new(&target, &crash, &tmin_output);
    tmin_options.env = afl_env();
    let tmin_result = minimize_input(&tmin_options)?;
    println!(
        "tmin: {} -> {} bytes in {}",
        tmin_result.input_size,
        tmin_result.output_size,
        tmin_result.output.display()
    );

    Ok(())
}

fn afl_env() -> Vec<(String, String)> {
    vec![
        ("AFL_SKIP_CPUFREQ".to_owned(), "1".to_owned()),
        ("AFL_NO_AFFINITY".to_owned(), "1".to_owned()),
        (
            "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES".to_owned(),
            "1".to_owned(),
        ),
        ("AFL_NO_UI".to_owned(), "1".to_owned()),
    ]
}
