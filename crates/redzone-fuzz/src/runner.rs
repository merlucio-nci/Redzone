use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use redzone_core::hash::stack_hash;
use redzone_core::{SanitizerKind, SanitizerReport};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::flag;

use crate::dictionary::MAX_DICTIONARIES;
use crate::error::FuzzError;
use crate::stats::{CombinedStats, collect_stats, combine_stats};

pub const MAX_REPORT_BYTES: usize = 4 * 1024 * 1024;

pub const DEFAULT_REPLAY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerSchedule {
    Fast,

    Coe,

    Lin,

    Quad,

    Exploit,

    Rare,
}

impl PowerSchedule {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Coe => "coe",
            Self::Lin => "lin",
            Self::Quad => "quad",
            Self::Exploit => "exploit",
            Self::Rare => "rare",
        }
    }

    #[must_use]
    pub fn default_cycle() -> Vec<Self> {
        vec![
            Self::Fast,
            Self::Coe,
            Self::Lin,
            Self::Quad,
            Self::Exploit,
            Self::Rare,
        ]
    }
}

impl std::fmt::Display for PowerSchedule {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceRole {
    Main,

    Secondary(usize),
}

impl InstanceRole {
    #[must_use]
    pub fn name(self) -> String {
        match self {
            Self::Main => "main".to_owned(),
            Self::Secondary(index) => format!("secondary{index}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AflOptions {
    pub target: PathBuf,

    pub seeds: PathBuf,

    pub findings: PathBuf,

    pub duration: Duration,

    pub instances: usize,

    pub cmplog: Option<PathBuf>,

    pub dictionaries: Vec<PathBuf>,

    pub schedules: Vec<PowerSchedule>,

    pub target_args: Vec<OsString>,

    pub env: Vec<(String, String)>,

    pub log_dir: Option<PathBuf>,

    pub harvest_crashes: bool,

    pub replay_timeout: Duration,

    pub max_report_bytes: usize,

    pub replay_env: Vec<(String, String)>,
}

impl AflOptions {
    #[must_use]
    pub fn new(
        target: impl Into<PathBuf>,
        seeds: impl Into<PathBuf>,
        findings: impl Into<PathBuf>,
    ) -> Self {
        Self {
            target: target.into(),
            seeds: seeds.into(),
            findings: findings.into(),
            duration: Duration::from_secs(60),
            instances: 1,
            cmplog: None,
            dictionaries: Vec::new(),
            schedules: PowerSchedule::default_cycle(),
            target_args: Vec::new(),
            env: Vec::new(),
            log_dir: None,
            harvest_crashes: true,
            replay_timeout: DEFAULT_REPLAY_TIMEOUT,
            max_report_bytes: MAX_REPORT_BYTES,
            replay_env: vec![
                (
                    "ASAN_OPTIONS".to_owned(),
                    "detect_leaks=0:abort_on_error=1:symbolize=1".to_owned(),
                ),
                (
                    "UBSAN_OPTIONS".to_owned(),
                    "print_stacktrace=1:halt_on_error=1".to_owned(),
                ),
            ],
        }
    }

    pub fn validate(&self) -> Result<(), FuzzError> {
        if self.duration.is_zero() {
            return Err(FuzzError::InvalidOptions {
                reason: "duration must be greater than zero".to_owned(),
            });
        }
        if self.instances == 0 {
            return Err(FuzzError::InvalidOptions {
                reason: "at least one AFL++ instance is required".to_owned(),
            });
        }
        if self.dictionaries.len() > MAX_DICTIONARIES {
            return Err(FuzzError::InvalidOptions {
                reason: format!(
                    "AFL++ accepts at most {MAX_DICTIONARIES} dictionaries, but {} were supplied",
                    self.dictionaries.len()
                ),
            });
        }
        if self.schedules.is_empty() {
            return Err(FuzzError::InvalidOptions {
                reason: "at least one power schedule is required".to_owned(),
            });
        }
        if !self.target.is_file() {
            return Err(FuzzError::InvalidOptions {
                reason: format!("target `{}` is not a file", self.target.display()),
            });
        }
        if !self.seeds.is_dir() {
            return Err(FuzzError::NoSeeds {
                path: self.seeds.clone(),
            });
        }
        let seed_count = fs::read_dir(&self.seeds)
            .map_err(|source| FuzzError::io("read seed directory", &self.seeds, source))?
            .count();
        if seed_count == 0 {
            return Err(FuzzError::NoSeeds {
                path: self.seeds.clone(),
            });
        }
        if let Some(cmplog) = &self.cmplog
            && !cmplog.is_file()
        {
            return Err(FuzzError::InvalidOptions {
                reason: format!("cmplog binary `{}` is not a file", cmplog.display()),
            });
        }
        if self.findings.exists() && !self.findings.is_dir() {
            return Err(FuzzError::InvalidOptions {
                reason: format!(
                    "findings path `{}` is not a directory",
                    self.findings.display()
                ),
            });
        }
        Ok(())
    }

    pub fn invocation(&self, role: InstanceRole) -> Result<Vec<OsString>, FuzzError> {
        self.validate()?;
        let duration = self.duration.as_secs().max(1).to_string();
        let mut args = vec![
            OsString::from("-i"),
            self.seeds.as_os_str().to_owned(),
            OsString::from("-o"),
            self.findings.as_os_str().to_owned(),
            OsString::from("-m"),
            OsString::from("none"),
            OsString::from("-t"),
            OsString::from("5000"),
            OsString::from("-V"),
            OsString::from(duration),
        ];
        if let Some(cmplog) = &self.cmplog {
            args.push(OsString::from("-c"));
            args.push(cmplog.as_os_str().to_owned());
        }
        for dictionary in &self.dictionaries {
            args.push(OsString::from("-x"));
            args.push(dictionary.as_os_str().to_owned());
        }
        match role {
            InstanceRole::Main => {
                args.push(OsString::from("-M"));
                args.push(OsString::from("main"));
            }
            InstanceRole::Secondary(index) => {
                args.push(OsString::from("-S"));
                args.push(OsString::from(format!("secondary{index}")));
            }
        }
        args.push(OsString::from("-p"));
        args.push(OsString::from(self.schedule_for(role).as_str()));
        args.push(OsString::from("--"));
        args.push(self.target.as_os_str().to_owned());
        args.extend(self.target_args.iter().cloned());
        Ok(args)
    }

    fn schedule_for(&self, role: InstanceRole) -> PowerSchedule {
        match role {
            InstanceRole::Main => self.schedules[0],
            InstanceRole::Secondary(index) => self.schedules[index % self.schedules.len()],
        }
    }

    fn replay_options(&self) -> ReplayOptions {
        ReplayOptions {
            target: self.target.clone(),
            timeout: self.replay_timeout,
            max_report_bytes: self.max_report_bytes,
            env: self.replay_env.clone(),
            command_prefix: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReplayOptions {
    pub target: PathBuf,

    pub timeout: Duration,

    pub max_report_bytes: usize,

    pub env: Vec<(String, String)>,

    pub command_prefix: Vec<String>,
}

impl ReplayOptions {
    #[must_use]
    pub fn new(target: impl Into<PathBuf>) -> Self {
        Self {
            target: target.into(),
            timeout: DEFAULT_REPLAY_TIMEOUT,
            max_report_bytes: MAX_REPORT_BYTES,
            env: vec![
                (
                    "ASAN_OPTIONS".to_owned(),
                    "detect_leaks=0:abort_on_error=1:symbolize=1".to_owned(),
                ),
                (
                    "UBSAN_OPTIONS".to_owned(),
                    "print_stacktrace=1:halt_on_error=1".to_owned(),
                ),
            ],
            command_prefix: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarvestedCrash {
    pub input: Vec<u8>,

    pub sanitizer_report: String,

    pub stack_hash: Option<String>,

    pub timed_out: bool,

    pub exit_code: Option<i32>,

    pub reproduced: bool,

    pub report_truncated: bool,

    pub source_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CampaignRun {
    pub instances: usize,

    pub duration: Duration,

    pub stopped_by_signal: bool,

    pub crashes: Vec<HarvestedCrash>,

    pub stats: Option<CombinedStats>,
}

pub fn run_campaign(options: &AflOptions) -> Result<CampaignRun, FuzzError> {
    options.validate()?;
    fs::create_dir_all(&options.findings)
        .map_err(|source| FuzzError::io("create findings directory", &options.findings, source))?;

    let stop = Arc::new(AtomicBool::new(false));
    let _signals = SignalGuard::register(&stop)?;

    let mut children = spawn_instances(options)?;
    let start = Instant::now();
    let mut stopped_by_signal = false;

    while start.elapsed() < options.duration {
        if stop.load(Ordering::SeqCst) {
            stopped_by_signal = true;
            break;
        }
        let mut all_exited = true;
        for (_, child) in &mut children {
            match child.try_wait() {
                Ok(Some(_)) => {}
                Ok(None) => all_exited = false,
                Err(source) => {
                    terminate_children(&mut children);
                    return Err(FuzzError::io(
                        "wait for afl-fuzz",
                        &options.findings,
                        source,
                    ));
                }
            }
        }
        if all_exited {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    if stop.load(Ordering::SeqCst) {
        stopped_by_signal = true;
    }
    terminate_children(&mut children);

    let instance_stats = collect_stats(&options.findings)?;
    if instance_stats.is_empty() && !stopped_by_signal {
        return Err(FuzzError::CampaignFailed {
            reason: format!(
                "no instance wrote fuzzer_stats under `{}`",
                options.findings.display()
            ),
        });
    }
    let stats = if instance_stats.is_empty() {
        None
    } else {
        Some(combine_stats(&instance_stats))
    };
    let crashes = if options.harvest_crashes {
        harvest(&options.findings, &options.replay_options())?
    } else {
        Vec::new()
    };

    Ok(CampaignRun {
        instances: options.instances,
        duration: options.duration,
        stopped_by_signal,
        crashes,
        stats,
    })
}

pub fn harvest(findings: &Path, replay: &ReplayOptions) -> Result<Vec<HarvestedCrash>, FuzzError> {
    let mut crashes = Vec::new();
    for input in crash_files(findings)? {
        crashes.push(replay_input(&input, replay)?);
    }
    Ok(crashes)
}

pub fn replay_input(
    input_path: &Path,
    replay: &ReplayOptions,
) -> Result<HarvestedCrash, FuzzError> {
    let input = fs::read(input_path)
        .map_err(|source| FuzzError::io("read crash input", input_path, source))?;
    let report_file = tempfile::NamedTempFile::new()
        .map_err(|source| FuzzError::io("create replay report file", input_path, source))?;
    let stderr = report_file
        .as_file()
        .try_clone()
        .map_err(|source| FuzzError::io("clone replay report file", input_path, source))?;

    let mut command = if let Some((program, prefix)) = replay.command_prefix.split_first() {
        let mut command = Command::new(program);
        command.args(prefix).arg(&replay.target);
        command
    } else {
        Command::new(&replay.target)
    };
    command
        .arg(input_path)
        .envs(replay.env.iter().map(|(key, value)| (key, value)))
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr));
    let mut child = command.spawn().map_err(|source| FuzzError::ToolFailed {
        tool: "target",
        reason: format!(
            "could not start `{}` for replay: {source}",
            replay.target.display()
        ),
    })?;

    let (status, timed_out) = wait_with_timeout(&mut child, replay.timeout)?;
    let (sanitizer_report, report_truncated) =
        read_report(report_file.path(), replay.max_report_bytes)?;
    let parsed = SanitizerReport::parse(&sanitizer_report);
    let reproduced = !matches!(parsed.kind, SanitizerKind::Unknown);
    let stack_hash = stack_hash(&parsed);

    Ok(HarvestedCrash {
        input,
        sanitizer_report,
        stack_hash,
        timed_out,
        exit_code: status.and_then(|status| status.code()),
        reproduced,
        report_truncated,
        source_path: input_path.to_path_buf(),
    })
}

fn spawn_instances(options: &AflOptions) -> Result<Vec<(InstanceRole, Child)>, FuzzError> {
    let mut children = Vec::with_capacity(options.instances);
    for index in 0..options.instances {
        let role = if index == 0 {
            InstanceRole::Main
        } else {
            InstanceRole::Secondary(index)
        };
        let args = match options.invocation(role) {
            Ok(args) => args,
            Err(error) => {
                terminate_children(&mut children);
                return Err(error);
            }
        };
        let mut command = Command::new("afl-fuzz");
        command.args(&args).envs(
            crate::with_afl_env(&options.env)
                .iter()
                .map(|(key, value)| (key, value)),
        );
        if let Some(log_dir) = &options.log_dir
            && let Err(error) = configure_stdio(&mut command, log_dir, role)
        {
            terminate_children(&mut children);
            return Err(error);
        }
        match command.spawn() {
            Ok(child) => children.push((role, child)),
            Err(source) => {
                terminate_children(&mut children);
                return Err(FuzzError::ToolFailed {
                    tool: "afl-fuzz",
                    reason: format!("could not start: {source}"),
                });
            }
        }
    }
    Ok(children)
}

fn configure_stdio(
    command: &mut Command,
    log_dir: &Path,
    role: InstanceRole,
) -> Result<(), FuzzError> {
    fs::create_dir_all(log_dir)
        .map_err(|source| FuzzError::io("create AFL++ log directory", log_dir, source))?;
    let path = log_dir.join(format!("{}.log", role.name()));
    let file = File::create(&path)
        .map_err(|source| FuzzError::io("create AFL++ log file", &path, source))?;
    let stderr = file
        .try_clone()
        .map_err(|source| FuzzError::io("clone AFL++ log file", &path, source))?;
    command
        .stdout(Stdio::from(file))
        .stderr(Stdio::from(stderr));
    Ok(())
}

fn terminate_children(children: &mut [(InstanceRole, Child)]) {
    for (_, child) in children.iter_mut() {
        if let Ok(None) = child.try_wait() {
            send_sigterm(child.id());
        }
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut running = false;
        for (_, child) in children.iter_mut() {
            if let Ok(None) = child.try_wait() {
                running = true;
            }
        }
        if !running || Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    for (_, child) in children.iter_mut() {
        if let Ok(None) = child.try_wait() {
            let _ = child.kill();
        }
        let _ = child.wait();
    }
}

fn send_sigterm(pid: u32) {
    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status();
}

fn wait_with_timeout(
    child: &mut Child,
    timeout: Duration,
) -> Result<(Option<std::process::ExitStatus>, bool), FuzzError> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok((Some(status), false)),
            Ok(None) => {}
            Err(source) => return Err(FuzzError::io("wait for replay target", "<replay>", source)),
        }
        if Instant::now() >= deadline {
            send_sigterm(child.id());
            thread::sleep(Duration::from_millis(150));
            if let Ok(None) = child.try_wait() {
                let _ = child.kill();
            }
            let _ = child.wait();
            return Ok((None, true));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn read_report(path: &Path, max_bytes: usize) -> Result<(String, bool), FuzzError> {
    let file =
        File::open(path).map_err(|source| FuzzError::io("open replay report", path, source))?;
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| FuzzError::io("read replay report", path, source))?;
    let truncated = bytes.len() > max_bytes;
    if truncated {
        bytes.truncate(max_bytes);
    }
    Ok((String::from_utf8_lossy(&bytes).into_owned(), truncated))
}

fn crash_files(findings: &Path) -> Result<Vec<PathBuf>, FuzzError> {
    let entries = fs::read_dir(findings)
        .map_err(|source| FuzzError::io("read findings directory", findings, source))?;
    let mut files = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|source| FuzzError::io("read findings entry", findings, source))?;
        if !entry
            .file_type()
            .map_err(|source| FuzzError::io("inspect findings entry", entry.path(), source))?
            .is_dir()
        {
            continue;
        }
        let crashes = entry.path().join("crashes");
        if !crashes.is_dir() {
            continue;
        }
        let crash_entries = fs::read_dir(&crashes)
            .map_err(|source| FuzzError::io("read crashes directory", &crashes, source))?;
        for crash in crash_entries {
            let crash =
                crash.map_err(|source| FuzzError::io("read crash entry", &crashes, source))?;
            let name = crash.file_name();
            if name.to_string_lossy().starts_with("id:") && crash.path().is_file() {
                files.push(crash.path());
            }
        }
    }
    files.sort();
    Ok(files)
}

struct SignalGuard {
    ids: Vec<signal_hook::SigId>,
}

impl SignalGuard {
    fn register(stop: &Arc<AtomicBool>) -> Result<Self, FuzzError> {
        let mut ids = Vec::new();
        for signal in [SIGINT, SIGTERM] {
            let id = flag::register(signal, Arc::clone(stop))
                .map_err(|source| FuzzError::Signal { source })?;
            ids.push(id);
        }
        Ok(Self { ids })
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        for id in self.ids.drain(..) {
            let _ = signal_hook::low_level::unregister(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn setup() -> (tempfile::TempDir, AflOptions) {
        let workspace = tempfile::tempdir().unwrap();
        let target = workspace.path().join("target");
        fs::write(&target, b"#!/bin/sh\nexit 0\n").unwrap();
        let seeds = workspace.path().join("seeds");
        fs::create_dir_all(&seeds).unwrap();
        fs::write(seeds.join("seed"), b"seed").unwrap();
        let findings = workspace.path().join("findings");
        let options = AflOptions::new(&target, &seeds, &findings);
        (workspace, options)
    }

    fn strings(values: &[OsString]) -> Vec<String> {
        values
            .iter()
            .map(|value| value.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn invocation_uses_main_secondary_schedules_and_cmplog() {
        let (workspace, mut options) = setup();
        options.duration = Duration::from_secs(10);
        options.cmplog = Some(workspace.path().join("cmplog"));
        fs::write(options.cmplog.as_ref().unwrap(), b"cmplog").unwrap();
        options.dictionaries = vec![
            workspace.path().join("one.dict"),
            workspace.path().join("two.dict"),
        ];
        for dictionary in &options.dictionaries {
            fs::write(dictionary, b"dict").unwrap();
        }

        let main = strings(&options.invocation(InstanceRole::Main).unwrap());
        assert!(main.windows(2).any(|pair| pair == ["-M", "main"]));
        assert!(main.windows(2).any(|pair| pair == ["-p", "fast"]));
        assert!(main.windows(2).any(|pair| pair == ["-V", "10"]));
        assert!(main.windows(2).any(|pair| pair == ["-m", "none"]));
        assert!(main.windows(2).any(|pair| pair == ["-t", "5000"]));
        assert!(main.iter().any(|arg| arg == "-c"));
        assert_eq!(main.iter().filter(|arg| arg.as_str() == "-x").count(), 2);
        assert!(main.iter().any(|arg| arg == "--"));

        let secondary = strings(&options.invocation(InstanceRole::Secondary(1)).unwrap());
        assert!(
            secondary
                .windows(2)
                .any(|pair| pair == ["-S", "secondary1"])
        );
        assert!(secondary.windows(2).any(|pair| pair == ["-p", "coe"]));
    }

    #[test]
    fn dictionary_cap_is_enforced() {
        let (workspace, mut options) = setup();
        options.dictionaries = (0..=MAX_DICTIONARIES)
            .map(|index| workspace.path().join(format!("{index}.dict")))
            .collect();
        let error = options.validate().unwrap_err();
        assert!(matches!(error, FuzzError::InvalidOptions { .. }));
    }

    #[test]
    fn empty_seed_directory_is_rejected() {
        let (workspace, mut options) = setup();
        fs::remove_file(options.seeds.join("seed")).unwrap();
        options.findings = workspace.path().join("findings");
        let error = options.validate().unwrap_err();
        assert!(matches!(error, FuzzError::NoSeeds { .. }));
    }

    #[test]
    fn default_schedule_cycle_has_six_entries() {
        let cycle = PowerSchedule::default_cycle();
        assert_eq!(cycle.len(), 6);
        assert_eq!(cycle[0].as_str(), "fast");
        assert_eq!(cycle[5].as_str(), "rare");
    }

    #[test]
    fn harvest_replays_a_real_asan_crash() {
        if !clang_available() {
            eprintln!("skipping replay test: clang is not available");
            return;
        }
        let Some(symbolizer) = symbolizer_path() else {
            eprintln!("skipping replay test: llvm-symbolizer is not available");
            return;
        };
        let workspace = tempfile::tempdir().unwrap();
        let source = workspace.path().join("target.c");
        fs::write(
            &source,
            r"
__attribute__((noinline)) void crash(void) {
    volatile int *p = (volatile int *)0x1234;
    *p = 1;
}

int main(void) {
    crash();
    return 0;
}
",
        )
        .unwrap();
        let target = workspace.path().join("target");
        let compile = Command::new("clang")
            .args(["-g", "-O0", "-fno-omit-frame-pointer", "-fsanitize=address"])
            .arg(&source)
            .arg("-o")
            .arg(&target)
            .output()
            .unwrap();
        assert!(compile.status.success());

        let findings = workspace.path().join("findings");
        let crashes = findings.join("main").join("crashes");
        fs::create_dir_all(&crashes).unwrap();
        let crash_path = crashes.join("id:000000,time:0,execs:0,orig:seed");
        fs::write(&crash_path, b"seed").unwrap();

        let mut replay = ReplayOptions::new(&target);
        replay
            .env
            .push(("ASAN_SYMBOLIZER_PATH".to_owned(), symbolizer));
        let crashes = harvest(&findings, &replay).unwrap();
        assert_eq!(crashes.len(), 1);
        assert!(crashes[0].reproduced);
        assert!(crashes[0].stack_hash.is_some());
        assert_eq!(crashes[0].input, b"seed");
    }

    #[test]
    fn replay_timeout_is_reported() {
        if !clang_available() {
            eprintln!("skipping timeout test: clang is not available");
            return;
        }
        let workspace = tempfile::tempdir().unwrap();
        let source = workspace.path().join("target.c");
        fs::write(
            &source,
            r"
#include <unistd.h>
int main(void) {
    sleep(5);
    return 0;
}
",
        )
        .unwrap();
        let target = workspace.path().join("target");
        let compile = Command::new("clang")
            .args(["-O0"])
            .arg(&source)
            .arg("-o")
            .arg(&target)
            .output()
            .unwrap();
        assert!(compile.status.success());

        let input = workspace.path().join("crash");
        fs::write(&input, b"seed").unwrap();
        let mut replay = ReplayOptions::new(&target);
        replay.timeout = Duration::from_millis(100);
        let crash = replay_input(&input, &replay).unwrap();
        assert!(crash.timed_out);
        assert!(!crash.reproduced);
    }

    fn clang_available() -> bool {
        Command::new("clang")
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    }

    fn symbolizer_path() -> Option<String> {
        [
            "/usr/bin/llvm-symbolizer-19",
            "/usr/local/bin/llvm-symbolizer",
        ]
        .iter()
        .find(|path| Path::new(path).is_file())
        .map(|path| (*path).to_owned())
    }

    #[test]
    fn crash_file_discovery_ignores_non_crash_files() {
        let workspace = tempfile::tempdir().unwrap();
        let crashes = workspace.path().join("main/crashes");
        fs::create_dir_all(&crashes).unwrap();
        fs::write(crashes.join("README.txt"), b"readme").unwrap();
        let crash = crashes.join("id:000000,time:0,execs:0,orig:seed");
        fs::write(&crash, b"seed").unwrap();
        let files = crash_files(workspace.path()).unwrap();
        assert_eq!(files, vec![crash]);
    }

    #[test]
    fn report_cap_truncates_stderr() {
        let workspace = tempfile::tempdir().unwrap();
        let path = workspace.path().join("report");
        let mut file = File::create(&path).unwrap();
        file.write_all(b"0123456789").unwrap();
        let (report, truncated) = read_report(&path, 4).unwrap();
        assert!(truncated);
        assert_eq!(report, "0123");
    }
}
