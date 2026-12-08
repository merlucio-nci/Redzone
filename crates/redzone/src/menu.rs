use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::CliError;

const RESET: &str = "\x1b[0m";
const BG: &str = "\x1b[48;2;10;7;9m";
const CRIMSON: &str = "\x1b[38;2;255;42;68m";
const EMBER: &str = "\x1b[38;2;255;118;38m";
const AMBER: &str = "\x1b[38;2;255;198;46m";
const WHITE: &str = "\x1b[38;2;244;238;240m";
const STEEL: &str = "\x1b[38;2;152;136;144m";
const DIM: &str = "\x1b[38;2;125;32;48m";
const EMERALD: &str = "\x1b[38;2;46;232;138m";
const VIOLET: &str = "\x1b[38;2;216;96;255m";
const CYAN: &str = "\x1b[38;2;56;210;235m";

const LOGO: [&str; 6] = [
    "██████╗  ███████╗ ██████╗  ███████╗  ██████╗  ███╗   ██╗ ███████╗",
    "██╔══██╗ ██╔════╝ ██╔══██╗ ╚══███╔╝ ██╔═══██╗ ████╗  ██║ ██╔════╝",
    "██████╔╝ █████╗   ██║  ██║   ███╔╝  ██║   ██║ ██╔██╗ ██║ █████╗  ",
    "██╔══██╗ ██╔══╝   ██║  ██║  ███╔╝   ██║   ██║ ██║╚██╗██║ ██╔══╝  ",
    "██║  ██║ ███████╗ ██████╔╝ ███████╗ ╚██████╔╝ ██║ ╚████║ ███████╗",
    "╚═╝  ╚═╝ ╚══════╝ ╚═════╝  ╚══════╝  ╚═════╝  ╚═╝  ╚═══╝ ╚══════╝",
];

const LOGO_COLORS: [&str; 6] = [
    "\x1b[38;2;255;36;66m",
    "\x1b[38;2;255;58;58m",
    "\x1b[38;2;255;86;48m",
    "\x1b[38;2;255;114;40m",
    "\x1b[38;2;255;146;36m",
    "\x1b[38;2;215;48;68m",
];

#[derive(Debug, Clone)]
struct Session {
    target: String,
    work: String,
    compile_commands: String,
    header: String,
    entry: String,
    seeds: String,
    findings: String,
    db: String,
    campaign: String,
    harness: String,
    library: String,
    flags: String,
    manifest: String,
    surface_json: String,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            target: String::new(),
            work: "redzone-work".to_owned(),
            compile_commands: String::new(),
            header: String::new(),
            entry: String::new(),
            seeds: "seeds".to_owned(),
            findings: "findings".to_owned(),
            db: "redzone.db".to_owned(),
            campaign: "1".to_owned(),
            harness: "redzone-harness.c".to_owned(),
            library: String::new(),
            flags: String::new(),
            manifest: String::new(),
            surface_json: String::new(),
        }
    }
}

pub fn run() -> Result<(), CliError> {
    let mut session = Session::default();
    loop {
        render(&session);
        let choice = prompt("Select action [0-22 / r / R / s / e / h]: ")?;
        let choice = choice.trim();
        if choice == "0" || choice.eq_ignore_ascii_case("q") {
            println!();
            println!("{EMBER}  REDZONE closed. Zero guessed bugs.{RESET}");
            return Ok(());
        }
        let action = match choice {
            "r" => {
                quick_dossier(&session)?;
                pause()?;
                continue;
            }
            "R" => {
                advanced_dossier(&mut session)?;
                pause()?;
                continue;
            }
            "s" | "S" => {
                switch_session(&mut session)?;
                pause()?;
                continue;
            }
            "h" | "H" => {
                run_child(&["--help".to_owned()])?;
                pause()?;
                continue;
            }
            "e" | "E" => {
                run_self_test()?;
                pause()?;
                continue;
            }
            other => other
                .parse::<u8>()
                .ok()
                .filter(|value| (1..=22).contains(value)),
        };
        let Some(action) = action else {
            println!();
            println!("{CRIMSON}  Please select one of the available options (0-22).{RESET}");
            pause()?;
            continue;
        };
        match action {
            1 => wizard(&mut session)?,
            2 => build(&mut session)?,
            3 => surface(&mut session, false)?,
            4 => surface(&mut session, true)?,
            5 => harness(&mut session)?,
            6 => verify(&mut session)?,
            7 => fuzz(&mut session)?,
            8 => corpus(&mut session)?,
            9 => import(&mut session)?,
            10 => crashes(&mut session)?,
            11 => coverage(&mut session)?,
            12 => tui(&mut session)?,
            13 => serve(&mut session)?,
            14 => minimize(&mut session)?,
            15 => advisory(&mut session)?,
            16 => report(&mut session)?,
            17 => bundle(&mut session)?,
            18 => bench(&mut session)?,
            19 => rank_eval(&mut session)?,
            20 => llm(&mut session)?,
            21 => diff_fuzz(&mut session)?,
            22 => hangs(&mut session)?,
            _ => unreachable!(),
        }
        pause()?;
    }
}

#[allow(clippy::too_many_lines)]
fn render(session: &Session) {
    print!("\x1b[2J\x1b[H{BG}");
    let user = env::var("USER").unwrap_or_else(|_| "analyst".to_owned());
    let host = env::var("HOSTNAME").unwrap_or_else(|_| "host".to_owned());
    let cwd = env::current_dir().map_or_else(|_| ".".to_owned(), |path| path.display().to_string());
    let cwd = shorten_home(&cwd);
    let exe = env::current_exe()
        .ok()
        .and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "redzone".to_owned());
    println!(
        "{CRIMSON}┌─[{CYAN}{user}{WHITE}@{EMBER}{host}{CRIMSON}]─[{EMERALD}{cwd}{CRIMSON}]{RESET}"
    );
    println!("{CRIMSON}└──╼ {AMBER}${WHITE} {exe}{RESET}");
    println!(
        "{AMBER}SHADOW MAP {STEEL}=>0x50200000: {CRIMSON}fa fa {EMBER}[04] {CRIMSON}fa fa {VIOLET}fd fd {EMERALD}00 00 {DIM}│ {CRIMSON}0xfa{STEEL}=Heap Redzone  {VIOLET}0xfd{STEEL}=Freed UAF  {EMERALD}0x00{STEEL}=Valid{RESET}"
    );
    println!("{DIM}{}{RESET}", "━".repeat(94));

    let target = fallback(&session.target, "not selected");
    let store = format!(
        "{} (Campaign #{})",
        fallback(&session.db, "redzone.db"),
        session.campaign
    );
    let card = [
        format!("{DIM}┌─ {CRIMSON}◆ REDZONE TELEMETRY {AMBER}[v1.0.0]{DIM} ─┐{RESET}"),
        format!(
            "{DIM}│ {STEEL}Target  : {WHITE}{:<28}{DIM}│{RESET}",
            clip(target, 28)
        ),
        format!(
            "{DIM}│ {STEEL}Store   : {WHITE}{:<28}{DIM}│{RESET}",
            clip(&store, 28)
        ),
        format!("{DIM}│ {STEEL}Oracles : {EMERALD}5/5 ARMED {EMBER}• Fail-Closed{DIM} │{RESET}"),
        format!("{DIM}│ {STEEL}Toolchain: {EMERALD}afl-clang-lto + libcasr{DIM}│{RESET}"),
        format!("{DIM}└────────────────────────────────┘{RESET}"),
    ];
    for (index, logo) in LOGO.iter().enumerate() {
        let color = LOGO_COLORS[index];
        println!(
            "{color}{logo}{RESET}    {}",
            card.get(index).map_or("", String::as_str)
        );
    }
    println!("{DIM}{}{RESET}", "━".repeat(94));
    println!(
        "{CRIMSON}  [!] REFUSAL DOCTRINE ACTIVE {DIM}• {WHITE}Keyless Coverage-Guided C/C++ Fuzzing & Autopsy {DIM}• {AMBER}Zero Guessed Bugs{RESET}"
    );
    println!("{DIM}{}{RESET}", "━".repeat(94));

    let left = vec![
        Row::section("◢ STAGE 1–3 • PIPELINE & HARNESS FORGE"),
        Row::item("1", "Full Auto-Scan Wizard (E2E)", "[wizard]", true),
        Row::item("2", "Build & Instrument Target", "[build]", false),
        Row::item("3", "Discover & Rank Entry Points", "[surface]", false),
        Row::item("4", "Diff-Boosted PR Surface Scan", "[surface]", false),
        Row::item("5", "Synthesize C Fuzz Harness", "[harness]", false),
        Row::item("6", "Verify Harness (4 Oracles)", "[verify]", false),
        Row::section("◢ STAGE 4 • FUZZING & CORPUS ENGINE"),
        Row::item("7", "Run Parallel AFL++ Campaign", "[fuzz]", false),
        Row::item("8", "Distil Seed Corpus", "[corpus]", false),
        Row::item("9", "Import Killed Campaign", "[import]", false),
    ];
    let right = vec![
        Row::section("◢ STAGE 5–6 • LIVE TELEMETRY & VIEWS"),
        Row::item("10", "Inspect Crashes & Verdicts", "[crashes]", false),
        Row::item("11", "View Edge Coverage Curve", "[coverage]", false),
        Row::item("12", "Launch Live Terminal UI", "[tui]", false),
        Row::item("13", "Launch Offline Web Console", "[serve]", false),
        Row::section("◢ STAGE 7–8 • TRIAGE, BUNDLES & EVALUATION"),
        Row::item("14", "Minimize Crash Reproducers", "[minimize]", false),
        Row::item("15", "Draft OpenSSF Advisories", "[advisory]", false),
        Row::item("16", "Export Report (MD/OSV/SARIF)", "[report]", false),
        Row::item("17", "Write Reproducer Bundle", "[bundle]", false),
        Row::item("18", "Statistical Build Benchmark", "[bench]", false),
        Row::item("19", "Evaluate Ranking Precision@K", "[rank-eval]", false),
        Row::item("20", "Local LLM Booster (Gated)", "[llm]", false),
        Row::item("21", "Diff-Guided PR Fuzzing", "[diff-fuzz]", false),
        Row::item("22", "Hang Triage by Frame", "[hangs]", false),
    ];
    let max = left.len().max(right.len());
    for index in 0..max {
        let left_row = left.get(index);
        let right_row = right.get(index);
        let left_text = left_row.map_or("", |row| row.plain.as_str());
        print!("{}", left_row.map_or(String::new(), |row| row.ansi.clone()));
        print!(
            "{}",
            " ".repeat(58usize.saturating_sub(left_text.chars().count()))
        );
        println!("{}", right_row.map_or("", |row| row.ansi.as_str()));
    }

    println!("{DIM}{}{RESET}", "─".repeat(94));
    println!("{STEEL}  Exploitability Autopsy: [r] quick · [R] advanced · LAB-ONLY redzone{RESET}");
    println!("{DIM}{}{RESET}", "─".repeat(94));
    println!(
        "{CRIMSON} [0] {WHITE}Exit  {VIOLET}[r] {AMBER}Quick  {VIOLET}[R] {AMBER}Advanced  {AMBER}[s] {WHITE}Switch DB  {EMERALD}[e] {WHITE}Self-test  {EMBER}[h] {WHITE}CLI flags{RESET}"
    );
}

struct Row {
    plain: String,
    ansi: String,
}

impl Row {
    fn section(title: &str) -> Self {
        Self {
            plain: title.to_owned(),
            ansi: format!("{EMBER}{title}{RESET}"),
        }
    }

    fn item(number: &str, label: &str, tag: &str, featured: bool) -> Self {
        let plain = format!("{number:>2}. {label:<31} {tag:<13}");
        let label_color = if featured { AMBER } else { WHITE };
        Self {
            plain,
            ansi: format!("{CRIMSON}{number:>2}. {label_color}{label:<31}{STEEL} {tag:<13}{RESET}"),
        }
    }
}

fn fallback<'a>(value: &'a str, default: &'a str) -> &'a str {
    if value.trim().is_empty() {
        default
    } else {
        value
    }
}

fn clip(value: &str, width: usize) -> String {
    value.chars().take(width).collect()
}

fn shorten_home(value: &str) -> String {
    env::var("HOME")
        .ok()
        .and_then(|home| value.strip_prefix(&home).map(|rest| format!("~{rest}")))
        .unwrap_or_else(|| value.to_owned())
}

fn prompt(label: &str) -> Result<String, CliError> {
    print!("{AMBER}{label}{RESET}");
    io::stdout().flush()?;
    let mut input = String::new();
    if io::stdin().read_line(&mut input)? == 0 {
        return Ok("0".to_owned());
    }
    Ok(input.trim().to_owned())
}

fn ask(label: &str, default: &str) -> Result<String, CliError> {
    let hint = if default.is_empty() {
        String::new()
    } else {
        format!(" {STEEL}[{default}]{RESET}")
    };
    print!("{CYAN}  {label}{hint}{WHITE}: {RESET}");
    io::stdout().flush()?;
    let mut input = String::new();
    if io::stdin().read_line(&mut input)? == 0 {
        return Ok(default.to_owned());
    }
    let value = input.trim();
    Ok(if value.is_empty() {
        default.to_owned()
    } else {
        value.to_owned()
    })
}

fn pause() -> Result<(), CliError> {
    print!("{STEEL}Press Enter to return to REDZONE...{RESET}");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(())
}

fn switch_session(session: &mut Session) -> Result<(), CliError> {
    session.target = ask("Target source tree", &session.target)?;
    session.work = ask("Work directory", &session.work)?;
    session.db = ask("SQLite database", &session.db)?;
    session.campaign = ask("Campaign id", &session.campaign)?;
    session.findings = ask("Findings directory", &session.findings)?;
    Ok(())
}

fn run_child(args: &[String]) -> Result<(), CliError> {
    run_child_no_pause(args)?;
    Ok(())
}

fn run_child_no_pause(args: &[String]) -> Result<(), CliError> {
    println!("\n{CRIMSON}▶ redzone {}{RESET}\n", args.join(" "));
    let exe = env::current_exe()?;
    let status = Command::new(exe).args(args).status()?;
    if !status.success() {
        println!("\n{CRIMSON}command exited with {status}; returning to menu{RESET}");
    }
    Ok(())
}

fn run_self_test() -> Result<(), CliError> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("scripts/e2e-smoke.sh");
    if script.is_file() {
        let status = Command::new("bash").arg(&script).status()?;
        if !status.success() {
            println!("{CRIMSON}self-test failed{RESET}");
        }
    } else {
        println!("{CRIMSON}scripts/e2e-smoke.sh was not found{RESET}");
    }
    Ok(())
}

fn build(session: &mut Session) -> Result<(), CliError> {
    session.target = ask("Source path or Git URL", &session.target)?;
    session.work = ask("Work directory", &session.work)?;
    let target = ask("Build target (optional)", "")?;
    let native = ask("Add native control pass? [y/N]", "N")?;
    let value_profile = ask("Enable AFL++ value profiling? [y/N]", "N")?;
    let mut args = vec![
        "build".to_owned(),
        session.target.clone(),
        "--work".to_owned(),
        session.work.clone(),
    ];
    push(&mut args, "--target", &target);
    if native.eq_ignore_ascii_case("y") || native.eq_ignore_ascii_case("yes") {
        args.push("--with-native".to_owned());
    }
    if value_profile.eq_ignore_ascii_case("y") || value_profile.eq_ignore_ascii_case("yes") {
        args.push("--value-profile".to_owned());
    }
    session.manifest = format!("{}/build/build_manifest.json", session.work);
    run_child(&args)
}

fn surface(session: &mut Session, diff: bool) -> Result<(), CliError> {
    session.target = ask("Source tree", &session.target)?;
    session.compile_commands = ask(
        "compile_commands.json (optional)",
        &session.compile_commands,
    )?;
    session.header = ask("Public header (optional)", &session.header)?;
    let range = if diff {
        ask("Git diff range", "HEAD~1..HEAD")?
    } else {
        String::new()
    };
    let mut args = vec!["surface".to_owned(), session.target.clone()];
    push(&mut args, "--compile-commands", &session.compile_commands);
    push(&mut args, "--header", &session.header);
    push(&mut args, "--git-diff", &range);
    push(&mut args, "--manifest", &session.manifest);
    args.extend(["--top".to_owned(), "20".to_owned()]);
    run_child(&args)
}

fn harness(session: &mut Session) -> Result<(), CliError> {
    session.target = ask("Source tree", &session.target)?;
    session.compile_commands = ask(
        "compile_commands.json (optional)",
        &session.compile_commands,
    )?;
    session.header = ask("Public header (optional; Enter = auto)", &session.header)?;
    session.entry = ask("Entry point (optional; Enter = top)", &session.entry)?;
    session.harness = ask("Harness output", &session.harness)?;
    let mut args = vec![
        "harness".to_owned(),
        session.target.clone(),
        "--out".to_owned(),
        session.harness.clone(),
    ];
    push(&mut args, "--compile-commands", &session.compile_commands);
    push(&mut args, "--header", &session.header);
    push(&mut args, "--entry", &session.entry);
    push(&mut args, "--manifest", &session.manifest);
    let agentic = ask("Use the agentic LLM loop? [y/N]", "N")?;
    if agentic.eq_ignore_ascii_case("y") || agentic.eq_ignore_ascii_case("yes") {
        session.seeds = ask("Seed corpus for verification", &session.seeds)?;
        let endpoint = ask("LLM endpoint", "http://127.0.0.1:11434")?;
        let model = ask("LLM model", "qwen2.5-coder:3b")?;
        let api = ask("LLM API (auto/ollama/openai-compatible)", "auto")?;
        let iterations = ask("Maximum LLM iterations", "4")?;
        let timeout = ask("LLM request timeout (seconds)", "180")?;
        let library = ask(
            "Library/archive (required if no manifest)",
            &session.library,
        )?;
        args.extend([
            "--llm".to_owned(),
            "--seeds".to_owned(),
            session.seeds.clone(),
            "--llm-endpoint".to_owned(),
            endpoint,
            "--llm-model".to_owned(),
            model,
            "--llm-api".to_owned(),
            api,
            "--llm-max-iters".to_owned(),
            iterations,
            "--llm-timeout".to_owned(),
            timeout,
        ]);
        push(&mut args, "--library", &library);
    }
    run_child(&args)
}

fn verify(session: &mut Session) -> Result<(), CliError> {
    session.harness = ask("Harness source", &session.harness)?;
    session.seeds = ask("Seed corpus directory", &session.seeds)?;
    let include = ask("Include directories (comma separated)", &session.target)?;
    session.library = ask("Library/archive path (optional)", &session.library)?;
    let library_dir = ask("Library directories (comma separated; optional)", "")?;
    session.flags = ask("Extra flags (comma separated; optional)", &session.flags)?;
    let mut args = vec![
        "verify".to_owned(),
        session.harness.clone(),
        "--seeds".to_owned(),
        session.seeds.clone(),
    ];
    for value in split_list(&include) {
        args.extend(["--include".to_owned(), value]);
    }
    push(&mut args, "--library", &session.library);
    for value in split_list(&library_dir) {
        args.extend(["--library-dir".to_owned(), value]);
    }
    for value in split_list(&session.flags) {
        args.extend(["--flag".to_owned(), value]);
    }
    push(&mut args, "--manifest", &session.manifest);
    run_child(&args)
}

fn fuzz(session: &mut Session) -> Result<(), CliError> {
    let target = ask(
        "Instrumented harness binary",
        &format!("{}.harness", session.harness),
    )?;
    session.seeds = ask("Seed corpus directory", &session.seeds)?;
    session.findings = ask("Findings directory", &session.findings)?;
    session.db = ask("SQLite database", &session.db)?;
    let duration = ask("Duration in seconds", "60")?;
    let instances = ask("Parallel instances", "2")?;
    let cmplog = ask("cmplog binary (optional)", "")?;
    let mut args = vec![
        "fuzz".to_owned(),
        "--target".to_owned(),
        target,
        "--seeds".to_owned(),
        session.seeds.clone(),
        "--findings".to_owned(),
        session.findings.clone(),
        "--db".to_owned(),
        session.db.clone(),
        "--duration".to_owned(),
        duration,
        "--instances".to_owned(),
        instances,
        "--target-arg".to_owned(),
        "@@".to_owned(),
    ];
    push(&mut args, "--cmplog", &cmplog);
    push(&mut args, "--manifest", &session.manifest);
    run_child(&args)
}

fn corpus(session: &mut Session) -> Result<(), CliError> {
    let target = ask(
        "Instrumented harness binary",
        &format!("{}.harness", session.harness),
    )?;
    let input = ask("Input seed directory", &session.seeds)?;
    let output = ask("Output directory", "cmin")?;
    run_child(&[
        "corpus".to_owned(),
        "--target".to_owned(),
        target,
        "--in".to_owned(),
        input,
        "--out".to_owned(),
        output,
        "--target-arg".to_owned(),
        "@@".to_owned(),
    ])
}

fn import(session: &mut Session) -> Result<(), CliError> {
    session.findings = ask("Findings directory", &session.findings)?;
    let target = ask(
        "Instrumented harness binary",
        &format!("{}.harness", session.harness),
    )?;
    session.db = ask("SQLite database", &session.db)?;
    let mut args = vec![
        "import".to_owned(),
        "--findings".to_owned(),
        session.findings.clone(),
        "--target".to_owned(),
        target,
        "--db".to_owned(),
        session.db.clone(),
    ];
    push(&mut args, "--campaign", &session.campaign);
    run_child(&args)
}

fn crashes(session: &mut Session) -> Result<(), CliError> {
    session.db = ask("SQLite database", &session.db)?;
    session.campaign = ask("Campaign id", &session.campaign)?;
    session.findings = ask("Findings directory", &session.findings)?;
    run_child(&[
        "crashes".to_owned(),
        "--db".to_owned(),
        session.db.clone(),
        "--campaign".to_owned(),
        session.campaign.clone(),
        "--findings".to_owned(),
        session.findings.clone(),
    ])
}

fn coverage(session: &mut Session) -> Result<(), CliError> {
    session.findings = ask("Findings directory", &session.findings)?;
    let use_db = ask("Use campaign Snapshot? [y/N]", "N")?;
    let mut args = vec![
        "coverage".to_owned(),
        "--findings".to_owned(),
        session.findings.clone(),
    ];
    if use_db.eq_ignore_ascii_case("y") || use_db.eq_ignore_ascii_case("yes") {
        session.db = ask("SQLite database", &session.db)?;
        session.campaign = ask("Campaign id", &session.campaign)?;
        args.extend([
            "--db".to_owned(),
            session.db.clone(),
            "--campaign".to_owned(),
            session.campaign.clone(),
        ]);
    }
    run_child(&args)
}

fn tui(session: &mut Session) -> Result<(), CliError> {
    session.db = ask("SQLite database", &session.db)?;
    session.campaign = ask("Campaign id", &session.campaign)?;
    session.findings = ask("Findings directory", &session.findings)?;
    run_child(&[
        "tui".to_owned(),
        "--db".to_owned(),
        session.db.clone(),
        "--campaign".to_owned(),
        session.campaign.clone(),
        "--findings".to_owned(),
        session.findings.clone(),
    ])
}

fn serve(session: &mut Session) -> Result<(), CliError> {
    session.db = ask("SQLite database", &session.db)?;
    session.campaign = ask("Campaign id", &session.campaign)?;
    session.findings = ask("Findings directory", &session.findings)?;
    let bind = ask("Bind address", "127.0.0.1:8080")?;
    run_child(&[
        "serve".to_owned(),
        "--db".to_owned(),
        session.db.clone(),
        "--campaign".to_owned(),
        session.campaign.clone(),
        "--findings".to_owned(),
        session.findings.clone(),
        "--bind".to_owned(),
        bind,
    ])
}

fn minimize(session: &mut Session) -> Result<(), CliError> {
    session.db = ask("SQLite database", &session.db)?;
    session.campaign = ask("Campaign id", &session.campaign)?;
    let out = ask("Output directory", "minimized")?;
    let mut args = vec![
        "minimize".to_owned(),
        "--db".to_owned(),
        session.db.clone(),
        "--campaign".to_owned(),
        session.campaign.clone(),
        "--out".to_owned(),
        out,
        "--target-arg".to_owned(),
        "@@".to_owned(),
    ];
    let target = ask("Target binary (optional)", "")?;
    push(&mut args, "--target", &target);
    run_child(&args)
}

fn advisory(session: &mut Session) -> Result<(), CliError> {
    session.db = ask("SQLite database", &session.db)?;
    session.campaign = ask("Campaign id", &session.campaign)?;
    run_child(&[
        "advisory".to_owned(),
        "--db".to_owned(),
        session.db.clone(),
        "--campaign".to_owned(),
        session.campaign.clone(),
    ])
}

fn report(session: &mut Session) -> Result<(), CliError> {
    session.db = ask("SQLite database", &session.db)?;
    session.campaign = ask("Campaign id", &session.campaign)?;
    let format = ask("Format [md/json/sarif]", "md")?;
    let out = ask("Output file (optional)", "")?;
    let mut args = vec![
        "report".to_owned(),
        "--db".to_owned(),
        session.db.clone(),
        "--campaign".to_owned(),
        session.campaign.clone(),
        "--format".to_owned(),
        format,
    ];
    push(&mut args, "--out", &out);
    run_child(&args)
}

fn quick_dossier(session: &Session) -> Result<(), CliError> {
    println!(
        "{STEEL}Quick autopsy:{RESET} db={} campaign={} out=dossiers",
        session.db, session.campaign
    );
    let lab = ask("Include LAB-ONLY redzone unpoison? [y/N]", "N")?;
    let mut args = vec![
        "dossier".to_owned(),
        "--db".to_owned(),
        session.db.clone(),
        "--campaign".to_owned(),
        session.campaign.clone(),
        "--out".to_owned(),
        "dossiers".to_owned(),
        "--fast".to_owned(),
    ];
    push(&mut args, "--manifest", &session.manifest);
    if lab.eq_ignore_ascii_case("y") || lab.eq_ignore_ascii_case("yes") {
        args.push("--lab-unpoison".to_owned());
    }
    run_child(&args)
}

fn advanced_dossier(session: &mut Session) -> Result<(), CliError> {
    session.db = ask("SQLite database", &session.db)?;
    session.campaign = ask("Campaign id", &session.campaign)?;
    let crash = ask("Crash hash prefix (optional; Enter = all)", "")?;
    let out = ask("Output directory", "dossiers")?;
    let target = ask(
        "Detection target override (optional; Enter = campaign target)",
        "",
    )?;
    let control = ask(
        "Native control target (optional; Enter = detection target)",
        "",
    )?;
    let lab = ask("Enable LAB-ONLY redzone unpoison? [y/N]", "N")?;
    let lab_bytes = if lab.eq_ignore_ascii_case("y") || lab.eq_ignore_ascii_case("yes") {
        ask("Lab unpoison bytes", "4096")?
    } else {
        String::new()
    };
    let max_probes = ask("Maximum byte probes", "64")?;
    session.surface_json = ask(
        "Surface JSON for reachability (optional)",
        &session.surface_json,
    )?;
    let mut args = vec![
        "dossier".to_owned(),
        "--db".to_owned(),
        session.db.clone(),
        "--campaign".to_owned(),
        session.campaign.clone(),
        "--out".to_owned(),
        out,
        "--max-probes".to_owned(),
        max_probes,
    ];
    push(&mut args, "--crash", &crash);
    push(&mut args, "--target", &target);
    push(&mut args, "--control-target", &control);
    push(&mut args, "--manifest", &session.manifest);
    push(&mut args, "--surface", &session.surface_json);
    if !lab_bytes.is_empty() {
        args.push("--lab-unpoison".to_owned());
        push(&mut args, "--lab-unpoison-bytes", &lab_bytes);
    }
    run_child(&args)
}

fn bundle(session: &mut Session) -> Result<(), CliError> {
    session.db = ask("SQLite database", &session.db)?;
    session.campaign = ask("Campaign id", &session.campaign)?;
    let out = ask("Bundle output directory", "bundles")?;
    let minimized = ask("Minimized directory", "minimized")?;
    run_child(&[
        "bundle".to_owned(),
        "--db".to_owned(),
        session.db.clone(),
        "--campaign".to_owned(),
        session.campaign.clone(),
        "--out".to_owned(),
        out,
        "--minimized-dir".to_owned(),
        minimized,
    ])
}

fn bench(_session: &mut Session) -> Result<(), CliError> {
    let before = ask("Before binary", "")?;
    let after = ask("After binary", "")?;
    let seeds = ask("Seed corpus directory", "seeds")?;
    let trials = ask("Trials", "30")?;
    let seconds = ask("Trial seconds", "10")?;
    run_child(&[
        "bench".to_owned(),
        "--arm".to_owned(),
        format!("before={before}"),
        "--arm".to_owned(),
        format!("after={after}"),
        "--seeds".to_owned(),
        seeds,
        "--trials".to_owned(),
        trials,
        "--trial-seconds".to_owned(),
        seconds,
        "--target-arg".to_owned(),
        "@@".to_owned(),
    ])
}

fn rank_eval(session: &mut Session) -> Result<(), CliError> {
    session.target = ask("Source tree", &session.target)?;
    let truth = ask("Ground-truth file", "")?;
    let k = ask("K", "10")?;
    session.compile_commands = ask(
        "compile_commands.json (optional)",
        &session.compile_commands,
    )?;
    session.header = ask("Public header (optional)", &session.header)?;
    let mut args = vec![
        "rank-eval".to_owned(),
        session.target.clone(),
        "--ground-truth".to_owned(),
        truth,
        "--k".to_owned(),
        k,
    ];
    push(&mut args, "--compile-commands", &session.compile_commands);
    push(&mut args, "--header", &session.header);
    run_child(&args)
}

fn llm(session: &mut Session) -> Result<(), CliError> {
    let harness = ask("Harness to improve (optional; Enter = ask a question)", "")?;
    let endpoint = ask("LLM endpoint", "http://127.0.0.1:11434")?;
    let model = ask("LLM model", "qwen2.5-coder:3b")?;
    let api = ask("LLM API (auto/ollama/openai-compatible)", "auto")?;
    let timeout = ask("LLM request timeout (seconds)", "180")?;
    let allow_remote = ask("Allow a non-loopback HTTP endpoint? [y/N]", "N")?;
    let mut args = vec![
        "llm".to_owned(),
        "--endpoint".to_owned(),
        endpoint,
        "--model".to_owned(),
        model,
        "--api".to_owned(),
        api,
        "--timeout".to_owned(),
        timeout,
    ];
    if allow_remote.eq_ignore_ascii_case("y") || allow_remote.eq_ignore_ascii_case("yes") {
        args.push("--allow-remote".to_owned());
    }
    if harness.is_empty() {
        let question = ask(
            "Question for local model",
            "Explain the five harness oracles",
        )?;
        args.extend(["--ask".to_owned(), question]);
    } else {
        let seeds = ask("Seeds for oracle verification (optional)", &session.seeds)?;
        let include = ask("Include directories (comma separated)", &session.target)?;
        let library = ask("Library/archive (optional)", &session.library)?;
        args.extend(["--harness".to_owned(), harness, "--seeds".to_owned(), seeds]);
        for value in split_list(&include) {
            args.extend(["--include".to_owned(), value]);
        }
        push(&mut args, "--library", &library);
    }
    run_child(&args)
}

fn diff_fuzz(session: &mut Session) -> Result<(), CliError> {
    let repo = ask("Repository or source tree", &session.target)?;
    let range = ask("Git diff range", "HEAD~1..HEAD")?;
    session.work = ask("Work directory", &session.work)?;
    session.seeds = ask("Seed corpus directory", &session.seeds)?;
    session.header = ask("Public header (optional; Enter = auto)", &session.header)?;
    let duration = ask("Total fuzzing duration (seconds)", "60")?;
    let instances = ask("Parallel instances", "2")?;
    let max_targets = ask("Maximum verified targets", "3")?;
    let sarif = ask("SARIF output (optional)", "")?;
    let mut args = vec![
        "diff-fuzz".to_owned(),
        repo,
        "--range".to_owned(),
        range,
        "--work".to_owned(),
        session.work.clone(),
        "--seeds".to_owned(),
        session.seeds.clone(),
        "--duration".to_owned(),
        duration,
        "--instances".to_owned(),
        instances,
        "--max-targets".to_owned(),
        max_targets,
    ];
    push(&mut args, "--header", &session.header);
    push(&mut args, "--sarif", &sarif);
    let agentic = ask("Use the agentic LLM loop? [y/N]", "N")?;
    if agentic.eq_ignore_ascii_case("y") || agentic.eq_ignore_ascii_case("yes") {
        let model = ask("LLM model", "qwen2.5-coder:3b")?;
        args.extend(["--llm".to_owned(), "--llm-model".to_owned(), model]);
    }
    run_child(&args)
}

fn hangs(session: &mut Session) -> Result<(), CliError> {
    session.findings = ask("Findings directory", &session.findings)?;
    let target = ask(
        "Instrumented harness binary",
        &format!("{}.harness", session.harness),
    )?;
    let timeout = ask("Per-input timeout (milliseconds)", "2000")?;
    let max_hangs = ask("Maximum hang inputs", "32")?;
    run_child(&[
        "hangs".to_owned(),
        "--findings".to_owned(),
        session.findings.clone(),
        "--target".to_owned(),
        target,
        "--timeout-ms".to_owned(),
        timeout,
        "--max-hangs".to_owned(),
        max_hangs,
    ])
}

#[allow(clippy::too_many_lines)]
fn wizard(session: &mut Session) -> Result<(), CliError> {
    session.target = ask("Source path or Git URL", &session.target)?;
    session.work = ask("Work directory", &session.work)?;
    let target = ask("Build target (optional)", "")?;
    let mut build_args = vec![
        "build".to_owned(),
        session.target.clone(),
        "--work".to_owned(),
        session.work.clone(),
    ];
    push(&mut build_args, "--target", &target);
    run_child_no_pause(&build_args)?;
    session.manifest = format!("{}/build/build_manifest.json", session.work);

    session.compile_commands = ask(
        "compile_commands.json",
        &format!("{}/build/cmake-asan/compile_commands.json", session.work),
    )?;
    session.header = ask("Public header (optional)", &session.header)?;
    let mut surface_args = vec![
        "surface".to_owned(),
        session.target.clone(),
        "--top".to_owned(),
        "10".to_owned(),
    ];
    push(
        &mut surface_args,
        "--compile-commands",
        &session.compile_commands,
    );
    push(&mut surface_args, "--header", &session.header);
    push(&mut surface_args, "--manifest", &session.manifest);
    run_child_no_pause(&surface_args)?;

    session.entry = ask("Entry point (empty = top ranked)", "")?;
    session.harness = ask("Harness output", &format!("{}/harness.c", session.work))?;
    let mut harness_args = vec![
        "harness".to_owned(),
        session.target.clone(),
        "--out".to_owned(),
        session.harness.clone(),
    ];
    push(
        &mut harness_args,
        "--compile-commands",
        &session.compile_commands,
    );
    push(&mut harness_args, "--header", &session.header);
    push(&mut harness_args, "--entry", &session.entry);
    push(&mut harness_args, "--manifest", &session.manifest);
    run_child_no_pause(&harness_args)?;

    session.seeds = ask("Seed corpus directory", &session.seeds)?;
    session.library = ask("Library/archive path (optional)", &session.library)?;
    session.flags = ask("Link flags (comma separated; e.g. -lz)", &session.flags)?;
    let mut verify_args = vec![
        "verify".to_owned(),
        session.harness.clone(),
        "--seeds".to_owned(),
        session.seeds.clone(),
    ];
    if !session.target.is_empty() {
        verify_args.extend(["--include".to_owned(), session.target.clone()]);
    }
    let pass_dir = Path::new(&session.work).join("build/cmake-asan");
    if pass_dir.is_dir() {
        verify_args.extend(["--include".to_owned(), pass_dir.display().to_string()]);
    }
    push(&mut verify_args, "--library", &session.library);
    for value in split_list(&session.flags) {
        verify_args.extend(["--flag".to_owned(), value]);
    }
    push(&mut verify_args, "--manifest", &session.manifest);
    run_child_no_pause(&verify_args)?;

    session.findings = ask("Findings directory", &format!("{}/findings", session.work))?;
    session.db = ask("SQLite database", &format!("{}/redzone.db", session.work))?;
    let duration = ask("Fuzz duration (seconds)", "60")?;
    let instances = ask("Instances", "2")?;
    run_child(&[
        "fuzz".to_owned(),
        "--target".to_owned(),
        format!("{}.harness", session.harness),
        "--seeds".to_owned(),
        session.seeds.clone(),
        "--findings".to_owned(),
        session.findings.clone(),
        "--db".to_owned(),
        session.db.clone(),
        "--duration".to_owned(),
        duration,
        "--instances".to_owned(),
        instances,
        "--target-arg".to_owned(),
        "@@".to_owned(),
        "--manifest".to_owned(),
        session.manifest.clone(),
    ])
}

fn push(args: &mut Vec<String>, flag: &str, value: &str) {
    if !value.trim().is_empty() {
        args.push(flag.to_owned());
        args.push(value.to_owned());
    }
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}
