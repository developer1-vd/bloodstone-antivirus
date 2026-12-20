mod tui;

use bloodstone_core::{engine::DEFAULT_THRESHOLD, monitor::Watcher, persistence, quarantine::user_db_path, Quarantine, ScanResult, Scanner, SignatureDb, Verdict};
use clap::{Parser, Subcommand};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "bloodstone", version, about = "BloodStone antivirus (run without arguments for the terminal UI)")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan files or folders
    Scan {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Quarantine infected files
        #[arg(short, long)]
        quarantine: bool,
        /// Path to skip (repeatable)
        #[arg(short = 'x', long)]
        exclude: Vec<PathBuf>,
        /// Heuristic sensitivity (lower = stricter)
        #[arg(short, long, default_value_t = DEFAULT_THRESHOLD)]
        threshold: u32,
        #[arg(short, long)]
        verbose: bool,
        #[arg(long)]
        json: bool,
    },
    /// Real-time protection of folders
    Watch {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        #[arg(short, long)]
        quarantine: bool,
        /// Poll interval in seconds
        #[arg(short, long, default_value_t = 2.0)]
        interval: f64,
    },
    /// Manage quarantined files
    Quarantine {
        #[command(subcommand)]
        action: QAction,
    },
    /// Audit autostart locations
    Persistence,
    /// Merge a signature database (JSON)
    Update { file: PathBuf },
    /// Interactive terminal UI
    Tui,
}

#[derive(Subcommand)]
enum QAction {
    List,
    Restore { id: String },
    Delete { id: String },
}

fn color(code: &str, s: &str) -> String {
    if std::io::stdout().is_terminal() { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
}

fn print_result(r: &ScanResult, verbose: bool) {
    match r.verdict {
        Verdict::Infected => println!("{}", color("1;31", &format!("[INFECTED]   {}  -> {}", r.path.display(), r.threat))),
        Verdict::Suspicious => println!("{}", color("33", &format!("[SUSPICIOUS] {}  -> {}", r.path.display(), r.threat))),
        Verdict::Error => println!("{}", color("2", &format!("[error]      {}: {}", r.path.display(), r.reasons.join("; ")))),
        Verdict::Clean if verbose => println!("{}", color("32", &format!("[clean]      {}", r.path.display()))),
        _ => {}
    }
    if matches!(r.verdict, Verdict::Infected | Verdict::Suspicious) {
        for reason in &r.reasons {
            println!("{}", color("2", &format!("               - {reason}")));
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.cmd.unwrap_or(Cmd::Tui)) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("bloodstone: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cmd: Cmd) -> Result<u8, String> {
    let io = |e: std::io::Error| e.to_string();
    match cmd {
        Cmd::Scan { paths, quarantine, exclude, threshold, verbose, json } => {
            let mut sc = Scanner::new(SignatureDb::load(Some(&user_db_path())));
            sc.threshold = threshold;
            sc.exclude = exclude;
            let q = if quarantine { Some(Quarantine::open(None).map_err(io)?) } else { None };
            if std::io::stdout().is_terminal() {
                println!("{}", color("1;31", bloodstone_core::BANNER));
            }
            let (mut total, mut inf, mut sus, mut errs) = (0, 0, 0, 0);
            let mut all = vec![];
            let t0 = Instant::now();
            for p in &paths {
                if !p.exists() {
                    return Err(format!("{}: no such file or directory", p.display()));
                }
                for r in sc.scan(p, None, |r| if !json { print_result(r, verbose) }) {
                    total += 1;
                    match r.verdict {
                        Verdict::Infected => {
                            inf += 1;
                            if let Some(q) = &q {
                                match q.add(&r.path, &r.threat) {
                                    Ok(it) => println!("{}", color("1;31", &format!("   quarantined as {}", it.id))),
                                    Err(e) => eprintln!("   quarantine failed: {e}"),
                                }
                            }
                        }
                        Verdict::Suspicious => sus += 1,
                        Verdict::Error => errs += 1,
                        _ => {}
                    }
                    if json {
                        all.push(r);
                    }
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&all).unwrap());
            }
            eprintln!("\nScanned {total} files in {:.1}s: {inf} infected, {sus} suspicious, {errs} errors", t0.elapsed().as_secs_f32());
            Ok((inf > 0) as u8)
        }
        Cmd::Watch { paths, quarantine, interval } => {
            let sc = Scanner::new(SignatureDb::load(Some(&user_db_path())));
            let q = if quarantine { Some(Quarantine::open(None).map_err(io)?) } else { None };
            let mut w = Watcher::new(&sc, &paths);
            println!("BloodStone real-time protection on {} folder(s)  (Ctrl+C to stop)", paths.len());
            loop {
                std::thread::sleep(Duration::from_secs_f64(interval));
                for r in w.poll() {
                    print_result(&r, false);
                    if let (Some(q), Verdict::Infected) = (&q, r.verdict) {
                        if let Ok(it) = q.add(&r.path, &r.threat) {
                            println!("{}", color("1;31", &format!("   quarantined as {}", it.id)));
                        }
                    }
                }
            }
        }
        Cmd::Quarantine { action } => {
            let q = Quarantine::open(None).map_err(io)?;
            match action {
                QAction::List => {
                    for it in q.list() {
                        println!("{}  {:<24} {}", it.id, it.threat, it.original_path.display());
                    }
                }
                QAction::Restore { id } => println!("restored to {}", q.restore(&id, None).map_err(io)?.display()),
                QAction::Delete { id } => {
                    q.delete(&id).map_err(io)?;
                    println!("deleted {id}");
                }
            }
            Ok(0)
        }
        Cmd::Persistence => {
            let entries = persistence::audit();
            for e in &entries {
                let (tag, c) = if e.suspicious { ("[!]", "33") } else { ("   ", "2") };
                println!("{}", color(c, &format!("{tag} {}\n      {}", e.location, e.detail)));
            }
            let bad = entries.iter().filter(|e| e.suspicious).count();
            println!("\n{} autostart entries, {bad} suspicious", entries.len());
            Ok((bad > 0) as u8)
        }
        Cmd::Update { file } => {
            let mut db = SignatureDb::load(Some(&user_db_path()));
            let n = db.merge_file(&file)?;
            db.save_user_db(&user_db_path())?;
            println!("merged {n} signatures; {} hashes, {} patterns active", db.hashes.len(), db.patterns.len());
            Ok(0)
        }
        Cmd::Tui => tui::run().map(|_| 0).map_err(io),
    }
}
