mod tui;

use bloodstone_core::autoscan::{self, AutoScanEvent};
use bloodstone_core::settings::Settings;
use bloodstone_core::vault::{self, Vault};
use bloodstone_core::{engine::DEFAULT_THRESHOLD, monitor::Watcher, persistence, qr, quarantine::user_db_path, totp, utils, Quarantine, ScanResult, Scanner, SignatureDb, Verdict};
use std::sync::atomic::AtomicBool;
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
        /// Files and folders to scan (any number)
        #[arg(required_unless_present = "full")]
        paths: Vec<PathBuf>,
        /// Full system scan: every drive on Windows, `/` on macOS and Linux (can take hours)
        #[arg(long, conflicts_with = "paths")]
        full: bool,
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
    /// YARA rules applied to every scan
    Yara {
        #[command(subcommand)]
        action: YAction,
    },
    /// Interactive terminal UI
    Tui,
    /// Two-factor authenticator codes (encrypted vault)
    #[command(name = "2fa")]
    TwoFa {
        #[command(subcommand)]
        action: Option<TwoFaAction>,
    },
    /// Scan now, then again every interval, until stopped (Ctrl+C)
    Autoscan {
        /// Folders to scan (default: the saved auto-scan folders)
        paths: Vec<PathBuf>,
        /// Minutes between scans (default: the saved interval)
        #[arg(short, long)]
        every: Option<u64>,
        /// Quarantine infected files
        #[arg(short, long)]
        quarantine: bool,
        /// Turn auto-scan on in the GUI/TUI settings and exit
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Turn auto-scan off in the GUI/TUI settings and exit
        #[arg(long)]
        disable: bool,
    },
    /// Generate strong random passwords
    Genpass {
        #[arg(short, long, default_value_t = 20)]
        length: usize,
        #[arg(short = 'n', long, default_value_t = 1)]
        count: usize,
        #[arg(long)]
        no_symbols: bool,
        /// Avoid look-alike characters (0/O, 1/l/I)
        #[arg(long)]
        no_ambiguous: bool,
    },
    /// Check a password's strength (typed at a hidden prompt, never stored)
    Strength,
    /// Hash a file (MD5, SHA-1, SHA-256, SHA-512) and optionally verify a published checksum
    Hash {
        file: PathBuf,
        /// Expected checksum (any of the algorithms); exit code 1 if it doesn't match
        #[arg(long)]
        expect: Option<String>,
    },
    /// Overwrite a file with random data, then delete it
    Shred {
        file: PathBuf,
        #[arg(short, long, default_value_t = 3)]
        passes: u32,
        /// Don't ask for confirmation
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum TwoFaAction {
    /// Show current codes (default)
    Codes,
    /// Add an account from a Base32 setup key or an otpauth:// link
    Add {
        key_or_link: String,
        #[arg(long, default_value = "")]
        issuer: String,
        #[arg(long, default_value = "")]
        account: String,
    },
    /// Add accounts from QR code images (screenshots, photos)
    Import { images: Vec<PathBuf> },
    /// Remove an account by its number from `2fa codes`
    Remove { number: usize },
    /// Change the vault passphrase
    Passwd,
}

#[derive(Subcommand)]
enum YAction {
    /// Show the installed rule files and how many rules they hold
    List,
    /// Add a .yar/.yara file, or every rule file in a folder (each must compile)
    Import { path: PathBuf },
    /// Remove an installed rule file by name
    Remove { name: String },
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
        Verdict::Infected => println!("{}", color("31", &format!("threat      {}  ({})", r.path.display(), r.threat))),
        Verdict::Suspicious => println!("{}", color("33", &format!("suspicious  {}  ({})", r.path.display(), r.threat))),
        Verdict::Error => println!("{}", color("2", &format!("error       {}: {}", r.path.display(), r.reasons.join("; ")))),
        Verdict::Clean if verbose => println!("{}", color("32", &format!("ok          {}", r.path.display()))),
        _ => {}
    }
    if matches!(r.verdict, Verdict::Infected | Verdict::Suspicious) {
        for reason in &r.reasons {
            println!("{}", color("2", &format!("            - {reason}")));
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
        Cmd::Scan { paths, full, quarantine, exclude, threshold, verbose, json } => {
            let db = SignatureDb::load(Some(&user_db_path()));
            let mut sc = if full { Scanner::for_full_scan(db) } else { Scanner::new(db) };
            sc.threshold = threshold;
            sc.exclude.extend(exclude);
            let roots = if full { bloodstone_core::system_roots() } else { paths };
            if let Some(p) = roots.iter().find(|p| !p.exists()) {
                return Err(format!("{}: no such file or directory", p.display()));
            }
            if !json {
                let st = bloodstone_core::yara::status();
                if st.rules > 0 {
                    eprintln!("Using {} YARA rules from {} files.", st.rules, st.files - st.errors.len());
                }
                for (f, e) in &st.errors {
                    eprintln!("YARA file not loaded: {}: {e}", f.display());
                }
            }
            if full && !json {
                let list: Vec<String> = roots.iter().map(|r| r.display().to_string()).collect();
                eprintln!("Full system scan of {}. This can take a long time; press Ctrl+C to stop.", list.join(", "));
            }
            let q = if quarantine { Some(Quarantine::open(None).map_err(io)?) } else { None };
            // A full scan can see millions of files: JSON then lists findings only.
            let keep_all = json && !full;
            let mut all = vec![];
            let t0 = Instant::now();
            let sum = sc.scan_paths(&roots, None, |r| {
                if !json {
                    print_result(r, verbose);
                }
                if keep_all && r.verdict != Verdict::Skipped {
                    all.push(r.clone());
                }
            });
            let (mut inf, mut sus) = (0, 0);
            for r in &sum.findings {
                if r.verdict == Verdict::Infected {
                    inf += 1;
                    if let Some(q) = &q {
                        match q.add(&r.path, &r.threat) {
                            Ok(it) => eprintln!("{}", color("2", &format!("moved to quarantine: {} ({})", r.path.display(), it.id))),
                            Err(e) => eprintln!("quarantine failed for {}: {e}", r.path.display()),
                        }
                    }
                } else {
                    sus += 1;
                }
            }
            if json {
                let out = if keep_all { &all } else { &sum.findings };
                println!("{}", serde_json::to_string_pretty(out).unwrap());
            }
            let total = sum.checked + sum.errors;
            eprintln!("\n{total} files checked in {:.1}s: {inf} threats, {sus} to review, {} errors", t0.elapsed().as_secs_f32(), sum.errors);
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
                            println!("{}", color("2", &format!("            moved to quarantine ({})", it.id)));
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
        Cmd::Yara { action } => {
            use bloodstone_core::yara;
            if !yara::AVAILABLE {
                return Err("this build of BloodStone has no YARA support".into());
            }
            match action {
                YAction::List => {
                    let dir = yara::rules_dir();
                    let files = yara::rule_files(&dir);
                    if files.is_empty() {
                        println!("No YARA rules installed. Add some with: bloodstone yara import FILE_OR_FOLDER");
                    } else {
                        let st = yara::status();
                        for f in &files {
                            let bad = st.errors.iter().find(|(p, _)| p == f);
                            let name = f.strip_prefix(&dir).unwrap_or(f).display().to_string();
                            match bad {
                                Some((_, e)) => println!("{name}  (not loaded: {e})"),
                                None => println!("{name}"),
                            }
                        }
                        println!("\n{} rules from {} files in {}", st.rules, st.files - st.errors.len(), dir.display());
                    }
                }
                YAction::Import { path } => {
                    let (n, skipped) = yara::import(&path)?;
                    for s in &skipped {
                        eprintln!("skipped {s}");
                    }
                    println!("imported {n} rule {}; {} rules active", if n == 1 { "file" } else { "files" }, yara::status().rules);
                }
                YAction::Remove { name } => {
                    yara::remove(&name)?;
                    println!("removed {name}; {} rules active", yara::status().rules);
                }
            }
            Ok(0)
        }
        Cmd::Update { file } => {
            let mut db = SignatureDb::load(Some(&user_db_path()));
            let n = db.merge_file(&file)?;
            db.save_user_db(&user_db_path())?;
            println!("merged {n} signatures; {} hashes, {} patterns active", db.hashes.len(), db.patterns.len());
            Ok(0)
        }
        Cmd::Tui => tui::run().map(|_| 0).map_err(io),
        Cmd::TwoFa { action } => two_fa(action.unwrap_or(TwoFaAction::Codes)),
        Cmd::Autoscan { paths, every, quarantine, enable, disable } => {
            let mut settings = Settings::load();
            if enable || disable {
                settings.autoscan.enabled = enable;
                if let Some(m) = every {
                    settings.autoscan.interval_minutes = m.max(1);
                }
                if !paths.is_empty() {
                    settings.autoscan.paths = paths;
                }
                settings.save()?;
                println!("auto-scan {} (every {} min: {})", if enable { "enabled" } else { "disabled" }, settings.autoscan.interval_minutes,
                    settings.autoscan.paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "));
                return Ok(0);
            }
            let mut s = settings.autoscan;
            if !paths.is_empty() {
                s.paths = paths;
            }
            if let Some(m) = every {
                s.interval_minutes = m.max(1);
            }
            s.quarantine = quarantine;
            println!("BloodStone auto-scan: every {} min on {}  (Ctrl+C to stop)", s.interval_minutes, s.paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "));
            let stop = AtomicBool::new(false);
            autoscan::run(&s, &stop, |e| match e {
                AutoScanEvent::Started { run } => println!("{}", color("2", &format!("[run {run}] scanning…"))),
                AutoScanEvent::Threat { result, quarantined } => {
                    print_result(&result, false);
                    if let Some(id) = quarantined {
                        println!("{}", color("2", &format!("            moved to quarantine ({id})")));
                    }
                }
                AutoScanEvent::Finished { run, files, infected, suspicious, .. } => println!("[run {run}] {files} files: {infected} infected, {suspicious} suspicious"),
                AutoScanEvent::Waiting { next_unix } => println!("{}", color("2", &format!("next scan in {} min", next_unix.saturating_sub(totp::now()).div_ceil(60)))),
            });
            Ok(0)
        }
        Cmd::Genpass { length, count, no_symbols, no_ambiguous } => {
            let o = utils::PasswordOptions { length, symbols: !no_symbols, avoid_ambiguous: no_ambiguous, ..Default::default() };
            for _ in 0..count.max(1) {
                println!("{}", utils::generate_password(&o)?);
            }
            Ok(0)
        }
        Cmd::Strength => {
            let pw = rpassword::prompt_password("Password to check (hidden): ").map_err(io)?;
            let (bits, s) = utils::password_strength(&pw);
            println!("{} (≈{bits:.0} bits of entropy)", s.label());
            Ok((s < utils::Strength::Fair) as u8)
        }
        Cmd::Hash { file, expect } => {
            let h = utils::hash_file(&file).map_err(io)?;
            println!("{}  ({} bytes)\nMD5      {}\nSHA-1    {}\nSHA-256  {}\nSHA-512  {}", file.display(), h.size, h.md5, h.sha1, h.sha256, h.sha512);
            match expect.map(|e| h.matches(&e)) {
                Some(Some(alg)) => {
                    println!("{}", color("32", &format!("checksum matches ({alg})")));
                    Ok(0)
                }
                Some(None) => {
                    println!("{}", color("31", "checksum does not match"));
                    Ok(1)
                }
                None => Ok(0),
            }
        }
        Cmd::Shred { file, passes, yes } => {
            if !yes {
                eprint!("Permanently overwrite and delete {}? Type YES: ", file.display());
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).map_err(io)?;
                if line.trim() != "YES" {
                    println!("cancelled");
                    return Ok(1);
                }
            }
            utils::shred_file(&file, passes).map_err(io)?;
            println!("shredded {}", file.display());
            Ok(0)
        }
    }
}

/// Passphrase from BLOODSTONE_PASSPHRASE (for scripts) or a hidden prompt.
fn passphrase(prompt: &str) -> Result<String, String> {
    if let Ok(p) = std::env::var("BLOODSTONE_PASSPHRASE") {
        return Ok(p);
    }
    rpassword::prompt_password(prompt).map_err(|e| e.to_string())
}

fn open_vault(create_if_missing: bool) -> Result<Vault, String> {
    let path = vault::default_path();
    if Vault::exists(&path) {
        return Vault::unlock(&path, &passphrase("Authenticator passphrase: ")?);
    }
    if !create_if_missing {
        return Err("no authenticator yet — add an account first with `bloodstone 2fa add` or `2fa import`".into());
    }
    eprintln!("Creating a new encrypted authenticator. The passphrase cannot be recovered if forgotten.");
    let p1 = passphrase("New passphrase (8+ characters): ")?;
    let p2 = if std::env::var("BLOODSTONE_PASSPHRASE").is_ok() { p1.clone() } else { passphrase("Repeat passphrase: ")? };
    if p1 != p2 {
        return Err("passphrases do not match".into());
    }
    Vault::create(&path, &p1)
}

fn two_fa(action: TwoFaAction) -> Result<u8, String> {
    match action {
        TwoFaAction::Codes => {
            let v = open_vault(false)?;
            if v.accounts.is_empty() {
                println!("No accounts yet. Add one with `bloodstone 2fa add KEY --issuer NAME` or `bloodstone 2fa import qr.png`.");
            }
            for (i, a) in v.accounts.iter().enumerate() {
                let code = a.code();
                let (l, r) = code.split_at(code.len() / 2);
                println!("{:>2}. {}  {:>2}s  {}", i + 1, color("1", &format!("{l} {r}")), a.remaining(), a.label());
            }
            Ok(0)
        }
        TwoFaAction::Add { key_or_link, issuer, account } => {
            let a = totp::parse_input(&issuer, &account, &key_or_link)?;
            if a.issuer.is_empty() && a.name.is_empty() {
                return Err("give the account a name with --issuer and/or --account".into());
            }
            let mut v = open_vault(true)?;
            let label = a.label();
            v.add(a)?;
            println!("added {label}");
            Ok(0)
        }
        TwoFaAction::Import { images } => {
            if images.is_empty() {
                return Err("give one or more QR code image files".into());
            }
            let mut v = open_vault(true)?;
            let mut failed = 0;
            for img in images {
                match qr::decode_file(&img).and_then(|texts| texts.iter().map(|t| totp::parse_otpauth(t)).collect::<Result<Vec<_>, _>>()) {
                    Ok(accts) => {
                        for a in accts {
                            let label = a.label();
                            match v.add(a) {
                                Ok(()) => println!("added {label}  (from {})", img.display()),
                                Err(e) => {
                                    failed += 1;
                                    eprintln!("{}: {e}", img.display());
                                }
                            }
                        }
                    }
                    Err(e) => {
                        failed += 1;
                        eprintln!("{}: {e}", img.display());
                    }
                }
            }
            Ok((failed > 0) as u8)
        }
        TwoFaAction::Remove { number } => {
            let mut v = open_vault(false)?;
            let a = v.remove(number.checked_sub(1).ok_or("numbers start at 1")?)?;
            println!("removed {}", a.label());
            Ok(0)
        }
        TwoFaAction::Passwd => {
            let mut v = open_vault(false)?;
            let p1 = rpassword::prompt_password("New passphrase: ").map_err(|e| e.to_string())?;
            let p2 = rpassword::prompt_password("Repeat new passphrase: ").map_err(|e| e.to_string())?;
            if p1 != p2 {
                return Err("passphrases do not match".into());
            }
            v.change_passphrase(&p1)?;
            println!("passphrase changed");
            Ok(0)
        }
    }
}
