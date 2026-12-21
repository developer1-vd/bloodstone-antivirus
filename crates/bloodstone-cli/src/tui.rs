//! Terminal UI (ratatui). Tabs: Scan (+ auto-scan), Quarantine, Autostart, Authenticator, Utilities.
use bloodstone_core::autoscan::{self, AutoScanEvent};
use bloodstone_core::settings::Settings;
use bloodstone_core::utils::{self, FileHashes, PasswordOptions, Strength};
use bloodstone_core::{persistence, qr, quarantine::user_db_path, totp, vault, vault::Vault, Quarantine, ScanResult, Scanner, SignatureDb, Verdict};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::{
    prelude::*,
    widgets::{Block, BorderType, List, ListItem, ListState, Paragraph, Tabs, Wrap},
};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

// Calm palette: grey chrome, a restrained garnet accent, red only for actual threats.
const ACCENT: Color = Color::Rgb(194, 65, 79);
const DANGER: Color = Color::Rgb(232, 98, 98);
const AMBER: Color = Color::Rgb(214, 160, 64);
const GOOD: Color = Color::Rgb(92, 184, 128);
const DIM: Color = Color::Rgb(130, 132, 138);
const BORDER: Color = Color::Rgb(78, 80, 86);
const SEL: Color = Color::Rgb(48, 50, 56);
const TABS: [&str; 5] = ["Scan", "Quarantine", "Autostart", "Authenticator", "Utilities"];
const INTERVALS: [u64; 7] = [15, 30, 60, 180, 360, 720, 1440];
const AUTO_LOCK: Duration = Duration::from_secs(5 * 60);

enum Msg {
    Result(ScanResult),
    Done,
}

/// What a text prompt at the bottom of the screen is asking for.
#[derive(Clone)]
enum Ask {
    ScanPath,
    YaraImport,
    Unlock,
    NewPass,
    ConfirmPass(String),
    AddService,
    AddAccount(String),
    AddSecret(String, String),
    ImportQr,
    DeleteAccount(usize),
    HashPath,
    Verify,
    Strength,
    ShredPath,
    ShredConfirm(PathBuf),
}

struct Prompt {
    ask: Ask,
    title: String,
    buf: String,
    masked: bool,
}

struct App {
    tab: usize,
    path: String,
    scanning: bool,
    scan_full: bool,
    /// Number of YARA rules in use.
    yara_rules: usize,
    /// File the running scan last looked at.
    current: String,
    scanned: usize,
    findings: Vec<ScanResult>,
    scan_state: ListState,
    rx: Option<mpsc::Receiver<Msg>>,
    cancel: Arc<AtomicBool>,
    q_items: Vec<bloodstone_core::quarantine::Item>,
    q_state: ListState,
    autostart: Vec<persistence::Entry>,
    a_state: ListState,
    // auto-scan
    settings: Settings,
    as_stop: Option<Arc<AtomicBool>>,
    as_rx: Option<mpsc::Receiver<AutoScanEvent>>,
    as_status: String,
    // authenticator
    vault: Option<Vault>,
    v_state: ListState,
    last_key: Instant,
    // utilities
    pw_opts: PasswordOptions,
    password: String,
    hashes: Option<(PathBuf, FileHashes)>,
    strength: Option<(f64, Strength)>,
    prompt: Option<Prompt>,
    status: String,
    quit: bool,
}

impl App {
    fn new() -> Self {
        let settings = Settings::load();
        let pw_opts = PasswordOptions::default();
        let mut app = App {
            tab: 0, path: downloads(), scanning: false, scan_full: false, yara_rules: bloodstone_core::yara::status().rules, current: String::new(), scanned: 0, findings: vec![],
            scan_state: ListState::default(), rx: None, cancel: Arc::new(AtomicBool::new(false)),
            q_items: vec![], q_state: ListState::default(), autostart: vec![], a_state: ListState::default(),
            settings, as_stop: None, as_rx: None, as_status: "off".into(),
            vault: None, v_state: ListState::default(), last_key: Instant::now(),
            password: utils::generate_password(&pw_opts).unwrap_or_default(), pw_opts, hashes: None, strength: None,
            prompt: None,
            status: "Tab/1-5 switch tabs · s scan · e edit path · A auto-scan · q quit".into(), quit: false,
        };
        app.refresh_q();
        if app.settings.autoscan.enabled {
            app.restart_autoscan();
        }
        app
    }

    fn ask(&mut self, ask: Ask, title: &str, masked: bool, initial: &str) {
        self.prompt = Some(Prompt { ask, title: title.into(), buf: initial.into(), masked });
    }

    fn refresh_q(&mut self) {
        self.q_items = Quarantine::open(None).map(|q| q.list()).unwrap_or_default();
        sel_fix(&mut self.q_state, self.q_items.len());
    }

    // ---------- scanning ----------
    /// Scan the paths in the path field (several can be separated with `;`), or the whole system.
    fn start_scan(&mut self, full: bool) {
        if self.scanning {
            return;
        }
        let roots: Vec<PathBuf> = if full {
            bloodstone_core::system_roots()
        } else {
            self.path.split(';').map(str::trim).filter(|p| !p.is_empty()).map(PathBuf::from).collect()
        };
        if roots.is_empty() {
            self.status = "Type a path first (e to edit).".into();
            return;
        }
        if let Some(p) = roots.iter().find(|p| !p.exists()) {
            self.status = format!("Path not found: {}", p.display());
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel.clone();
        std::thread::spawn(move || {
            let db = SignatureDb::load(Some(&user_db_path()));
            let sc = if full { Scanner::for_full_scan(db) } else { Scanner::new(db) };
            sc.scan_paths(&roots, Some(&cancel), |r| {
                let _ = tx.send(Msg::Result(r.clone()));
            });
            let _ = tx.send(Msg::Done);
        });
        self.rx = Some(rx);
        self.scanning = true;
        self.scan_full = full;
        self.scanned = 0;
        self.current.clear();
        self.findings.clear();
        self.scan_state.select(None);
        self.status = if full { "Full system scan running. This can take a long time (x to cancel)." } else { "Scanning… (x to cancel)" }.into();
    }

    fn stop_autoscan(&mut self) {
        if let Some(s) = self.as_stop.take() {
            s.store(true, Ordering::Relaxed);
        }
        self.as_rx = None;
        self.as_status = "off".into();
    }

    fn restart_autoscan(&mut self) {
        self.stop_autoscan();
        if !self.settings.autoscan.enabled {
            return;
        }
        let s = self.settings.autoscan.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let s2 = stop.clone();
        std::thread::spawn(move || autoscan::run(&s, &s2, |e| {
            let _ = tx.send(e);
        }));
        self.as_stop = Some(stop);
        self.as_rx = Some(rx);
        self.as_status = "starting…".into();
    }

    fn change_autoscan(&mut self, f: impl FnOnce(&mut Settings)) {
        f(&mut self.settings);
        if let Err(e) = self.settings.save() {
            self.status = format!("Could not save settings: {e}");
        }
        self.restart_autoscan();
    }

    fn drain(&mut self) {
        if let Some(rx) = &self.rx {
            let mut done = false;
            while let Ok(m) = rx.try_recv() {
                match m {
                    Msg::Result(r) => {
                        self.scanned += 1;
                        self.current = r.path.display().to_string();
                        if matches!(r.verdict, Verdict::Infected | Verdict::Suspicious) {
                            self.findings.push(r);
                            if self.scan_state.selected().is_none() {
                                self.scan_state.select(Some(0));
                            }
                        }
                    }
                    Msg::Done => done = true,
                }
            }
            if done {
                self.scanning = false;
                self.rx = None;
                let bad = self.findings.iter().filter(|r| r.verdict == Verdict::Infected).count();
                let what = if self.scan_full { "Full system scan" } else { "Scan" };
                let stopped = if self.cancel.load(Ordering::Relaxed) { " (cancelled)" } else { "" };
                self.status = format!("{what} finished{stopped}: {} files, {bad} infected, {} suspicious.", self.scanned, self.findings.len() - bad);
            }
        }
        let mut refresh = false;
        if let Some(rx) = &self.as_rx {
            while let Ok(e) = rx.try_recv() {
                match e {
                    AutoScanEvent::Started { run } => self.as_status = format!("scanning (run {run})…"),
                    AutoScanEvent::Threat { result, quarantined } => {
                        self.status = match &quarantined {
                            Some(_) => format!("Scheduled scan moved {} ({}) to quarantine", result.path.display(), result.threat),
                            None => format!("Scheduled scan found {} ({})", result.path.display(), result.threat),
                        };
                        if quarantined.is_none() {
                            self.findings.push(result);
                            sel_fix(&mut self.scan_state, self.findings.len());
                        }
                        refresh = true;
                    }
                    AutoScanEvent::Finished { files, infected, .. } => self.as_status = format!("last run: {files} files, {infected} infected"),
                    AutoScanEvent::Waiting { next_unix } => self.as_status = format!("next scan at {}", clock(next_unix)),
                }
            }
        }
        if refresh {
            self.refresh_q();
        }
        if self.vault.is_some() && self.last_key.elapsed() > AUTO_LOCK {
            self.vault = None;
            self.status = "Authenticator locked after 5 minutes of inactivity.".into();
        }
    }

    fn quarantine_selected(&mut self) {
        let Some(i) = self.scan_state.selected() else { return };
        let Some(r) = self.findings.get(i).cloned() else { return };
        match Quarantine::open(None).and_then(|q| q.add(&r.path, &r.threat)) {
            Ok(it) => {
                self.status = format!("Quarantined {} as {}", r.path.display(), it.id);
                self.findings.remove(i);
                sel_fix(&mut self.scan_state, self.findings.len());
                self.refresh_q();
            }
            Err(e) => self.status = format!("Quarantine failed: {e}"),
        }
    }

    // ---------- prompts ----------
    fn submit(&mut self, ask: Ask, input: String) {
        let vpath = vault::default_path();
        match ask {
            Ask::ScanPath => self.path = input,
            Ask::YaraImport => {
                self.status = match bloodstone_core::yara::import(std::path::Path::new(input.trim())) {
                    Ok((n, skipped)) => {
                        let st = bloodstone_core::yara::status();
                        let extra = if skipped.is_empty() { String::new() } else { format!(" Skipped {} that didn't compile: {}", skipped.len(), skipped.join("; ")) };
                        format!("Imported {n} YARA rule file(s); {} rules active.{extra}", st.rules)
                    }
                    Err(e) => format!("YARA import failed: {e}"),
                };
                self.yara_rules = bloodstone_core::yara::status().rules;
            }
            Ask::Unlock => match Vault::unlock(&vpath, &input) {
                Ok(v) => {
                    self.vault = Some(v);
                    sel_fix(&mut self.v_state, self.vault.as_ref().unwrap().accounts.len());
                    self.status = "Unlocked. a add · i import QR image · c copy · d delete · l lock".into();
                }
                Err(e) => self.status = format!("Unlock failed: {e}"),
            },
            Ask::NewPass => {
                if input.chars().count() < 8 {
                    self.status = "Passphrase must be at least 8 characters.".into();
                } else {
                    self.ask(Ask::ConfirmPass(input), "Repeat passphrase", true, "");
                }
            }
            Ask::ConfirmPass(first) => {
                if first != input {
                    self.status = "Passphrases do not match.".into();
                } else {
                    match Vault::create(&vpath, &input) {
                        Ok(v) => {
                            self.vault = Some(v);
                            self.status = "Authenticator created. Press a to add an account or i to import a QR image.".into();
                        }
                        Err(e) => self.status = e,
                    }
                }
            }
            Ask::AddService => {
                if input.trim_start().starts_with("otpauth") {
                    self.add_account(totp::parse_otpauth(&input));
                } else {
                    self.ask(Ask::AddAccount(input), "Account (e.g. you@example.com)", false, "");
                }
            }
            Ask::AddAccount(svc) => self.ask(Ask::AddSecret(svc, input), "Setup key (Base32)", true, ""),
            Ask::AddSecret(svc, acct) => self.add_account(totp::parse_input(&svc, &acct, &input)),
            Ask::ImportQr => match qr::decode_file(&PathBuf::from(unquote(&input))) {
                Ok(texts) => {
                    for t in texts {
                        self.add_account(totp::parse_otpauth(&t));
                    }
                }
                Err(e) => self.status = e,
            },
            Ask::DeleteAccount(i) => {
                if input.eq_ignore_ascii_case("y") || input.eq_ignore_ascii_case("yes") {
                    if let Some(v) = &mut self.vault {
                        self.status = match v.remove(i) {
                            Ok(a) => format!("Removed {}", a.label()),
                            Err(e) => e,
                        };
                        sel_fix(&mut self.v_state, v.accounts.len());
                    }
                } else {
                    self.status = "Kept.".into();
                }
            }
            Ask::HashPath => {
                let p = PathBuf::from(unquote(&input));
                match utils::hash_file(&p) {
                    Ok(h) => {
                        self.hashes = Some((p, h));
                        self.status = "Hashed. Press v to verify against an expected checksum.".into();
                    }
                    Err(e) => self.status = format!("Could not hash: {e}"),
                }
            }
            Ask::Verify => {
                if let Some((_, h)) = &self.hashes {
                    self.status = match h.matches(&input) {
                        Some(alg) => format!("Checksum matches ({alg})."),
                        None => "Checksum doesn't match. The file may be incomplete or modified.".into(),
                    };
                }
            }
            Ask::Strength => self.strength = Some(utils::password_strength(&input)),
            Ask::ShredPath => {
                let p = PathBuf::from(unquote(&input));
                if p.is_file() {
                    self.ask(Ask::ShredConfirm(p.clone()), &format!("Type YES to permanently shred {}", p.display()), false, "");
                } else {
                    self.status = format!("Not a file: {}", p.display());
                }
            }
            Ask::ShredConfirm(p) => {
                if input == "YES" {
                    self.status = match utils::shred_file(&p, 3) {
                        Ok(()) => format!("Shredded {}", p.display()),
                        Err(e) => format!("Could not shred: {e}"),
                    };
                } else {
                    self.status = "Shred cancelled.".into();
                }
            }
        }
    }

    fn add_account(&mut self, a: Result<totp::Account, String>) {
        let Some(v) = &mut self.vault else { return };
        self.status = match a.and_then(|a| {
            let l = a.label();
            v.add(a).map(|_| l)
        }) {
            Ok(l) => format!("Added {l}"),
            Err(e) => format!("Could not add: {e}"),
        };
        sel_fix(&mut self.v_state, v.accounts.len());
    }

    // ---------- keys ----------
    fn key(&mut self, code: KeyCode) {
        self.last_key = Instant::now();
        if let Some(p) = &mut self.prompt {
            match code {
                KeyCode::Esc => self.prompt = None,
                KeyCode::Enter => {
                    let p = self.prompt.take().unwrap();
                    self.submit(p.ask, p.buf);
                }
                KeyCode::Backspace => {
                    p.buf.pop();
                }
                KeyCode::Char(c) => p.buf.push(c),
                _ => {}
            }
            return;
        }
        match code {
            KeyCode::Char('q') => return self.quit = true,
            KeyCode::Tab | KeyCode::Right => return self.switch((self.tab + 1) % TABS.len()),
            KeyCode::BackTab | KeyCode::Left => return self.switch((self.tab + TABS.len() - 1) % TABS.len()),
            KeyCode::Char(c @ '1'..='5') => return self.switch(c as usize - '1' as usize),
            KeyCode::Down | KeyCode::Char('j') => return self.step(1),
            KeyCode::Up | KeyCode::Char('k') => return self.step(-1),
            _ => {}
        }
        match self.tab {
            0 => match code {
                KeyCode::Char('e') | KeyCode::Char('/') => {
                    let p = self.path.clone();
                    self.ask(Ask::ScanPath, "Files or folders to scan (separate several with ;)", false, &p);
                }
                KeyCode::Char('s') => self.start_scan(false),
                KeyCode::Char('F') => self.start_scan(true),
                KeyCode::Char('y') if bloodstone_core::yara::AVAILABLE => {
                    self.ask(Ask::YaraImport, "YARA rule file or folder to import", false, "");
                }
                KeyCode::Char('x') => self.cancel.store(true, Ordering::Relaxed),
                KeyCode::Enter => self.quarantine_selected(),
                KeyCode::Char('A') => self.change_autoscan(|s| s.autoscan.enabled = !s.autoscan.enabled),
                KeyCode::Char(']') | KeyCode::Char('[') => {
                    let up = code == KeyCode::Char(']');
                    self.change_autoscan(|s| {
                        let i = INTERVALS.iter().position(|m| *m >= s.autoscan.interval_minutes).unwrap_or(2);
                        let j = if up { (i + 1).min(INTERVALS.len() - 1) } else { i.saturating_sub(1) };
                        s.autoscan.interval_minutes = INTERVALS[j];
                    });
                }
                _ => {}
            },
            1 => {
                if let (KeyCode::Char(c @ ('r' | 'd')), Some(it)) = (code, self.q_state.selected().and_then(|i| self.q_items.get(i)).cloned()) {
                    let res = Quarantine::open(None).and_then(|q| {
                        if c == 'r' { q.restore(&it.id, None).map(|p| format!("Restored to {}", p.display())) } else { q.delete(&it.id).map(|_| format!("Deleted {}", it.id)) }
                    });
                    self.status = res.unwrap_or_else(|e| format!("Failed: {e}"));
                    self.refresh_q();
                }
            }
            2 => {
                if code == KeyCode::Char('r') {
                    self.load_autostart();
                }
            }
            3 => self.auth_key(code),
            _ => self.util_key(code),
        }
    }

    fn auth_key(&mut self, code: KeyCode) {
        if self.vault.is_none() {
            if matches!(code, KeyCode::Enter | KeyCode::Char('u')) {
                if Vault::exists(&vault::default_path()) {
                    self.ask(Ask::Unlock, "Authenticator passphrase", true, "");
                } else {
                    self.ask(Ask::NewPass, "Choose a passphrase for your new authenticator (8+ chars)", true, "");
                }
            }
            return;
        }
        let sel = self.v_state.selected();
        match code {
            KeyCode::Char('a') => self.ask(Ask::AddService, "Service name (or paste an otpauth:// link)", false, ""),
            KeyCode::Char('i') => self.ask(Ask::ImportQr, "Path to QR code image (png/jpg/gif/bmp/webp)", false, ""),
            KeyCode::Char('l') => {
                self.vault = None;
                self.status = "Locked.".into();
            }
            KeyCode::Char('d') => {
                if let Some(i) = sel {
                    let label = self.vault.as_ref().unwrap().accounts[i].label();
                    self.ask(Ask::DeleteAccount(i), &format!("Delete {label}? (y/n)"), false, "");
                }
            }
            KeyCode::Char('c') | KeyCode::Enter => {
                if let Some(a) = sel.and_then(|i| self.vault.as_ref().unwrap().accounts.get(i)) {
                    osc52_copy(&a.code());
                    self.status = format!("Copied code for {} (via terminal clipboard)", a.label());
                }
            }
            _ => {}
        }
    }

    fn util_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Char('g') => self.regen(),
            KeyCode::Char('+') | KeyCode::Char('=') => {
                self.pw_opts.length = (self.pw_opts.length + 2).min(128);
                self.regen();
            }
            KeyCode::Char('-') => {
                self.pw_opts.length = self.pw_opts.length.saturating_sub(2).max(8);
                self.regen();
            }
            KeyCode::Char('y') => {
                self.pw_opts.symbols = !self.pw_opts.symbols;
                self.regen();
            }
            KeyCode::Char('c') => {
                osc52_copy(&self.password);
                self.status = "Password copied (via terminal clipboard)".into();
            }
            KeyCode::Char('t') => self.ask(Ask::Strength, "Password to check (not stored)", true, ""),
            KeyCode::Char('h') => self.ask(Ask::HashPath, "File to hash", false, ""),
            KeyCode::Char('v') => {
                if self.hashes.is_some() {
                    self.ask(Ask::Verify, "Expected checksum (MD5/SHA-1/SHA-256/SHA-512)", false, "");
                } else {
                    self.status = "Hash a file first (h).".into();
                }
            }
            KeyCode::Char('x') => self.ask(Ask::ShredPath, "File to shred (overwrite + delete)", false, ""),
            _ => {}
        }
    }

    fn regen(&mut self) {
        self.password = utils::generate_password(&self.pw_opts).unwrap_or_else(|e| e);
    }

    fn switch(&mut self, t: usize) {
        self.tab = t;
        match t {
            1 => self.refresh_q(),
            2 if self.autostart.is_empty() => self.load_autostart(),
            3 if self.vault.is_none() => {
                self.status = "Press Enter to unlock the authenticator.".into();
            }
            4 => self.status = "g new password · +/- length · y symbols · c copy · t test strength · h hash file · v verify · x shred".into(),
            _ => {}
        }
    }

    fn load_autostart(&mut self) {
        self.autostart = persistence::audit();
        sel_fix(&mut self.a_state, self.autostart.len());
        let bad = self.autostart.iter().filter(|e| e.suspicious).count();
        self.status = format!("{} autostart entries, {bad} suspicious", self.autostart.len());
    }

    fn step(&mut self, d: i32) {
        let vlen = self.vault.as_ref().map_or(0, |v| v.accounts.len());
        let (state, len) = match self.tab {
            0 => (&mut self.scan_state, self.findings.len()),
            1 => (&mut self.q_state, self.q_items.len()),
            2 => (&mut self.a_state, self.autostart.len()),
            3 => (&mut self.v_state, vlen),
            _ => return,
        };
        if len == 0 {
            return;
        }
        let cur = state.selected().unwrap_or(0) as i32;
        state.select(Some((cur + d).clamp(0, len as i32 - 1) as usize));
    }
}

fn unquote(s: &str) -> String {
    s.trim().trim_matches(|c| c == '"' || c == '\'').to_string()
}

fn clock(unix: u64) -> String {
    let wait = unix.saturating_sub(totp::now());
    if wait >= 3600 { format!("+{}h{:02}m", wait / 3600, (wait % 3600) / 60) } else { format!("+{}m{:02}s", wait / 60, wait % 60) }
}

/// Copy via the OSC 52 terminal escape: works in most modern terminals, including over SSH.
fn osc52_copy(text: &str) {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = text.as_bytes();
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    let mut so = std::io::stdout();
    let _ = write!(so, "\x1b]52;c;{out}\x07");
    let _ = so.flush();
}

fn sel_fix(s: &mut ListState, len: usize) {
    s.select(if len == 0 { None } else { Some(s.selected().unwrap_or(0).min(len - 1)) });
}

fn downloads() -> String {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(|h| PathBuf::from(h).join("Downloads").display().to_string()).unwrap_or_else(|| ".".into())
}

pub fn run() -> std::io::Result<()> {
    let mut term = ratatui::init();
    let mut app = App::new();
    let res = (|| -> std::io::Result<()> {
        while !app.quit {
            app.drain();
            term.draw(|f| draw(f, &mut app))?;
            if event::poll(Duration::from_millis(200))? {
                if let Event::Key(k) = event::read()? {
                    if k.kind == KeyEventKind::Press {
                        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
                            break;
                        }
                        if k.modifiers.contains(KeyModifiers::CONTROL) {
                            // Ctrl+U clears a prompt; other Ctrl keys aren't text.
                            if let (Some(p), KeyCode::Char('u')) = (app.prompt.as_mut(), k.code) {
                                p.buf.clear();
                            }
                            continue;
                        }
                        app.key(k.code);
                    }
                }
            }
        }
        Ok(())
    })();
    app.cancel.store(true, Ordering::Relaxed);
    app.stop_autoscan();
    ratatui::restore();
    res
}

fn block(title: &str) -> Block<'_> {
    Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().fg(BORDER)).title(Span::styled(format!(" {title} "), Style::new().fg(DIM)))
}

fn bar(frac: f64, width: usize) -> String {
    let n = ((frac.clamp(0.0, 1.0)) * width as f64).round() as usize;
    format!("{}{}", "█".repeat(n), "░".repeat(width - n))
}

fn draw(f: &mut Frame, app: &mut App) {
    let [head, body, foot] = Layout::vertical([Constraint::Length(3), Constraint::Min(5), Constraint::Length(3)]).areas(f.area());

    f.render_widget(
        Tabs::new(TABS.iter().enumerate().map(|(i, t)| format!("{} {t}", i + 1)).collect::<Vec<_>>())
            .select(app.tab)
            .block(block(&format!("BloodStone {}", bloodstone_core::VERSION)))
            .style(Style::new().fg(DIM))
            .highlight_style(Style::new().fg(Color::White).underlined().underline_color(ACCENT)),
        head,
    );

    match app.tab {
        0 => draw_scan(f, app, body),
        1 => {
            let items: Vec<ListItem> = app.q_items.iter().map(|i| ListItem::new(format!("{}  {:<22} {}", i.id, i.threat, i.original_path.display()))).collect();
            f.render_stateful_widget(List::new(items).block(block("Quarantine (r restore, d delete)")).highlight_style(Style::new().bg(SEL)).highlight_symbol("▶ "), body, &mut app.q_state);
        }
        2 => {
            let items: Vec<ListItem> = app.autostart.iter().map(|e| {
                let st = if e.suspicious { Style::new().fg(AMBER) } else { Style::new() };
                ListItem::new(format!("{} {} — {}", if e.suspicious { "[!]" } else { "   " }, e.location, e.detail.lines().next().unwrap_or(""))).style(st)
            }).collect();
            f.render_stateful_widget(List::new(items).block(block("Autostart audit (r refresh)")).highlight_style(Style::new().bg(SEL)), body, &mut app.a_state);
        }
        3 => draw_auth(f, app, body),
        _ => draw_utils(f, app, body),
    }

    let (title, text, style) = match &app.prompt {
        Some(p) => (format!("{} (Enter to confirm, Esc to cancel)", p.title), format!("{}▏", if p.masked { "•".repeat(p.buf.chars().count()) } else { p.buf.clone() }), Style::new().fg(Color::White)),
        None => ("Status".to_string(), app.status.clone(), Style::new().fg(DIM)),
    };
    f.render_widget(Paragraph::new(text).style(style).block(block(&title)), foot);
}

fn draw_scan(f: &mut Frame, app: &mut App, body: Rect) {
    let [top, auto, list, detail] = Layout::vertical([Constraint::Length(3), Constraint::Length(3), Constraint::Min(3), Constraint::Length(6)]).areas(body);
    let text = if app.scanning {
        let what = if app.scan_full { "full system scan" } else { "scanning" };
        format!("{what}… {} files  {}", app.scanned, app.current)
    } else {
        app.path.clone()
    };
    let yara = if !bloodstone_core::yara::AVAILABLE { String::new() } else { format!(" · y import YARA ({} rules)", app.yara_rules) };
    f.render_widget(Paragraph::new(text).block(block(&format!("Paths, ; between several (e edit · s scan · F full system scan · x cancel{yara})"))), top);
    let a = &app.settings.autoscan;
    let line = Line::from(vec![
        Span::styled(if a.enabled { "● on " } else { "○ off" }, Style::new().fg(if a.enabled { GOOD } else { DIM })),
        Span::raw(format!("  every {}  ·  {}  ·  folders: {}", human_minutes(a.interval_minutes), app.as_status,
            a.paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "))),
    ]);
    f.render_widget(Paragraph::new(line).block(block("Scheduled scan (A toggle · [ ] interval)")), auto);
    let items: Vec<ListItem> = app.findings.iter().map(|r| {
        let (tag, c) = if r.verdict == Verdict::Infected { ("threat    ", DANGER) } else { ("suspicious", AMBER) };
        ListItem::new(Line::from(vec![Span::styled(tag, Style::new().fg(c)), Span::raw(format!(" {}  → {}", r.path.display(), r.threat))]))
    }).collect();
    let empty = items.is_empty();
    f.render_stateful_widget(List::new(items).block(block("Findings (↑↓ select · Enter quarantine)")).highlight_style(Style::new().bg(SEL)).highlight_symbol("▶ "), list, &mut app.scan_state);
    if empty {
        f.render_widget(Paragraph::new(if app.scanning { "No threats so far." } else { "No findings." }).style(Style::new().fg(DIM)), list.inner(Margin::new(2, 1)));
    }
    let txt = app.scan_state.selected().and_then(|i| app.findings.get(i)).map(|r| format!("sha256: {}\n{}", r.sha256, r.reasons.iter().map(|x| format!("• {x}")).collect::<Vec<_>>().join("\n"))).unwrap_or_default();
    f.render_widget(Paragraph::new(txt).wrap(Wrap { trim: true }).block(block("Details")), detail);
}

fn human_minutes(m: u64) -> String {
    if m.is_multiple_of(60) { format!("{}h", m / 60) } else { format!("{m}m") }
}

fn draw_auth(f: &mut Frame, app: &mut App, body: Rect) {
    let Some(v) = &app.vault else {
        let exists = Vault::exists(&vault::default_path());
        let msg = if exists {
            "The authenticator is locked.\n\nPress Enter to unlock it with your passphrase."
        } else {
            "No authenticator yet.\n\nPress Enter to create one. You'll choose a passphrase that encrypts your 2FA secrets\n(Argon2id + ChaCha20-Poly1305). It cannot be recovered if forgotten."
        };
        f.render_widget(Paragraph::new(msg).alignment(Alignment::Center).block(block("Authenticator")), body);
        return;
    };
    let items: Vec<ListItem> = v.accounts.iter().map(|a| {
        let code = a.code();
        let rem = a.remaining();
        let col = if rem <= 5 { AMBER } else { DIM };
        let (l, r) = code.split_at(code.len() / 2);
        ListItem::new(Line::from(vec![
            Span::styled(format!("{l} {r}"), Style::new().fg(Color::White).bold()),
            Span::raw("  "),
            Span::styled(format!("{} {:>2}s", bar(rem as f64 / a.period as f64, 10), rem), Style::new().fg(col)),
            Span::raw("   "),
            Span::raw(a.label()),
        ]))
    }).collect();
    let title = if v.accounts.is_empty() { "Authenticator — empty: a add · i import QR image" } else { "Authenticator (a add · i import QR · c copy · d delete · l lock)" };
    f.render_stateful_widget(List::new(items).block(block(title)).highlight_style(Style::new().bg(SEL)).highlight_symbol("▶ "), body, &mut app.v_state);
}

fn draw_utils(f: &mut Frame, app: &mut App, body: Rect) {
    let [gen, hash] = Layout::vertical([Constraint::Length(7), Constraint::Min(4)]).areas(body);
    let (bits, s) = utils::password_strength(&app.password);
    let scol = |s: Strength| match s { Strength::VeryWeak | Strength::Weak => DANGER, Strength::Fair => AMBER, _ => GOOD };
    let mut lines = vec![
        Line::from(Span::styled(app.password.clone(), Style::new().fg(Color::White).bold())),
        Line::from(vec![Span::styled(bar((s as usize + 1) as f64 / 5.0, 20), Style::new().fg(scol(s))), Span::raw(format!("  {} (≈{bits:.0} bits) · length {} · symbols {}", s.label(), app.pw_opts.length, if app.pw_opts.symbols { "on" } else { "off" }))]),
    ];
    if let Some((b, s)) = app.strength {
        lines.push(Line::from(vec![Span::raw("Checked password: "), Span::styled(format!("{} {} (≈{b:.0} bits)", bar((s as usize + 1) as f64 / 5.0, 10), s.label()), Style::new().fg(scol(s)))]));
    }
    f.render_widget(Paragraph::new(lines).block(block("Password generator (g new · +/- length · y symbols · c copy · t test a password)")), gen);
    let txt = match &app.hashes {
        Some((p, h)) => format!("{}  ({} bytes)\nMD5      {}\nSHA-1    {}\nSHA-256  {}\nSHA-512  {}", p.display(), h.size, h.md5, h.sha1, h.sha256, h.sha512),
        None => "Press h to hash a file, then v to verify it against a published checksum.\nPress x to securely shred a file.".into(),
    };
    f.render_widget(Paragraph::new(txt).wrap(Wrap { trim: false }).block(block("File hash (h hash · v verify) · Secure delete (x)")), hash);
}
