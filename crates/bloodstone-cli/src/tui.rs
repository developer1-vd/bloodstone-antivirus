//! Terminal UI (ratatui). Tabs: Scan, Quarantine, Autostart.
use bloodstone_core::{persistence, quarantine::user_db_path, Quarantine, ScanResult, Scanner, SignatureDb, Verdict};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::{
    prelude::*,
    widgets::{Block, BorderType, List, ListItem, ListState, Paragraph, Tabs, Wrap},
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

const BLOOD: Color = Color::Rgb(229, 35, 59);
const AMBER: Color = Color::Rgb(232, 163, 61);
const DIM: Color = Color::Rgb(120, 110, 112);

enum Msg {
    Result(ScanResult),
    Done,
}

struct App {
    tab: usize,
    path: String,
    editing: bool,
    scanning: bool,
    scanned: usize,
    findings: Vec<ScanResult>,
    scan_state: ListState,
    rx: Option<mpsc::Receiver<Msg>>,
    cancel: Arc<AtomicBool>,
    q_items: Vec<bloodstone_core::quarantine::Item>,
    q_state: ListState,
    autostart: Vec<persistence::Entry>,
    a_state: ListState,
    status: String,
    quit: bool,
}

impl App {
    fn new() -> Self {
        let default = dirs_download();
        let mut app = App {
            tab: 0, path: default, editing: false, scanning: false, scanned: 0, findings: vec![],
            scan_state: ListState::default(), rx: None, cancel: Arc::new(AtomicBool::new(false)),
            q_items: vec![], q_state: ListState::default(), autostart: vec![], a_state: ListState::default(),
            status: "Press s to scan, e to edit the path, Tab to switch tabs, q to quit.".into(), quit: false,
        };
        app.refresh_q();
        app
    }

    fn refresh_q(&mut self) {
        self.q_items = Quarantine::open(None).map(|q| q.list()).unwrap_or_default();
        sel_fix(&mut self.q_state, self.q_items.len());
    }

    fn start_scan(&mut self) {
        if self.scanning {
            return;
        }
        let root = PathBuf::from(self.path.trim());
        if !root.exists() {
            self.status = format!("Path not found: {}", root.display());
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel.clone();
        std::thread::spawn(move || {
            let sc = Scanner::new(SignatureDb::load(Some(&user_db_path())));
            sc.scan(&root, Some(&cancel), |r| {
                let _ = tx.send(Msg::Result(r.clone()));
            });
            let _ = tx.send(Msg::Done);
        });
        self.rx = Some(rx);
        self.scanning = true;
        self.scanned = 0;
        self.findings.clear();
        self.scan_state.select(None);
        self.status = "Scanning… (x to cancel)".into();
    }

    fn drain(&mut self) {
        let Some(rx) = &self.rx else { return };
        let mut done = false;
        while let Ok(m) = rx.try_recv() {
            match m {
                Msg::Result(r) => {
                    self.scanned += 1;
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
            self.status = format!("Scan finished: {} files, {bad} infected, {} suspicious.", self.scanned, self.findings.len() - bad);
        }
    }

    fn quarantine_selected(&mut self) {
        let Some(i) = self.scan_state.selected() else { return };
        let r = self.findings[i].clone();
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

    fn key(&mut self, code: KeyCode) {
        if self.editing {
            match code {
                KeyCode::Enter | KeyCode::Esc => self.editing = false,
                KeyCode::Backspace => {
                    self.path.pop();
                }
                KeyCode::Char(c) => self.path.push(c),
                _ => {}
            }
            return;
        }
        match code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Tab | KeyCode::Right => self.switch((self.tab + 1) % 3),
            KeyCode::BackTab | KeyCode::Left => self.switch((self.tab + 2) % 3),
            KeyCode::Down | KeyCode::Char('j') => self.step(1),
            KeyCode::Up | KeyCode::Char('k') => self.step(-1),
            c => match (self.tab, c) {
                (0, KeyCode::Char('e')) | (0, KeyCode::Char('/')) => self.editing = true,
                (0, KeyCode::Char('s')) => self.start_scan(),
                (0, KeyCode::Char('x')) => self.cancel.store(true, Ordering::Relaxed),
                (0, KeyCode::Enter) => self.quarantine_selected(),
                (1, KeyCode::Char('r')) | (1, KeyCode::Char('d')) => {
                    if let Some(it) = self.q_state.selected().and_then(|i| self.q_items.get(i)).cloned() {
                        let res = Quarantine::open(None).and_then(|q| {
                            if matches!(c, KeyCode::Char('r')) { q.restore(&it.id, None).map(|p| format!("Restored to {}", p.display())) }
                            else { q.delete(&it.id).map(|_| format!("Deleted {}", it.id)) }
                        });
                        self.status = res.unwrap_or_else(|e| format!("Failed: {e}"));
                        self.refresh_q();
                    }
                }
                (2, KeyCode::Char('r')) => self.load_autostart(),
                _ => {}
            },
        }
    }

    fn switch(&mut self, t: usize) {
        self.tab = t;
        match t {
            1 => self.refresh_q(),
            2 if self.autostart.is_empty() => self.load_autostart(),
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
        let (state, len) = match self.tab {
            0 => (&mut self.scan_state, self.findings.len()),
            1 => (&mut self.q_state, self.q_items.len()),
            _ => (&mut self.a_state, self.autostart.len()),
        };
        if len == 0 {
            return;
        }
        let cur = state.selected().unwrap_or(0) as i32;
        state.select(Some((cur + d).clamp(0, len as i32 - 1) as usize));
    }
}

fn sel_fix(s: &mut ListState, len: usize) {
    s.select(if len == 0 { None } else { Some(s.selected().unwrap_or(0).min(len - 1)) });
}

fn dirs_download() -> String {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(|h| PathBuf::from(h).join("Downloads").display().to_string()).unwrap_or_else(|| ".".into())
}

pub fn run() -> std::io::Result<()> {
    let mut term = ratatui::init();
    let mut app = App::new();
    let res = (|| -> std::io::Result<()> {
        while !app.quit {
            app.drain();
            term.draw(|f| draw(f, &mut app))?;
            if event::poll(Duration::from_millis(100))? {
                if let Event::Key(k) = event::read()? {
                    if k.kind == KeyEventKind::Press {
                        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
                            break;
                        }
                        app.key(k.code);
                    }
                }
            }
        }
        Ok(())
    })();
    app.cancel.store(true, Ordering::Relaxed);
    ratatui::restore();
    res
}

fn block(title: &str) -> Block<'_> {
    Block::bordered().border_type(BorderType::Rounded).border_style(Style::new().fg(BLOOD)).title(format!(" {title} "))
}

fn draw(f: &mut Frame, app: &mut App) {
    let [head, body, foot] = Layout::vertical([Constraint::Length(3), Constraint::Min(5), Constraint::Length(3)]).areas(f.area());

    f.render_widget(
        Tabs::new(vec!["Scan", "Quarantine", "Autostart"])
            .select(app.tab)
            .block(block(&format!("◆ BloodStone v{}", bloodstone_core::VERSION)))
            .highlight_style(Style::new().fg(Color::White).bg(BLOOD).bold()),
        head,
    );

    match app.tab {
        0 => {
            let [top, list, detail] = Layout::vertical([Constraint::Length(3), Constraint::Min(3), Constraint::Length(6)]).areas(body);
            let cursor = if app.editing { "▏" } else { "" };
            let state = if app.scanning { format!("  scanning… {} files", app.scanned) } else { String::new() };
            f.render_widget(
                Paragraph::new(format!("{}{cursor}{state}", app.path)).block(block(if app.editing { "Path (editing — Enter to finish)" } else { "Path (e to edit, s to scan)" })),
                top,
            );
            let items: Vec<ListItem> = app.findings.iter().map(|r| {
                let (tag, c) = if r.verdict == Verdict::Infected { ("INFECTED  ", BLOOD) } else { ("SUSPICIOUS", AMBER) };
                ListItem::new(Line::from(vec![Span::styled(tag, Style::new().fg(c).bold()), Span::raw(format!(" {}  → {}", r.path.display(), r.threat))]))
            }).collect();
            let empty = items.is_empty();
            f.render_stateful_widget(
                List::new(items).block(block("Findings (↑↓ select, Enter quarantine)")).highlight_style(Style::new().bg(Color::Rgb(60, 15, 20))).highlight_symbol("▶ "),
                list, &mut app.scan_state,
            );
            if empty {
                f.render_widget(Paragraph::new(if app.scanning { "No threats so far." } else { "No findings." }).style(Style::new().fg(DIM)), list.inner(Margin::new(2, 1)));
            }
            let txt = app.scan_state.selected().and_then(|i| app.findings.get(i)).map(|r| format!("sha256: {}\n{}", r.sha256, r.reasons.iter().map(|x| format!("• {x}")).collect::<Vec<_>>().join("\n"))).unwrap_or_default();
            f.render_widget(Paragraph::new(txt).wrap(Wrap { trim: true }).block(block("Details")), detail);
        }
        1 => {
            let items: Vec<ListItem> = app.q_items.iter().map(|i| ListItem::new(format!("{}  {:<22} {}", i.id, i.threat, i.original_path.display()))).collect();
            f.render_stateful_widget(
                List::new(items).block(block("Quarantine (r restore, d delete)")).highlight_style(Style::new().bg(Color::Rgb(60, 15, 20))).highlight_symbol("▶ "),
                body, &mut app.q_state,
            );
        }
        _ => {
            let items: Vec<ListItem> = app.autostart.iter().map(|e| {
                let st = if e.suspicious { Style::new().fg(AMBER) } else { Style::new() };
                ListItem::new(format!("{} {} — {}", if e.suspicious { "[!]" } else { "   " }, e.location, e.detail.lines().next().unwrap_or(""))).style(st)
            }).collect();
            f.render_stateful_widget(
                List::new(items).block(block("Autostart audit (r refresh)")).highlight_style(Style::new().bg(Color::Rgb(60, 15, 20))),
                body, &mut app.a_state,
            );
        }
    }
    f.render_widget(Paragraph::new(app.status.as_str()).style(Style::new().fg(DIM)).block(block("Status")), foot);
}
