//! BloodStone desktop GUI (egui/eframe).
#![cfg_attr(windows, windows_subsystem = "windows")]

mod auth;
mod titlebar;
mod tools;
mod widgets;

use bloodstone_core::autoscan::{self, AutoScanEvent};
use bloodstone_core::settings::Settings;
use bloodstone_core::{monitor::Watcher, persistence, quarantine::{user_db_path, Item}, Quarantine, ScanResult, Scanner, SignatureDb, Verdict};
use eframe::egui::{self, Color32, RichText};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;
use widgets::*;

const INTERVALS: &[(u64, &str)] = &[(15, "15 minutes"), (30, "30 minutes"), (60, "1 hour"), (180, "3 hours"), (360, "6 hours"), (720, "12 hours"), (1440, "24 hours")];

#[derive(PartialEq, Clone, Copy)]
enum Page { Dashboard, Scan, Realtime, Quarantine, Autostart, Authenticator, Utilities }

enum Msg { Result(ScanResult), Done }
enum RtMsg { Event(ScanResult, Option<String>) }

enum AsStatus { Off, Scanning, Waiting(u64) }

struct App {
    page: Page,
    settings: Settings,
    // manual scanning
    /// Files and folders chosen on the Scan page.
    scan_targets: Vec<PathBuf>,
    /// Path being typed on the Scan page, added to the targets with Enter or "Add".
    scan_input: String,
    /// What the running or last scan covered, for status lines ("Downloads", "the whole system").
    scan_label: String,
    scan_full: bool,
    /// File the running scan last looked at.
    scan_current: String,
    scanning: bool,
    scanned: usize,
    findings: Vec<ScanResult>,
    selected: Option<usize>,
    rx: Option<mpsc::Receiver<Msg>>,
    cancel: Arc<AtomicBool>,
    last_summary: Option<String>,
    last_scan_unix: Option<u64>,
    // auto-scan
    as_stop: Option<Arc<AtomicBool>>,
    as_rx: Option<mpsc::Receiver<AutoScanEvent>>,
    as_status: AsStatus,
    as_last: Option<String>,
    as_log: Vec<(bool, String)>,
    as_run_quarantined: usize,
    as_new: String,
    // real-time
    rt_new: String,
    rt_quarantine: bool,
    rt_stop: Option<Arc<AtomicBool>>,
    rt_rx: Option<mpsc::Receiver<RtMsg>>,
    rt_log: Vec<(ScanResult, Option<String>)>,
    // other pages
    q_items: Vec<Item>,
    autostart: Option<Vec<persistence::Entry>>,
    auth: auth::AuthPage,
    tools: tools::ToolsPage,
    toast: String,
    // YARA rules: status of the rule folder, refreshed in the background (big packs take seconds to compile).
    yara: bloodstone_core::yara::Status,
    yara_rx: Option<mpsc::Receiver<(Option<String>, bloodstone_core::yara::Status)>>,
}

fn home() -> PathBuf {
    dirs_home().unwrap_or_else(|| ".".into())
}
fn dirs_home() -> Option<PathBuf> {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from)
}
fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// "120 files checked · 1 threat moved to quarantine · 2 to review" (or "· nothing found").
fn summary(files: usize, threats: usize, quarantined: usize, review: usize) -> String {
    let mut parts = vec![plural(files, "file checked", "files checked")];
    if quarantined > 0 {
        parts.push(format!("{} moved to quarantine", plural(quarantined, "threat", "threats")));
    }
    if threats > quarantined {
        parts.push(plural(threats - quarantined, "threat", "threats"));
    }
    if review > 0 {
        parts.push(format!("{review} to review"));
    }
    if threats == 0 && review == 0 {
        parts.push("nothing found".into());
    }
    parts.join(" · ")
}

fn human_wait(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs} s"),
        60..=3599 => format!("{} min", secs.div_ceil(60)),
        _ => format!("{} h {} min", secs / 3600, (secs % 3600) / 60),
    }
}

impl App {
    fn new(cc: &eframe::CreationContext) -> Self {
        install_theme(&cc.egui_ctx);
        let mut settings = Settings::load();
        let downloads = home().join("Downloads");
        if settings.realtime_paths.is_empty() {
            settings.realtime_paths.push(downloads.clone());
        }
        let mut app = App {
            page: Page::Dashboard,
            settings,
            scan_targets: vec![downloads.clone()], scan_input: String::new(), scan_label: String::new(), scan_full: false, scan_current: String::new(),
            scanning: false, scanned: 0, findings: vec![], selected: None, rx: None,
            cancel: Arc::new(AtomicBool::new(false)), last_summary: None, last_scan_unix: None,
            as_stop: None, as_rx: None, as_status: AsStatus::Off, as_last: None, as_log: vec![], as_run_quarantined: 0, as_new: String::new(),
            rt_new: String::new(), rt_quarantine: true, rt_stop: None, rt_rx: None, rt_log: vec![],
            q_items: Quarantine::open(None).map(|q| q.list()).unwrap_or_default(),
            autostart: None, auth: Default::default(), tools: Default::default(), toast: String::new(), yara: Default::default(), yara_rx: None,
        };
        if app.settings.autoscan.enabled {
            app.restart_autoscan(&cc.egui_ctx);
        }
        app.yara_refresh(&cc.egui_ctx, || None);
        app
    }

    fn save_settings(&mut self) {
        if let Err(e) = self.settings.save() {
            self.toast = format!("Could not save settings: {e}");
        }
    }

    // ---------- auto-scan ----------
    fn stop_autoscan(&mut self) {
        if let Some(s) = self.as_stop.take() {
            s.store(true, Ordering::Relaxed);
        }
        self.as_rx = None;
        self.as_status = AsStatus::Off;
    }

    /// (Re)start the auto-scan loop with the current settings, or stop it if disabled.
    fn restart_autoscan(&mut self, ctx: &egui::Context) {
        self.stop_autoscan();
        if !self.settings.autoscan.enabled {
            return;
        }
        let settings = self.settings.autoscan.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (s2, ctx) = (stop.clone(), ctx.clone());
        std::thread::spawn(move || {
            autoscan::run(&settings, &s2, |e| {
                let _ = tx.send(e);
                ctx.request_repaint();
            });
        });
        self.as_stop = Some(stop);
        self.as_rx = Some(rx);
        self.as_status = AsStatus::Scanning;
    }

    fn autoscan_controls(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        ui.horizontal(|ui| {
            changed |= toggle(ui, &mut self.settings.autoscan.enabled).changed();
            ui.label(RichText::new("Scheduled scan").strong());
            ui.label("every");
            let cur = self.settings.autoscan.interval_minutes;
            let label = INTERVALS.iter().find(|(m, _)| *m == cur).map(|(_, l)| l.to_string()).unwrap_or(format!("{cur} minutes"));
            egui::ComboBox::from_id_salt("interval").selected_text(label).show_ui(ui, |ui| {
                for (m, l) in INTERVALS {
                    changed |= ui.selectable_value(&mut self.settings.autoscan.interval_minutes, *m, *l).changed();
                }
            });
        });
        let status = match self.as_status {
            AsStatus::Off => "Off. Folders are scanned only when you start a scan.".to_string(),
            AsStatus::Scanning => "Scanning now…".to_string(),
            AsStatus::Waiting(next) => format!("Next scan in {}", human_wait(next.saturating_sub(unix_now()))),
        };
        ui.horizontal(|ui| {
            if matches!(self.as_status, AsStatus::Scanning) {
                ui.spinner();
            }
            weak(ui, status);
        });
        if let Some(l) = self.as_last.clone() {
            weak(ui, format!("Last run: {l}"));
        }
        if changed {
            self.save_settings();
            let ctx = ui.ctx().clone();
            self.restart_autoscan(&ctx);
        }
        if matches!(self.as_status, AsStatus::Waiting(_)) {
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
    }

    // ---------- manual scan ----------
    /// Scan the given files and folders, or the whole system when `full` is set.
    fn start_scan(&mut self, ctx: &egui::Context, roots: Vec<PathBuf>, full: bool) {
        if self.scanning { return; }
        let roots = if full { bloodstone_core::system_roots() } else { roots };
        if roots.is_empty() {
            self.toast = "Add a file or folder to scan first.".into();
            return;
        }
        if let Some(p) = roots.iter().find(|p| !p.exists()) {
            self.toast = format!("Not found: {}", p.display());
            return;
        }
        self.scan_label = if full {
            "the whole system".into()
        } else if roots.len() == 1 {
            roots[0].display().to_string()
        } else {
            format!("{} locations", roots.len())
        };
        let (tx, rx) = mpsc::channel();
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let db = SignatureDb::load(Some(&user_db_path()));
            let sc = if full { Scanner::for_full_scan(db) } else { Scanner::new(db) };
            sc.scan_paths(&roots, Some(&cancel), |r| {
                let _ = tx.send(Msg::Result(r.clone()));
                // Findings show at once; progress repaints a few times a second.
                if matches!(r.verdict, Verdict::Infected | Verdict::Suspicious) { ctx.request_repaint(); } else { ctx.request_repaint_after(Duration::from_millis(150)); }
            });
            let _ = tx.send(Msg::Done);
            ctx.request_repaint();
        });
        self.rx = Some(rx);
        self.scanning = true;
        self.scan_full = full;
        self.scan_current.clear();
        self.scanned = 0;
        self.findings.clear();
        self.selected = None;
        self.page = Page::Scan;
    }

    fn add_targets(&mut self, paths: impl IntoIterator<Item = PathBuf>) {
        for p in paths {
            if !self.scan_targets.contains(&p) { self.scan_targets.push(p); }
        }
    }

    fn toggle_realtime(&mut self, ctx: &egui::Context) {
        if let Some(stop) = self.rt_stop.take() {
            stop.store(true, Ordering::Relaxed);
            self.rt_rx = None;
            return;
        }
        let roots: Vec<PathBuf> = self.settings.realtime_paths.iter().filter(|p| p.exists()).cloned().collect();
        if roots.is_empty() {
            self.toast = "Add at least one existing folder to protect.".into();
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (s2, ctx, quarantine) = (stop.clone(), ctx.clone(), self.rt_quarantine);
        std::thread::spawn(move || {
            let sc = Scanner::new(SignatureDb::load(Some(&user_db_path())));
            let mut w = Watcher::new(&sc, &roots);
            let q = Quarantine::open(None).ok();
            while !s2.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(1500));
                for r in w.poll() {
                    if !matches!(r.verdict, Verdict::Infected | Verdict::Suspicious) { continue; }
                    let qid = match (&q, quarantine && r.verdict == Verdict::Infected) {
                        (Some(q), true) => q.add(&r.path, &r.threat).ok().map(|i| i.id),
                        _ => None,
                    };
                    if tx.send(RtMsg::Event(r, qid)).is_err() { return; }
                    ctx.request_repaint();
                }
            }
        });
        self.rt_stop = Some(stop);
        self.rt_rx = Some(rx);
    }

    fn drain(&mut self) {
        if let Some(rx) = &self.yara_rx {
            if let Ok((msg, st)) = rx.try_recv() {
                self.yara = st;
                self.yara_rx = None;
                if let Some(m) = msg { self.toast = m; }
            }
        }
        if let Some(rx) = &self.rx {
            let mut done = false;
            while let Ok(m) = rx.try_recv() {
                match m {
                    Msg::Result(r) => {
                        self.scanned += 1;
                        self.scan_current = r.path.display().to_string();
                        if matches!(r.verdict, Verdict::Infected | Verdict::Suspicious) { self.findings.push(r); }
                    }
                    Msg::Done => done = true,
                }
            }
            if done {
                self.scanning = false;
                self.rx = None;
                let inf = self.findings.iter().filter(|r| r.verdict == Verdict::Infected).count();
                let mut text = summary(self.scanned, inf, 0, self.findings.len() - inf);
                if self.scan_full { text = format!("Full system scan: {text}"); }
                if self.cancel.load(Ordering::Relaxed) { text.push_str(" (stopped early)"); }
                self.last_summary = Some(text);
                self.last_scan_unix = Some(unix_now());
            }
        }
        let mut refresh = false;
        if let Some(rx) = &self.rt_rx {
            while let Ok(RtMsg::Event(r, q)) = rx.try_recv() {
                self.rt_log.insert(0, (r, q));
                refresh = true;
            }
        }
        if let Some(rx) = &self.as_rx {
            while let Ok(e) = rx.try_recv() {
                match e {
                    AutoScanEvent::Started { .. } => {
                        self.as_status = AsStatus::Scanning;
                        self.as_run_quarantined = 0;
                    }
                    AutoScanEvent::Threat { result, quarantined } => {
                        let msg = match &quarantined {
                            Some(id) => format!("{} → {} (quarantined {id})", result.path.display(), result.threat),
                            None => format!("{} → {}", result.path.display(), result.threat),
                        };
                        self.as_log.insert(0, (result.verdict == Verdict::Infected, msg));
                        if quarantined.is_some() {
                            self.as_run_quarantined += 1;
                        } else {
                            self.findings.push(result);
                        }
                        refresh = true;
                    }
                    AutoScanEvent::Finished { files, infected, suspicious, at_unix, .. } => {
                        self.as_last = Some(summary(files, infected, self.as_run_quarantined, suspicious));
                        self.last_scan_unix = Some(at_unix);
                        if self.last_summary.is_none() || !self.scanning {
                            self.last_summary = self.as_last.clone();
                        }
                    }
                    AutoScanEvent::Waiting { next_unix } => self.as_status = AsStatus::Waiting(next_unix),
                }
            }
        }
        if refresh {
            self.rt_log.truncate(200);
            self.as_log.truncate(200);
            self.refresh_q();
        }
    }

    fn refresh_q(&mut self) {
        self.q_items = Quarantine::open(None).map(|q| q.list()).unwrap_or_default();
    }

    fn nav(&mut self, ui: &mut egui::Ui) {
        if titlebar::enabled() {
            ui.add_space(10.0); // the name and logo are in the title bar
        } else {
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                ui.add_space(6.0);
                logo(ui, 20.0);
                ui.label(RichText::new("BloodStone").size(17.0).strong());
            });
            ui.add_space(18.0);
        }
        let p = pal(ui);
        let groups: [(&str, &[(Page, &str)]); 2] = [
            ("Protection", &[(Page::Dashboard, "Overview"), (Page::Scan, "Scan"), (Page::Realtime, "Real-time protection"), (Page::Quarantine, "Quarantine"), (Page::Autostart, "Startup items")]),
            ("Tools", &[(Page::Authenticator, "Authenticator"), (Page::Utilities, "Utilities")]),
        ];
        for (group, items) in groups {
            ui.horizontal(|ui| {
                ui.add_space(8.0);
                ui.label(RichText::new(group).small().color(p.weak));
            });
            for &(page, label) in items {
                let sel = self.page == page;
                let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 30.0), egui::Sense::click());
                if sel {
                    ui.painter().rect_filled(rect, 6.0, ui.visuals().faint_bg_color.linear_multiply(if ui.visuals().dark_mode { 1.6 } else { 0.97 }));
                    ui.painter().rect_filled(egui::Rect::from_min_size(rect.min + egui::vec2(0.0, 7.0), egui::vec2(3.0, 16.0)), 1.5, p.accent);
                } else if resp.hovered() {
                    ui.painter().rect_filled(rect, 6.0, ui.visuals().faint_bg_color);
                }
                let col = if sel { ui.visuals().strong_text_color() } else { ui.visuals().text_color() };
                ui.painter().text(rect.left_center() + egui::vec2(14.0, 0.0), egui::Align2::LEFT_CENTER, label, egui::FontId::proportional(14.0), col);
                if resp.clicked() {
                    self.page = page;
                    if page == Page::Quarantine { self.refresh_q(); }
                    if page == Page::Autostart && self.autostart.is_none() { self.autostart = Some(persistence::audit()); }
                }
            }
            ui.add_space(14.0);
        }
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.add_space(8.0);
                ui.label(RichText::new(format!("Version {}", bloodstone_core::VERSION)).small().color(p.weak));
            });
        });
    }

    fn dashboard(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        let ctx = ui.ctx().clone();
        heading(ui, "Overview");
        ui.add_space(10.0);
        let threats = self.findings.iter().filter(|r| r.verdict == Verdict::Infected).count();
        let review = self.findings.len() - threats;
        card(ui, |ui| {
            if self.scanning {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(format!("Scanning {} … {} files checked", self.scan_label, self.scanned));
                });
            } else if threats > 0 {
                status_line(ui, p.danger, format!("{threats} {} found", if threats == 1 { "threat" } else { "threats" }));
                if ui.link("Review on the Scan page").clicked() { self.page = Page::Scan; }
            } else if review > 0 {
                status_line(ui, p.warn, format!("{review} {} to review", if review == 1 { "file" } else { "files" }));
                if ui.link("Review on the Scan page").clicked() { self.page = Page::Scan; }
            } else if let Some(t) = self.last_scan_unix {
                status_line(ui, p.ok, "No threats need your attention");
                weak(ui, format!("Last scan {} · {}", ago(t), self.last_summary.clone().unwrap_or_default()));
            } else {
                status_line(ui, p.weak, "No scans yet");
                weak(ui, "Run a scan to check your files.");
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!self.scanning, |ui| {
                    if primary(ui, "Scan Downloads").clicked() { self.start_scan(&ctx, vec![home().join("Downloads")], false); }
                    if ui.button("Scan home folder").clicked() { self.start_scan(&ctx, vec![home()], false); }
                    if ui.button("Full system scan").on_hover_text("Every drive and folder. Can take an hour or more.").clicked() { self.start_scan(&ctx, vec![], true); }
                    if ui.button("Choose what to scan…").clicked() { self.page = Page::Scan; }
                });
            });
        });
        ui.add_space(12.0);
        ui.columns(2, |cols| {
            card(&mut cols[0], |ui| {
                let mut on = self.rt_stop.is_some();
                ui.horizontal(|ui| {
                    if toggle(ui, &mut on).changed() { self.toggle_realtime(&ctx); }
                    ui.label(RichText::new("Real-time protection").strong());
                });
                let n = self.settings.realtime_paths.len();
                weak(ui, format!("Checks new and changed files in {n} {} as they appear.", if n == 1 { "folder" } else { "folders" }));
                if ui.link("Choose folders").clicked() { self.page = Page::Realtime; }
            });
            card(&mut cols[1], |ui| {
                self.autoscan_controls(ui);
            });
        });
        ui.add_space(12.0);
        ui.columns(2, |cols| {
            card(&mut cols[0], |ui| {
                ui.label(RichText::new("Quarantine").strong());
                let n = self.q_items.len();
                weak(ui, if n == 0 { "Empty.".to_string() } else { format!("{n} {} isolated and unable to run.", if n == 1 { "file" } else { "files" }) });
                if ui.link("Open quarantine").clicked() { self.refresh_q(); self.page = Page::Quarantine; }
            });
            card(&mut cols[1], |ui| {
                ui.label(RichText::new("Startup items").strong());
                weak(ui, "Programs that launch at login or on a schedule.");
                if ui.link("Review startup items").clicked() {
                    if self.autostart.is_none() { self.autostart = Some(persistence::audit()); }
                    self.page = Page::Autostart;
                }
            });
        });
    }

    fn scan_page(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Scan");
        let ctx = ui.ctx().clone();
        card(ui, |ui| {
            ui.label(RichText::new("Custom scan").strong());
            weak(ui, "Pick any files and folders; they are scanned together in one run.");
            ui.add_space(4.0);
            let mut remove = None;
            for (i, p) in self.scan_targets.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(p.display().to_string());
                    if !p.exists() { let w = pal(ui).warn; ui.label(RichText::new("(not found)").color(w).small()); }
                    if !self.scanning && ui.small_button("Remove").clicked() { remove = Some(i); }
                });
            }
            if let Some(i) = remove { self.scan_targets.remove(i); }
            if self.scan_targets.is_empty() { weak(ui, "Nothing chosen yet."); }
            ui.add_enabled_ui(!self.scanning, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Add folders…").clicked() { let f = pick_folders("Choose folders to scan"); self.add_targets(f); }
                    if ui.button("Add files…").clicked() { let f = pick_files("Choose files to scan"); self.add_targets(f); }
                    let edit = ui.add(egui::TextEdit::singleline(&mut self.scan_input).hint_text("or type a path").desired_width((ui.available_width() - 150.0).max(120.0)));
                    let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if (ui.button("Add").clicked() || enter) && !self.scan_input.trim().is_empty() {
                        let p = PathBuf::from(self.scan_input.trim());
                        if p.exists() { self.add_targets([p]); self.scan_input.clear(); } else { self.toast = format!("Not found: {}", p.display()); }
                    }
                    if !self.scan_targets.is_empty() && ui.small_button("Clear").clicked() { self.scan_targets.clear(); }
                });
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if self.scanning {
                    if ui.button("Cancel").clicked() { self.cancel.store(true, Ordering::Relaxed); }
                } else {
                    let n = self.scan_targets.len();
                    let label = if n == 1 { "Scan selected".to_string() } else { format!("Scan {n} selected") };
                    let go = ui.add_enabled_ui(n > 0, |ui| primary(ui, &label).clicked()).inner;
                    if go {
                        let t = self.scan_targets.clone();
                        self.start_scan(&ctx, t, false);
                    }
                    if ui.button("Full system scan").clicked() { self.start_scan(&ctx, vec![], true); }
                    weak(ui, if cfg!(windows) { "Full scan checks every drive and can take an hour or more." } else { "Full scan checks the whole disk and can take an hour or more." });
                }
            });
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if self.scanning {
                ui.spinner();
                ui.label(format!("Scanning {} … {} files checked", self.scan_label, self.scanned));
            } else if let Some(s) = &self.last_summary { ui.label(s); }
        });
        if self.scanning && !self.scan_current.is_empty() {
            let max = (ui.available_width() / 6.0) as usize;
            ui.label(RichText::new(middle_ellipsis(&self.scan_current, max)).small().color(pal(ui).weak));
        }
        weak(ui, "You can also drop files or folders onto this window to scan them.");
        ui.separator();
        let mut to_quarantine = None;
        if self.findings.is_empty() {
            weak(ui, if self.scanning { "Nothing found so far." } else if self.last_scan_unix.is_some() { "No threats found." } else { "No scan results yet." });
        } else {
            egui::ScrollArea::vertical().max_height(ui.available_height() * 0.4).id_salt("findings").show(ui, |ui| {
                for (i, r) in self.findings.iter().enumerate() {
                    ui.horizontal(|ui| {
                        let p = pal(ui);
                        if r.verdict == Verdict::Infected { pill(ui, "Threat", p.danger) } else { pill(ui, "Suspicious", p.warn) }
                        // Room left after the pill, threat name and button; long paths are shortened in the middle.
                        let room = (ui.available_width() - 160.0 - 8.0 * r.threat.len() as f32).max(120.0);
                        let path = middle_ellipsis(&r.path.display().to_string(), (room / 7.5) as usize);
                        if ui.selectable_label(self.selected == Some(i), path).on_hover_text(r.path.display().to_string()).clicked() {
                            self.selected = Some(i);
                        }
                        ui.label(RichText::new(&r.threat).color(p.weak));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Move to quarantine").clicked() { to_quarantine = Some(i); }
                        });
                    });
                }
            });
        }
        if let Some(i) = to_quarantine {
            let r = self.findings[i].clone();
            match Quarantine::open(None).and_then(|q| q.add(&r.path, &r.threat)) {
                Ok(_) => { self.toast = format!("Moved {} to quarantine.", r.path.display()); self.findings.remove(i); self.selected = None; self.refresh_q(); }
                Err(e) => self.toast = format!("Quarantine failed: {e}"),
            }
        }
        if let Some(r) = self.selected.and_then(|i| self.findings.get(i)) {
            ui.add_space(6.0);
            ui.label(RichText::new(format!("SHA-256 {}", r.sha256)).monospace().small());
            for reason in &r.reasons { ui.label(format!("• {reason}")); }
        }
        ui.add_space(10.0);
        card(ui, |ui| {
            self.autoscan_controls(ui);
            ui.separator();
            weak(ui, "Folders included in scheduled scans:");
            let mut remove = None;
            for (i, p) in self.settings.autoscan.paths.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(p.display().to_string());
                    if !p.exists() { let w = pal(ui).warn; ui.label(RichText::new("(not found)").color(w).small()); }
                    if ui.small_button("Remove").clicked() { remove = Some(i); }
                });
            }
            let mut changed = false;
            if let Some(i) = remove { self.settings.autoscan.paths.remove(i); changed = true; }
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.as_new).hint_text("Folder path").desired_width(280.0));
                if ui.button("Add").clicked() && !self.as_new.trim().is_empty() {
                    self.settings.autoscan.paths.push(PathBuf::from(std::mem::take(&mut self.as_new).trim()));
                    changed = true;
                }
                if ui.button("Browse…").clicked() {
                    if let Some(p) = pick_folder("Folder for auto-scan") { self.settings.autoscan.paths.push(p); changed = true; }
                }
            });
            changed |= ui.checkbox(&mut self.settings.autoscan.quarantine, "Move threats to quarantine automatically").changed();
            if changed {
                self.save_settings();
                let ctx = ui.ctx().clone();
                self.restart_autoscan(&ctx);
            }
            if !self.as_log.is_empty() {
                ui.separator();
                ui.label(RichText::new("Found by scheduled scans").strong());
                egui::ScrollArea::vertical().id_salt("aslog").max_height(120.0).show(ui, |ui| {
                    let p = pal(ui);
                    for (bad, m) in &self.as_log { ui.label(RichText::new(m).color(if *bad { p.danger } else { p.warn })); }
                });
            }
        });
        ui.add_space(10.0);
        self.yara_card(ui);
    }

    /// Runs `job` (an import or a removal, or nothing) and then reloads the rule folder, off the UI thread.
    fn yara_refresh(&mut self, ctx: &egui::Context, job: impl FnOnce() -> Option<String> + Send + 'static) {
        if self.yara_rx.is_some() { return; }
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let msg = job();
            let _ = tx.send((msg, bloodstone_core::yara::status()));
            ctx.request_repaint();
        });
        self.yara_rx = Some(rx);
    }

    fn yara_import(&mut self, ctx: &egui::Context, paths: Vec<PathBuf>) {
        if paths.is_empty() { return; }
        self.yara_refresh(ctx, move || {
            let (mut added, mut problems) = (0, vec![]);
            for p in &paths {
                match bloodstone_core::yara::import(p) {
                    Ok((n, skipped)) => { added += n; problems.extend(skipped); }
                    Err(e) => problems.push(e),
                }
            }
            let mut msg = format!("Added {added} YARA rule {}.", if added == 1 { "file" } else { "files" });
            if !problems.is_empty() {
                msg.push_str(&format!(" Left out {} that didn't compile; see the YARA card.", problems.len()));
            }
            Some(msg)
        });
    }

    fn yara_card(&mut self, ui: &mut egui::Ui) {
        use bloodstone_core::yara;
        let ctx = ui.ctx().clone();
        card(ui, |ui| {
            ui.label(RichText::new("YARA rules").strong());
            if !yara::AVAILABLE {
                weak(ui, "This build of BloodStone was made without YARA support.");
                return;
            }
            weak(ui, "Your own detection rules, checked against every scanned file next to the built-in signatures. \
                A match is a threat unless the rule rates itself lower (a score under 70 or a hunting tag).");
            ui.add_space(4.0);
            let busy = self.yara_rx.is_some();
            if busy {
                ui.horizontal(|ui| { ui.spinner(); ui.label("Loading rules…"); });
            } else if self.yara.files == 0 {
                weak(ui, "No rules added yet.");
            } else {
                let loaded = self.yara.files - self.yara.errors.len();
                ui.label(format!("{} {} from {loaded} {}.", self.yara.rules, if self.yara.rules == 1 { "rule" } else { "rules" }, if loaded == 1 { "file" } else { "files" }));
            }
            let dir = yara::rules_dir();
            let mut remove = None;
            for f in yara::rule_files(&dir) {
                let name = f.strip_prefix(&dir).unwrap_or(&f).display().to_string();
                ui.horizontal(|ui| {
                    ui.label(&name);
                    if let Some((_, e)) = self.yara.errors.iter().find(|(p, _)| *p == f) {
                        let w = pal(ui).warn;
                        ui.label(RichText::new(format!("not loaded: {e}")).color(w).small());
                    }
                    if !busy && ui.small_button("Remove").clicked() { remove = Some(name.clone()); }
                });
            }
            if let Some(name) = remove {
                self.yara_refresh(&ctx, move || Some(match yara::remove(&name) { Ok(()) => format!("Removed {name}."), Err(e) => e }));
            }
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Add rule files…").clicked() {
                        let files = rfd::FileDialog::new().set_title("Choose YARA rule files").add_filter("YARA rules", &["yar", "yara"]).pick_files().unwrap_or_default();
                        self.yara_import(&ctx, files);
                    }
                    if ui.button("Add a folder of rules…").clicked() {
                        let dirs = pick_folders("Choose a folder of YARA rules");
                        self.yara_import(&ctx, dirs);
                    }
                    weak(ui, format!("Stored in {}", dir.display()));
                });
            });
        });
    }

    fn realtime_page(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Real-time protection");
        weak(ui, "New and changed files in these folders are checked within a few seconds.");
        ui.add_space(8.0);
        let on = self.rt_stop.is_some();
        ui.horizontal(|ui| {
            let mut want = on;
            if toggle(ui, &mut want).changed() {
                let ctx = ui.ctx().clone();
                self.toggle_realtime(&ctx);
            }
            ui.label(if on { "On" } else { "Off" });
            ui.add_space(16.0);
            ui.add_enabled(!on, egui::Checkbox::new(&mut self.rt_quarantine, "Move threats to quarantine automatically"));
        });
        ui.add_space(6.0);
        ui.label(RichText::new("Folders").strong());
        let mut remove = None;
        for (i, p) in self.settings.realtime_paths.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(p.display().to_string());
                if !on && ui.small_button("Remove").clicked() { remove = Some(i); }
            });
        }
        let mut changed = false;
        if let Some(i) = remove { self.settings.realtime_paths.remove(i); changed = true; }
        if !on {
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.rt_new);
                if ui.button("Add folder").clicked() && !self.rt_new.trim().is_empty() {
                    self.settings.realtime_paths.push(PathBuf::from(std::mem::take(&mut self.rt_new).trim()));
                    changed = true;
                }
                if ui.button("Browse…").clicked() {
                    if let Some(p) = pick_folder("Folder to protect") { self.settings.realtime_paths.push(p); changed = true; }
                }
            });
        }
        if changed { self.save_settings(); }
        ui.separator();
        ui.label(RichText::new("Recent detections").strong());
        egui::ScrollArea::vertical().id_salt("rtlog").show(ui, |ui| {
            if self.rt_log.is_empty() { weak(ui, "Nothing detected."); }
            let p = pal(ui);
            for (r, q) in &self.rt_log {
                ui.horizontal(|ui| {
                    if r.verdict == Verdict::Infected { pill(ui, "Threat", p.danger) } else { pill(ui, "Suspicious", p.warn) }
                    ui.label(r.path.display().to_string());
                    ui.label(RichText::new(&r.threat).color(p.weak));
                    if q.is_some() { ui.label(RichText::new("moved to quarantine").color(p.weak)); }
                });
            }
        });
    }

    fn quarantine_page(&mut self, ui: &mut egui::Ui) {
        heading(ui, "Quarantine");
        weak(ui, "Quarantined files are stored encoded so they can't run. Restore a file only if you trust it.");
        ui.add_space(8.0);
        if self.q_items.is_empty() { weak(ui, "Quarantine is empty."); return; }
        let mut action: Option<(String, bool)> = None;
        egui::Grid::new("q").striped(true).num_columns(4).show(ui, |ui| {
            for it in &self.q_items {
                ui.label(it.original_path.display().to_string());
                let w = pal(ui).weak;
                ui.label(RichText::new(&it.threat).color(w));
                if ui.button("Restore").clicked() { action = Some((it.id.clone(), true)); }
                if ui.button("Delete permanently").clicked() { action = Some((it.id.clone(), false)); }
                ui.end_row();
            }
        });
        if let Some((id, restore)) = action {
            let res = Quarantine::open(None).and_then(|q| if restore { q.restore(&id, None).map(|p| format!("Restored to {}", p.display())) } else { q.delete(&id).map(|_| "Deleted.".into()) });
            self.toast = res.unwrap_or_else(|e| format!("Failed: {e}"));
            self.refresh_q();
        }
    }

    fn autostart_page(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            heading(ui, "Startup items");
            if ui.button("Refresh").clicked() { self.autostart = Some(persistence::audit()); }
        });
        weak(ui, "Programs set to launch at login or on a schedule. Entries marked for review use techniques common in malware.");
        ui.add_space(8.0);
        let p = pal(ui);
        let entries = self.autostart.get_or_insert_with(persistence::audit);
        if entries.is_empty() { weak(ui, "No startup items found."); }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for e in entries.iter() {
                ui.horizontal(|ui| {
                    if e.suspicious { pill(ui, "Review", p.warn); }
                    ui.label(RichText::new(&e.location).strong());
                });
                ui.label(RichText::new(e.detail.lines().take(3).collect::<Vec<_>>().join("  ")).monospace().small().color(p.weak));
                ui.add_space(6.0);
            }
        });
    }

    fn handle_drops(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if dropped.is_empty() { return; }
        match self.page {
            Page::Authenticator => self.auth.handle_drop(&dropped),
            Page::Utilities => self.tools.handle_drop(&dropped),
            _ => {
                let paths: Vec<PathBuf> = dropped.iter().filter_map(dropped_path).collect();
                if !paths.is_empty() { self.start_scan(ctx, paths, false); }
            }
        }
    }

    fn drop_overlay(&self, ctx: &egui::Context) {
        if ctx.input(|i| i.raw.hovered_files.is_empty()) { return; }
        let text = match self.page {
            Page::Authenticator => "Drop a QR code image to add the account",
            Page::Utilities => "Drop a file to compute its checksums",
            _ => "Drop to scan",
        };
        let painter = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("bloodstone-drop-overlay")));
        let rect = ctx.content_rect();
        let dark = ctx.theme() == egui::Theme::Dark;
        let (bg, fg, edge) = if dark { (Color32::from_black_alpha(180), Color32::WHITE, Color32::from_rgb(194, 65, 79)) } else { (Color32::from_white_alpha(220), Color32::BLACK, Color32::from_rgb(158, 43, 58)) };
        painter.rect_filled(rect, 0.0, bg);
        painter.rect_stroke(rect.shrink(16.0), 12.0, egui::Stroke::new(2.0, edge), egui::StrokeKind::Inside);
        painter.text(rect.center(), egui::Align2::CENTER_CENTER, text, egui::FontId::proportional(20.0), fg);
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.drain();
        self.auth.tick(&ctx);
        self.handle_drops(&ctx);
        let nav_fill = if ui.visuals().dark_mode { Color32::from_rgb(25, 26, 29) } else { Color32::from_rgb(236, 236, 240) };
        titlebar::frame(ui);
        let status = if self.scanning {
            Some(if self.scan_full { format!("Full system scan · {} files", self.scanned) } else { format!("Scanning · {} files", self.scanned) })
        } else if self.rt_stop.is_some() {
            Some("Real-time protection on".to_string())
        } else {
            None
        };
        titlebar::show(ui, nav_fill, status.as_deref());
        egui::Panel::left("nav").exact_size(210.0).resizable(false).frame(egui::Frame::new().fill(nav_fill).inner_margin(8.0)).show(ui, |ui| self.nav(ui));
        if !self.toast.is_empty() {
            egui::Panel::bottom("toast").show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(&self.toast);
                    if ui.small_button("Remove").clicked() { self.toast.clear(); }
                });
            });
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(ui.visuals().panel_fill).inner_margin(egui::Margin { left: 28, right: 28, top: 22, bottom: 16 })).show(ui, |ui| match self.page {
            Page::Dashboard => self.dashboard(ui),
            Page::Scan => { egui::ScrollArea::vertical().id_salt("scan_page").show(ui, |ui| self.scan_page(ui)); }
            Page::Realtime => self.realtime_page(ui),
            Page::Quarantine => self.quarantine_page(ui),
            Page::Autostart => self.autostart_page(ui),
            Page::Authenticator => self.auth.ui(ui),
            Page::Utilities => self.tools.ui(ui),
        });
        self.drop_overlay(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.stop_autoscan();
        if let Some(s) = &self.rt_stop { s.store(true, Ordering::Relaxed); }
        self.cancel.store(true, Ordering::Relaxed);
    }
}

fn main() -> eframe::Result {
    // GPU renderer (wgpu: DX12/Metal/Vulkan) by default; OpenGL (glow) via BLOODSTONE_RENDERER=glow,
    // and automatically as a fallback when no wgpu surface can be created (old drivers, VMs, remote desktops).
    let glow = std::env::var("BLOODSTONE_RENDERER").is_ok_and(|v| v.eq_ignore_ascii_case("glow"));
    let opts = eframe::NativeOptions {
        viewport: titlebar::viewport(
            egui::ViewportBuilder::default().with_title("BloodStone").with_app_id("bloodstone").with_icon(titlebar::icon())
                .with_inner_size([1060.0, 720.0]).with_min_inner_size([800.0, 520.0]).with_drag_and_drop(true),
        ),
        renderer: if glow { eframe::Renderer::Glow } else { eframe::Renderer::Wgpu },
        ..Default::default()
    };
    let res = eframe::run_native("BloodStone", opts, Box::new(|cc| Ok(Box::new(App::new(cc)))));
    if let (Err(e), false) = (&res, glow) {
        // winit's event loop cannot be recreated in-process, so relaunch ourselves with OpenGL.
        eprintln!("GPU renderer unavailable ({e}); retrying with OpenGL");
        if let Ok(exe) = std::env::current_exe() {
            let status = std::process::Command::new(exe).args(std::env::args_os().skip(1)).env("BLOODSTONE_RENDERER", "glow").status();
            if let Ok(s) = status {
                std::process::exit(s.code().unwrap_or(0));
            }
        }
    }
    res
}
