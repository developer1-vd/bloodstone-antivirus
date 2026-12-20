//! BloodStone desktop GUI (egui/eframe): dashboard, scanning, real-time protection, quarantine, autostart audit.
#![cfg_attr(windows, windows_subsystem = "windows")]

use bloodstone_core::{monitor::Watcher, persistence, quarantine::{user_db_path, Item}, Quarantine, ScanResult, Scanner, SignatureDb, Verdict};
use eframe::egui::{self, Color32, RichText};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

const BLOOD: Color32 = Color32::from_rgb(229, 35, 59);
const AMBER: Color32 = Color32::from_rgb(232, 163, 61);
const GOOD: Color32 = Color32::from_rgb(70, 200, 120);
const BG: Color32 = Color32::from_rgb(18, 5, 8);
const PANEL: Color32 = Color32::from_rgb(30, 10, 14);

#[derive(PartialEq, Clone, Copy)]
enum Page { Dashboard, Scan, Realtime, Quarantine, Autostart }

enum Msg { Result(ScanResult), Done }
enum RtMsg { Event(ScanResult, Option<String>) }

struct App {
    page: Page,
    // scanning
    scan_path: String,
    scanning: bool,
    scanned: usize,
    findings: Vec<ScanResult>,
    selected: Option<usize>,
    rx: Option<mpsc::Receiver<Msg>>,
    cancel: Arc<AtomicBool>,
    last_summary: Option<String>,
    // real-time
    rt_paths: Vec<String>,
    rt_new: String,
    rt_quarantine: bool,
    rt_stop: Option<Arc<AtomicBool>>,
    rt_rx: Option<mpsc::Receiver<RtMsg>>,
    rt_log: Vec<(ScanResult, Option<String>)>,
    // other pages
    q_items: Vec<Item>,
    autostart: Option<Vec<persistence::Entry>>,
    toast: String,
}

fn home() -> PathBuf {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).unwrap_or_else(|| ".".into())
}

impl App {
    fn new(cc: &eframe::CreationContext) -> Self {
        let mut v = egui::Visuals::dark();
        v.panel_fill = PANEL;
        v.window_fill = BG;
        v.extreme_bg_color = Color32::from_rgb(44, 14, 20);
        v.selection.bg_fill = BLOOD.linear_multiply(0.6);
        v.widgets.hovered.weak_bg_fill = Color32::from_rgb(70, 20, 28);
        v.widgets.active.weak_bg_fill = BLOOD;
        v.hyperlink_color = BLOOD;
        cc.egui_ctx.set_visuals(v);
        let downloads = home().join("Downloads");
        App {
            page: Page::Dashboard,
            scan_path: downloads.display().to_string(),
            scanning: false, scanned: 0, findings: vec![], selected: None, rx: None,
            cancel: Arc::new(AtomicBool::new(false)), last_summary: None,
            rt_paths: vec![downloads.display().to_string()], rt_new: String::new(), rt_quarantine: true,
            rt_stop: None, rt_rx: None, rt_log: vec![],
            q_items: Quarantine::open(None).map(|q| q.list()).unwrap_or_default(),
            autostart: None, toast: String::new(),
        }
    }

    fn start_scan(&mut self, ctx: &egui::Context, path: String) {
        if self.scanning { return; }
        let root = PathBuf::from(path.trim());
        if !root.exists() {
            self.toast = format!("Path not found: {}", root.display());
            return;
        }
        self.scan_path = path;
        let (tx, rx) = mpsc::channel();
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let sc = Scanner::new(SignatureDb::load(Some(&user_db_path())));
            sc.scan(&root, Some(&cancel), |r| {
                let _ = tx.send(Msg::Result(r.clone()));
                ctx.request_repaint();
            });
            let _ = tx.send(Msg::Done);
            ctx.request_repaint();
        });
        self.rx = Some(rx);
        self.scanning = true;
        self.scanned = 0;
        self.findings.clear();
        self.selected = None;
        self.page = Page::Scan;
    }

    fn toggle_realtime(&mut self, ctx: &egui::Context) {
        if let Some(stop) = self.rt_stop.take() {
            stop.store(true, Ordering::Relaxed);
            self.rt_rx = None;
            return;
        }
        let roots: Vec<PathBuf> = self.rt_paths.iter().map(PathBuf::from).filter(|p| p.exists()).collect();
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
        if let Some(rx) = &self.rx {
            let mut done = false;
            while let Ok(m) = rx.try_recv() {
                match m {
                    Msg::Result(r) => {
                        self.scanned += 1;
                        if matches!(r.verdict, Verdict::Infected | Verdict::Suspicious) { self.findings.push(r); }
                    }
                    Msg::Done => done = true,
                }
            }
            if done {
                self.scanning = false;
                self.rx = None;
                let inf = self.findings.iter().filter(|r| r.verdict == Verdict::Infected).count();
                self.last_summary = Some(format!("{} files scanned · {inf} infected · {} suspicious", self.scanned, self.findings.len() - inf));
            }
        }
        let mut got = false;
        if let Some(rx) = &self.rt_rx {
            while let Ok(RtMsg::Event(r, q)) = rx.try_recv() {
                self.rt_log.insert(0, (r, q));
                got = true;
            }
        }
        if got {
            self.rt_log.truncate(200);
            self.refresh_q();
        }
    }

    fn refresh_q(&mut self) {
        self.q_items = Quarantine::open(None).map(|q| q.list()).unwrap_or_default();
    }

    fn nav(&mut self, ui: &mut egui::Ui) {
        ui.add_space(12.0);
        ui.label(RichText::new("◆ BloodStone").size(24.0).strong().color(BLOOD));
        ui.label(RichText::new(format!("v{}", bloodstone_core::VERSION)).weak());
        ui.add_space(16.0);
        for (p, label) in [(Page::Dashboard, "🛡  Dashboard"), (Page::Scan, "🔍  Scan"), (Page::Realtime, "⚡  Real-time"), (Page::Quarantine, "🔒  Quarantine"), (Page::Autostart, "🚀  Autostart")] {
            let sel = self.page == p;
            let btn = egui::Button::new(RichText::new(label).size(16.0).color(if sel { Color32::WHITE } else { Color32::LIGHT_GRAY }))
                .fill(if sel { BLOOD } else { Color32::TRANSPARENT })
                .min_size(egui::vec2(ui.available_width(), 36.0));
            if ui.add(btn).clicked() {
                self.page = p;
                if p == Page::Quarantine { self.refresh_q(); }
                if p == Page::Autostart && self.autostart.is_none() { self.autostart = Some(persistence::audit()); }
            }
        }
    }

    fn dashboard(&mut self, ui: &mut egui::Ui) {
        let threats = self.findings.iter().filter(|r| r.verdict == Verdict::Infected).count();
        let (ok, title, color) = if threats > 0 {
            (false, format!("{threats} threat(s) need attention"), BLOOD)
        } else if self.rt_stop.is_some() {
            (true, "You are protected".to_string(), GOOD)
        } else {
            (false, "Real-time protection is off".to_string(), AMBER)
        };
        ui.add_space(30.0);
        ui.vertical_centered(|ui| {
            shield(ui, color, ok);
            ui.add_space(8.0);
            ui.label(RichText::new(title).size(28.0).strong().color(color));
            if let Some(s) = &self.last_summary { ui.label(RichText::new(format!("Last scan: {s}")).weak()); }
            ui.add_space(24.0);
            let ctx = ui.ctx().clone();
            ui.horizontal(|ui| {
                let w = 180.0;
                ui.add_space((ui.available_width() - 3.0 * w - 16.0).max(0.0) / 2.0);
                if big(ui, "Quick scan\n(Downloads)", w).clicked() { self.start_scan(&ctx, home().join("Downloads").display().to_string()); }
                if big(ui, "Full scan\n(Home folder)", w).clicked() { self.start_scan(&ctx, home().display().to_string()); }
                let rt = if self.rt_stop.is_some() { "Turn real-time\nprotection off" } else { "Turn real-time\nprotection on" };
                if big(ui, rt, w).clicked() { self.toggle_realtime(&ctx); }
            });
            ui.add_space(20.0);
            ui.label(RichText::new(format!("{} items in quarantine", self.q_items.len())).weak());
        });
    }

    fn scan_page(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Scan").color(BLOOD));
        ui.horizontal(|ui| {
            ui.label("Path:");
            ui.add_enabled(!self.scanning, egui::TextEdit::singleline(&mut self.scan_path).desired_width(ui.available_width() - 110.0));
            let ctx = ui.ctx().clone();
            if self.scanning {
                if ui.button("Cancel").clicked() { self.cancel.store(true, Ordering::Relaxed); }
            } else if ui.button(RichText::new("Start scan").strong()).clicked() {
                let p = self.scan_path.clone();
                self.start_scan(&ctx, p);
            }
        });
        ui.horizontal(|ui| {
            if self.scanning { ui.spinner(); ui.label(format!("Scanning… {} files", self.scanned)); }
            else if let Some(s) = &self.last_summary { ui.label(s); }
        });
        ui.separator();
        if self.findings.is_empty() {
            ui.label(RichText::new(if self.scanning { "No threats so far." } else { "No findings." }).weak());
            return;
        }
        let mut to_quarantine = None;
        egui::ScrollArea::vertical().max_height(ui.available_height() * 0.6).id_salt("findings").show(ui, |ui| {
            for (i, r) in self.findings.iter().enumerate() {
                ui.horizontal(|ui| {
                    let (tag, c) = if r.verdict == Verdict::Infected { ("INFECTED", BLOOD) } else { ("SUSPICIOUS", AMBER) };
                    ui.label(RichText::new(tag).color(c).strong().monospace());
                    if ui.selectable_label(self.selected == Some(i), format!("{}  →  {}", r.path.display(), r.threat)).clicked() {
                        self.selected = Some(i);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Quarantine").clicked() { to_quarantine = Some(i); }
                    });
                });
            }
        });
        if let Some(i) = to_quarantine {
            let r = self.findings[i].clone();
            match Quarantine::open(None).and_then(|q| q.add(&r.path, &r.threat)) {
                Ok(it) => { self.toast = format!("Quarantined as {}", it.id); self.findings.remove(i); self.selected = None; self.refresh_q(); }
                Err(e) => self.toast = format!("Quarantine failed: {e}"),
            }
        }
        if let Some(r) = self.selected.and_then(|i| self.findings.get(i)) {
            ui.separator();
            ui.label(RichText::new("Details").strong());
            ui.label(RichText::new(format!("sha256 {}", r.sha256)).monospace().weak());
            for reason in &r.reasons { ui.label(format!("• {reason}")); }
        }
    }

    fn realtime_page(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Real-time protection").color(BLOOD));
        let on = self.rt_stop.is_some();
        ui.horizontal(|ui| {
            ui.label(RichText::new(if on { "● ON" } else { "● OFF" }).strong().color(if on { GOOD } else { AMBER }));
            let ctx = ui.ctx().clone();
            if ui.button(if on { "Stop" } else { "Start" }).clicked() { self.toggle_realtime(&ctx); }
            ui.add_enabled(!on, egui::Checkbox::new(&mut self.rt_quarantine, "Auto-quarantine infected files"));
        });
        ui.label(RichText::new("Watched folders (new and modified files are scanned within seconds):").weak());
        let mut remove = None;
        for (i, p) in self.rt_paths.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(p);
                if !on && ui.small_button("✖").clicked() { remove = Some(i); }
            });
        }
        if let Some(i) = remove { self.rt_paths.remove(i); }
        if !on {
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.rt_new);
                if ui.button("Add folder").clicked() && !self.rt_new.trim().is_empty() {
                    self.rt_paths.push(std::mem::take(&mut self.rt_new).trim().to_string());
                }
            });
        }
        ui.separator();
        ui.label(RichText::new("Events").strong());
        egui::ScrollArea::vertical().id_salt("rtlog").show(ui, |ui| {
            if self.rt_log.is_empty() { ui.label(RichText::new("No events yet.").weak()); }
            for (r, q) in &self.rt_log {
                let c = if r.verdict == Verdict::Infected { BLOOD } else { AMBER };
                let extra = q.as_ref().map(|id| format!("  (quarantined {id})")).unwrap_or_default();
                ui.label(RichText::new(format!("{}  →  {}{extra}", r.path.display(), r.threat)).color(c));
            }
        });
    }

    fn quarantine_page(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("Quarantine").color(BLOOD));
        ui.label(RichText::new("Files here are encoded so they cannot run. Restore only if you trust the file.").weak());
        ui.separator();
        if self.q_items.is_empty() { ui.label(RichText::new("Quarantine is empty.").weak()); return; }
        let mut action: Option<(String, bool)> = None;
        egui::Grid::new("q").striped(true).num_columns(4).show(ui, |ui| {
            for it in &self.q_items {
                ui.label(RichText::new(&it.threat).color(BLOOD));
                ui.label(it.original_path.display().to_string());
                if ui.button("Restore").clicked() { action = Some((it.id.clone(), true)); }
                if ui.button("Delete").clicked() { action = Some((it.id.clone(), false)); }
                ui.end_row();
            }
        });
        if let Some((id, restore)) = action {
            let res = Quarantine::open(None).and_then(|q| if restore { q.restore(&id, None).map(|p| format!("Restored to {}", p.display())) } else { q.delete(&id).map(|_| "Deleted permanently".into()) });
            self.toast = res.unwrap_or_else(|e| format!("Failed: {e}"));
            self.refresh_q();
        }
    }

    fn autostart_page(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading(RichText::new("Autostart audit").color(BLOOD));
            if ui.button("Refresh").clicked() { self.autostart = Some(persistence::audit()); }
        });
        ui.label(RichText::new("Programs set to launch at login or on a schedule. Highlighted entries look like malware persistence.").weak());
        ui.separator();
        let entries = self.autostart.get_or_insert_with(persistence::audit);
        if entries.is_empty() { ui.label(RichText::new("No autostart entries found.").weak()); }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for e in entries.iter() {
                let c = if e.suspicious { AMBER } else { Color32::LIGHT_GRAY };
                ui.label(RichText::new(format!("{}{}", if e.suspicious { "⚠ " } else { "" }, e.location)).color(c).strong());
                ui.label(RichText::new(e.detail.lines().take(3).collect::<Vec<_>>().join("  ")).monospace().weak());
                ui.add_space(6.0);
            }
        });
    }
}

/// Vector shield emblem with a check mark (protected) or exclamation mark (attention).
fn shield(ui: &mut egui::Ui, color: Color32, ok: bool) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(120.0, 140.0), egui::Sense::hover());
    let p = ui.painter();
    let (c, w, h) = (rect.center(), rect.width() / 2.0, rect.height() / 2.0);
    let pt = |x: f32, y: f32| egui::pos2(c.x + x * w, c.y + y * h);
    let mut outline = vec![pt(0.0, -1.0), pt(0.95, -0.7), pt(0.9, 0.1)];
    for i in 1..=8 { let t = i as f32 / 8.0; outline.push(pt(0.9 * (1.0 - t), 0.1 + 0.9 * t.powf(0.8))); }
    for i in 1..8 { let t = i as f32 / 8.0; outline.push(pt(-0.9 * t, 1.0 - 0.9 * (1.0 - (1.0 - t)).powf(0.8))); }
    outline.extend([pt(-0.9, 0.1), pt(-0.95, -0.7)]);
    p.add(egui::Shape::convex_polygon(outline.clone(), color.linear_multiply(0.18), egui::Stroke::new(4.0, color)));
    let s = egui::Stroke::new(9.0, color);
    if ok {
        p.line(vec![pt(-0.4, 0.0), pt(-0.1, 0.3), pt(0.45, -0.3)], s);
    } else {
        p.line_segment([pt(0.0, -0.5), pt(0.0, 0.15)], s);
        p.circle_filled(pt(0.0, 0.45), 6.0, color);
    }
}

fn big(ui: &mut egui::Ui, text: &str, w: f32) -> egui::Response {
    ui.add(egui::Button::new(RichText::new(text).size(16.0).strong()).fill(Color32::from_rgb(70, 14, 22)).min_size(egui::vec2(w, 70.0)))
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain();
        egui::Panel::left("nav").exact_size(200.0).resizable(false).show(ui, |ui| self.nav(ui));
        if !self.toast.is_empty() {
            egui::Panel::bottom("toast").show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(&self.toast);
                    if ui.small_button("✖").clicked() { self.toast.clear(); }
                });
            });
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(BG).inner_margin(16.0)).show(ui, |ui| match self.page {
            Page::Dashboard => self.dashboard(ui),
            Page::Scan => self.scan_page(ui),
            Page::Realtime => self.realtime_page(ui),
            Page::Quarantine => self.quarantine_page(ui),
            Page::Autostart => self.autostart_page(ui),
        });
    }
}

fn main() -> eframe::Result {
    // GPU renderer (wgpu: DX12/Metal/Vulkan) by default; OpenGL (glow) via BLOODSTONE_RENDERER=glow,
    // and automatically as a fallback when no wgpu surface can be created (old drivers, VMs, remote desktops).
    let glow = std::env::var("BLOODSTONE_RENDERER").is_ok_and(|v| v.eq_ignore_ascii_case("glow"));
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_title("BloodStone Antivirus").with_inner_size([1000.0, 680.0]).with_min_inner_size([760.0, 480.0]),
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
