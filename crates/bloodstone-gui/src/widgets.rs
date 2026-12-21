//! Look & feel: a calm, neutral system-utility style that follows the OS light/dark setting.
//! Colour is reserved for meaning: red only for actual threats, amber for things to review,
//! green for completed/OK, and a restrained garnet accent for primary actions and selection.
use eframe::egui::{self, Color32, RichText};

#[derive(Clone, Copy)]
pub struct Palette {
    pub accent: Color32,
    pub danger: Color32,
    pub warn: Color32,
    pub ok: Color32,
    pub card: Color32,
    pub border: Color32,
    pub weak: Color32,
}

pub fn pal(ui: &egui::Ui) -> Palette {
    if ui.visuals().dark_mode {
        Palette {
            accent: Color32::from_rgb(194, 65, 79),
            danger: Color32::from_rgb(232, 98, 98),
            warn: Color32::from_rgb(214, 160, 64),
            ok: Color32::from_rgb(92, 184, 128),
            card: Color32::from_rgb(40, 41, 45),
            border: Color32::from_rgb(56, 57, 62),
            weak: Color32::from_rgb(150, 152, 158),
        }
    } else {
        Palette {
            accent: Color32::from_rgb(158, 43, 58),
            danger: Color32::from_rgb(198, 40, 40),
            warn: Color32::from_rgb(168, 106, 0),
            ok: Color32::from_rgb(46, 125, 79),
            card: Color32::WHITE,
            border: Color32::from_rgb(222, 222, 227),
            weak: Color32::from_rgb(105, 107, 115),
        }
    }
}

/// Neutral light and dark themes; the app follows the operating system setting.
pub fn install_theme(ctx: &egui::Context) {
    let tweak = |v: &mut egui::Visuals, dark: bool| {
        let accent = if dark { Color32::from_rgb(194, 65, 79) } else { Color32::from_rgb(158, 43, 58) };
        if dark {
            v.panel_fill = Color32::from_rgb(30, 31, 34);
            v.window_fill = Color32::from_rgb(30, 31, 34);
            v.extreme_bg_color = Color32::from_rgb(22, 23, 26);
            v.faint_bg_color = Color32::from_rgb(36, 37, 41);
        } else {
            v.panel_fill = Color32::from_rgb(246, 246, 248);
            v.window_fill = Color32::from_rgb(246, 246, 248);
            v.extreme_bg_color = Color32::from_rgb(241, 241, 244);
            v.faint_bg_color = Color32::from_rgb(240, 240, 243);
        }
        v.selection.bg_fill = accent.linear_multiply(0.35);
        v.selection.stroke = egui::Stroke::new(1.0, accent);
        v.hyperlink_color = accent;
        for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open, &mut v.widgets.noninteractive] {
            w.corner_radius = egui::CornerRadius::same(6);
        }
    };
    let mut dark = egui::Visuals::dark();
    tweak(&mut dark, true);
    let mut light = egui::Visuals::light();
    tweak(&mut light, false);
    ctx.set_visuals_of(egui::Theme::Dark, dark);
    ctx.set_visuals_of(egui::Theme::Light, light);
    // Follows the OS; BLOODSTONE_THEME=light|dark overrides it.
    let pref = match std::env::var("BLOODSTONE_THEME").unwrap_or_default().to_ascii_lowercase().as_str() {
        "light" => egui::ThemePreference::Light,
        "dark" => egui::ThemePreference::Dark,
        _ => egui::ThemePreference::System,
    };
    ctx.set_theme(pref);
}

/// Small on/off switch. `on` flips on click.
pub fn toggle(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let size = egui::vec2(2.0, 1.1) * ui.spacing().interact_size.y;
    let (rect, mut resp) = ui.allocate_exact_size(size, egui::Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let p = pal(ui);
    let t = ui.ctx().animate_bool_responsive(resp.id, *on);
    let r = rect.height() / 2.0;
    let off = if ui.visuals().dark_mode { Color32::from_rgb(70, 72, 78) } else { Color32::from_rgb(200, 200, 206) };
    ui.painter().rect_filled(rect, r, if *on { p.ok } else { off });
    let x = egui::lerp((rect.left() + r)..=(rect.right() - r), t);
    ui.painter().circle_filled(egui::pos2(x, rect.center().y), r * 0.78, Color32::WHITE);
    resp
}

/// Small faceted-gem logo mark.
pub fn logo(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let c = rect.center();
    let s = size / 2.0;
    let pt = |x: f32, y: f32| egui::pos2(c.x + x * s, c.y + y * s);
    let accent = pal(ui).accent;
    ui.painter().add(egui::Shape::convex_polygon(
        vec![pt(-0.55, -0.75), pt(0.55, -0.75), pt(0.95, -0.25), pt(0.0, 0.9), pt(-0.95, -0.25)],
        accent,
        egui::Stroke::NONE,
    ));
    let facet = egui::Stroke::new(1.0, Color32::from_white_alpha(70));
    ui.painter().line(vec![pt(-0.95, -0.25), pt(0.95, -0.25)], facet);
    ui.painter().line(vec![pt(-0.3, -0.25), pt(0.0, 0.9), pt(0.3, -0.25)], facet);
}

/// Status dot + text, used for calm state lines ("No threats found").
pub fn status_line(ui: &mut egui::Ui, color: Color32, text: impl Into<String>) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 4.5, color);
        ui.label(RichText::new(text.into()).size(15.0).strong());
    });
}

/// Small rounded label, e.g. "Threat" / "Suspicious".
pub fn pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.linear_multiply(0.16))
        .corner_radius(8.0)
        .inner_margin(egui::Margin::symmetric(7, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).small().color(color));
        });
}

pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let p = pal(ui);
    egui::Frame::new()
        .fill(p.card)
        .stroke(egui::Stroke::new(1.0, p.border))
        .corner_radius(8.0)
        .inner_margin(14.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

pub fn primary(ui: &mut egui::Ui, text: &str) -> egui::Response {
    let accent = pal(ui).accent;
    ui.add(egui::Button::new(RichText::new(text).color(Color32::WHITE)).fill(accent))
}

pub fn danger_button(ui: &mut egui::Ui, enabled: bool, text: &str) -> egui::Response {
    let d = pal(ui).danger;
    ui.add_enabled(enabled, egui::Button::new(RichText::new(text).color(Color32::WHITE)).fill(d))
}

pub fn heading(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).size(20.0).strong());
}

pub fn section(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).size(15.0).strong());
}

pub fn weak(ui: &mut egui::Ui, text: impl Into<String>) {
    let c = pal(ui).weak;
    ui.label(RichText::new(text.into()).color(c));
}

/// Thin bar for password strength / code countdowns.
pub fn meter(ui: &mut egui::Ui, frac: f32, color: Color32, width: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 4.0), egui::Sense::hover());
    let track = if ui.visuals().dark_mode { Color32::from_rgb(60, 61, 66) } else { Color32::from_rgb(225, 225, 230) };
    ui.painter().rect_filled(rect, 2.0, track);
    let mut fill = rect;
    fill.set_width(rect.width() * frac.clamp(0.0, 1.0));
    ui.painter().rect_filled(fill, 2.0, color);
}

pub fn pick_file(title: &str) -> Option<std::path::PathBuf> {
    rfd::FileDialog::new().set_title(title).pick_file()
}

pub fn pick_folder(title: &str) -> Option<std::path::PathBuf> {
    rfd::FileDialog::new().set_title(title).pick_folder()
}

/// Several folders at once (where the system dialog allows it).
pub fn pick_folders(title: &str) -> Vec<std::path::PathBuf> {
    rfd::FileDialog::new().set_title(title).pick_folders().unwrap_or_default()
}

pub fn pick_files(title: &str) -> Vec<std::path::PathBuf> {
    rfd::FileDialog::new().set_title(title).pick_files().unwrap_or_default()
}

/// A file dropped onto the window (egui 0.38 represents these as a trait object).
pub type Dropped = std::sync::Arc<dyn egui::DroppedFile + Send + Sync>;

pub fn dropped_path(f: &Dropped) -> Option<std::path::PathBuf> {
    let p = f.path();
    (!p.as_os_str().is_empty()).then(|| p.to_path_buf())
}

/// "just now", "5 min ago", "3 h ago", "2 days ago".
pub fn ago(unix: u64) -> String {
    let d = bloodstone_core::totp::now().saturating_sub(unix);
    match d {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", d / 60),
        3600..=86399 => format!("{} h ago", d / 3600),
        _ => format!("{} days ago", d / 86400),
    }
}

/// "/very/long/…/path/file.txt": keeps the start and the end, which say where and what.
pub fn middle_ellipsis(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max || max < 9 { return s.to_string(); }
    let head = (max - 1) / 3;
    let tail = max - 1 - head;
    let start: String = s.chars().take(head).collect();
    let end: String = s.chars().skip(n - tail).collect();
    format!("{start}…{end}")
}
