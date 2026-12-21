//! BloodStone's own title bar, drawn in the app's colours instead of the system frame.
//!
//! - Windows and Linux: the system frame is turned off. The bar has the logo, the name, a quiet status
//!   in the middle, and minimise / maximise / close buttons. Drag it to move the window,
//!   double-click it to maximise, and drag any window edge to resize.
//! - macOS: the native traffic-light buttons stay (people expect them there). The content extends
//!   under a transparent title bar and the same bar is drawn around them.
//!
//! Set `BLOODSTONE_SYSTEM_TITLEBAR=1` to use the system's title bar instead (for example with a
//! tiling window manager that draws its own).
use eframe::egui::{self, Color32, CursorIcon, ResizeDirection, RichText, Sense, Stroke, ViewportCommand};

use crate::widgets::{logo, pal};

pub const HEIGHT: f32 = 38.0;
const BUTTON_W: f32 = 46.0;
/// How close to the window edge a press starts a resize.
const EDGE: f32 = 5.0;
/// Room for the macOS traffic lights.
const MAC_INSET: f32 = 76.0;

/// Whether BloodStone draws its own title bar (on macOS: around the native buttons).
pub fn enabled() -> bool {
    std::env::var_os("BLOODSTONE_SYSTEM_TITLEBAR").is_none_or(|v| v.is_empty() || v == "0")
}

pub fn viewport(builder: egui::ViewportBuilder) -> egui::ViewportBuilder {
    if !enabled() {
        return builder;
    }
    if cfg!(target_os = "macos") {
        builder.with_fullsize_content_view(true).with_titlebar_shown(false).with_title_shown(false)
    } else {
        builder.with_decorations(false)
    }
}

fn maximized(ctx: &egui::Context) -> bool {
    ctx.input(|i| i.viewport().maximized.unwrap_or(false))
}

/// The title bar panel. `status` is shown dimmed in the middle (for example "Scanning…").
pub fn show(ui: &mut egui::Ui, fill: Color32, status: Option<&str>) {
    if !enabled() {
        return;
    }
    let ctx = ui.ctx().clone();
    egui::Panel::top("titlebar").exact_size(HEIGHT).resizable(false).frame(egui::Frame::new().fill(fill)).show(ui, |ui| {
        let rect = ui.max_rect();
        let p = pal(ui);
        // The whole bar moves the window; buttons drawn on top take their own clicks.
        let bar = ui.interact(rect, egui::Id::unique("bloodstone-titlebar-drag"), Sense::click_and_drag());
        if bar.drag_started_by(egui::PointerButton::Primary) {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
        if bar.double_clicked() && !cfg!(target_os = "macos") {
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!maximized(&ctx)));
        }
        ui.painter().hline(rect.x_range(), rect.bottom() - 0.5, ui.visuals().widgets.noninteractive.bg_stroke);

        let mut content = ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(egui::Layout::left_to_right(egui::Align::Center)));
        content.add_space(if cfg!(target_os = "macos") { MAC_INSET } else { 14.0 });
        logo(&mut content, 18.0);
        content.add_space(2.0);
        content.label(RichText::new("BloodStone").size(14.5).strong());
        if let Some(s) = status {
            content.add_space(12.0);
            content.label(RichText::new(s).size(12.5).color(p.weak));
        }
        if !cfg!(target_os = "macos") {
            buttons(&mut content, &ctx);
        }
    });
}

fn buttons(ui: &mut egui::Ui, ctx: &egui::Context) {
    let text = ui.visuals().text_color();
    let max = maximized(ctx);
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        let close_red = Color32::from_rgb(196, 43, 28);
        for kind in [Kind::Close, if max { Kind::Restore } else { Kind::Maximize }, Kind::Minimize] {
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(BUTTON_W, HEIGHT), Sense::click());
            let hover = resp.hovered();
            let bg = match (kind, hover) {
                (Kind::Close, true) => close_red,
                (_, true) => text.gamma_multiply(0.12),
                _ => Color32::TRANSPARENT,
            };
            ui.painter().rect_filled(rect, 0.0, bg);
            let fg = if hover && kind == Kind::Close { Color32::WHITE } else { text };
            let s = Stroke::new(1.0, fg);
            let c = rect.center();
            let painter = ui.painter();
            match kind {
                Kind::Minimize => { painter.hline((c.x - 5.0)..=(c.x + 5.0), c.y, s); }
                Kind::Maximize => { painter.rect_stroke(egui::Rect::from_center_size(c, egui::vec2(10.0, 10.0)), 1.0, s, egui::StrokeKind::Inside); }
                Kind::Restore => {
                    painter.rect_stroke(egui::Rect::from_center_size(c + egui::vec2(-1.5, 1.5), egui::vec2(8.0, 8.0)), 1.0, s, egui::StrokeKind::Inside);
                    painter.line(vec![c + egui::vec2(-2.0, -3.5), c + egui::vec2(4.0, -3.5), c + egui::vec2(4.0, 2.5)], s);
                }
                Kind::Close => {
                    painter.line_segment([c + egui::vec2(-5.0, -5.0), c + egui::vec2(5.0, 5.0)], s);
                    painter.line_segment([c + egui::vec2(5.0, -5.0), c + egui::vec2(-5.0, 5.0)], s);
                }
            }
            let resp = resp.on_hover_text(match kind { Kind::Minimize => "Minimise", Kind::Maximize => "Maximise", Kind::Restore => "Restore", Kind::Close => "Close" });
            if resp.clicked() {
                ctx.send_viewport_cmd(match kind {
                    Kind::Minimize => ViewportCommand::Minimized(true),
                    Kind::Maximize => ViewportCommand::Maximized(true),
                    Kind::Restore => ViewportCommand::Maximized(false),
                    Kind::Close => ViewportCommand::Close,
                });
            }
        }
    });
}

#[derive(Clone, Copy, PartialEq)]
enum Kind { Minimize, Maximize, Restore, Close }

/// Without the system frame there are no system resize borders: resize from the window edges here,
/// and draw a thin outline so the window stands apart from what's behind it. Call once per frame.
pub fn frame(ui: &egui::Ui) {
    let ctx = ui.ctx();
    if !enabled() || cfg!(target_os = "macos") || maximized(ctx) {
        return;
    }
    let rect = ctx.content_rect();
    let line = if ui.visuals().dark_mode { Color32::from_gray(60) } else { Color32::from_gray(185) };
    ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("bloodstone-window-outline")))
        .rect_stroke(rect, 0.0, Stroke::new(1.0, line), egui::StrokeKind::Inside);

    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else { return };
    let (l, r) = (pos.x - rect.left() < EDGE, rect.right() - pos.x < EDGE);
    let (t, b) = (pos.y - rect.top() < EDGE, rect.bottom() - pos.y < EDGE);
    let dir = match (l, r, t, b) {
        (true, _, true, _) => ResizeDirection::NorthWest,
        (_, true, true, _) => ResizeDirection::NorthEast,
        (true, _, _, true) => ResizeDirection::SouthWest,
        (_, true, _, true) => ResizeDirection::SouthEast,
        (true, ..) => ResizeDirection::West,
        (_, true, ..) => ResizeDirection::East,
        (_, _, true, _) => ResizeDirection::North,
        (.., true) => ResizeDirection::South,
        _ => return,
    };
    ctx.set_cursor_icon(match dir {
        ResizeDirection::North | ResizeDirection::South => CursorIcon::ResizeVertical,
        ResizeDirection::East | ResizeDirection::West => CursorIcon::ResizeHorizontal,
        ResizeDirection::NorthWest | ResizeDirection::SouthEast => CursorIcon::ResizeNwSe,
        ResizeDirection::NorthEast | ResizeDirection::SouthWest => CursorIcon::ResizeNeSw,
    });
    if ctx.input(|i| i.pointer.primary_pressed()) {
        ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
    }
}

/// The window icon (the same picture as the Windows program icon and the Android launcher icon).
pub fn icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).expect("bundled icon is a valid PNG")
}
