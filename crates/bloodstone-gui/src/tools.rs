//! Utilities page: password generator, password strength checker, file hash checker, secure delete.
use crate::widgets::*;
use bloodstone_core::utils::{self, FileHashes, PasswordOptions, Strength};
use eframe::egui::{self, Color32, RichText};
use std::path::PathBuf;
use std::sync::mpsc;

pub struct ToolsPage {
    opts: PasswordOptions,
    generated: String,
    check: String,
    show_check: bool,
    hash_path: String,
    hash_expected: String,
    hash: Option<Result<FileHashes, String>>,
    hash_rx: Option<mpsc::Receiver<Result<FileHashes, String>>>,
    shred_path: String,
    shred_passes: u32,
    shred_ok: bool,
    msg: String,
    err: String,
}

impl Default for ToolsPage {
    fn default() -> Self {
        let opts = PasswordOptions::default();
        ToolsPage {
            generated: utils::generate_password(&opts).unwrap_or_default(),
            opts, check: String::new(), show_check: false, hash_path: String::new(), hash_expected: String::new(),
            hash: None, hash_rx: None, shred_path: String::new(), shred_passes: 3, shred_ok: false, msg: String::new(), err: String::new(),
        }
    }
}

fn strength_color(p: &Palette, s: Strength) -> Color32 {
    match s {
        Strength::VeryWeak | Strength::Weak => p.danger,
        Strength::Fair => p.warn,
        _ => p.ok,
    }
}

fn strength_row(ui: &mut egui::Ui, pw: &str) {
    let (bits, s) = utils::password_strength(pw);
    let p = pal(ui);
    let c = strength_color(&p, s);
    ui.horizontal(|ui| {
        meter(ui, (s as usize + 1) as f32 / 5.0, c, 180.0);
        ui.label(RichText::new(s.label()).color(c));
        ui.label(RichText::new(format!("about {bits:.0} bits")).color(p.weak));
    });
}

impl ToolsPage {
    /// A file dropped on the window while this page is open goes to the hash checker.
    pub fn handle_drop(&mut self, files: &[Dropped]) {
        if let Some(p) = files.iter().find_map(dropped_path) {
            self.hash_path = p.display().to_string();
            self.start_hash();
        }
    }

    fn start_hash(&mut self) {
        let p = PathBuf::from(self.hash_path.trim());
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(utils::hash_file(&p).map_err(|e| e.to_string()));
        });
        self.hash = None;
        self.hash_rx = Some(rx);
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        if let Some(rx) = &self.hash_rx {
            if let Ok(r) = rx.try_recv() {
                self.hash = Some(r);
                self.hash_rx = None;
            } else {
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
            }
        }
        heading(ui, "Utilities");
        if !self.err.is_empty() {
            let d = pal(ui).danger;
            ui.label(RichText::new(&self.err).color(d));
        } else if !self.msg.is_empty() {
            let o = pal(ui).ok;
            ui.label(RichText::new(&self.msg).color(o));
        }
        ui.add_space(6.0);
        egui::ScrollArea::vertical().id_salt("tools").show(ui, |ui| {
            self.password_gen(ui);
            ui.add_space(10.0);
            self.strength_check(ui);
            ui.add_space(10.0);
            self.hasher(ui);
            ui.add_space(10.0);
            self.shredder(ui);
        });
    }

    fn password_gen(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            section(ui, "Password generator");
            ui.add_space(4.0);
            let mut changed = false;
            ui.horizontal(|ui| {
                ui.label("Length");
                changed |= ui.add(egui::Slider::new(&mut self.opts.length, 8..=128)).changed();
            });
            ui.horizontal(|ui| {
                changed |= ui.checkbox(&mut self.opts.lower, "a–z").changed();
                changed |= ui.checkbox(&mut self.opts.upper, "A–Z").changed();
                changed |= ui.checkbox(&mut self.opts.digits, "0–9").changed();
                changed |= ui.checkbox(&mut self.opts.symbols, "!@#").changed();
                changed |= ui.checkbox(&mut self.opts.avoid_ambiguous, "Avoid look-alikes (0/O, 1/l)").changed();
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.generated).font(egui::TextStyle::Monospace).desired_width(ui.available_width() - 170.0));
                if primary(ui, "Generate").clicked() {
                    changed = true;
                }
                if ui.button("Copy").clicked() {
                    ui.ctx().copy_text(self.generated.clone());
                    self.msg = "Password copied.".into();
                    self.err.clear();
                }
            });
            if changed {
                match utils::generate_password(&self.opts) {
                    Ok(p) => self.generated = p,
                    Err(e) => self.generated = e,
                }
            }
            strength_row(ui, &self.generated);
        });
    }

    fn strength_check(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            section(ui, "Password strength");
            weak(ui, "Checked on this device. Nothing is sent anywhere.");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.check).password(!self.show_check).hint_text("Type a password").desired_width(320.0));
                ui.checkbox(&mut self.show_check, "Show");
            });
            if !self.check.is_empty() {
                strength_row(ui, &self.check);
            }
        });
    }

    fn hasher(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            section(ui, "File checksums");
            weak(ui, "Compare a download with the checksum published by its website. You can also drop a file here.");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.hash_path).hint_text("File path").desired_width(ui.available_width() - 190.0));
                if ui.button("Browse…").clicked() {
                    if let Some(p) = pick_file("Choose a file to hash") {
                        self.hash_path = p.display().to_string();
                        self.start_hash();
                    }
                }
                if primary(ui, "Compute").clicked() && !self.hash_path.trim().is_empty() {
                    self.start_hash();
                }
            });
            ui.add(egui::TextEdit::singleline(&mut self.hash_expected).hint_text("Expected hash (optional, any algorithm)").desired_width(f32::INFINITY));
            if self.hash_rx.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Hashing…");
                });
            }
            let mut copy = None;
            match &self.hash {
                Some(Ok(h)) => {
                    if !self.hash_expected.trim().is_empty() {
                        match h.matches(&self.hash_expected) {
                            Some(alg) => { let o = pal(ui).ok; ui.label(RichText::new(format!("Checksum matches ({alg}).")).color(o)) }
                            None => { let d = pal(ui).danger; ui.label(RichText::new("Checksum doesn't match. The file may be incomplete or modified.").color(d)) }
                        };
                    }
                    weak(ui, format!("{} bytes", h.size));
                    for (n, v) in [("MD5", &h.md5), ("SHA-1", &h.sha1), ("SHA-256", &h.sha256), ("SHA-512", &h.sha512)] {
                        ui.horizontal(|ui| {
                            ui.add_sized([64.0, 18.0], egui::Label::new(RichText::new(n).strong()));
                            if ui.small_button("Copy").clicked() {
                                copy = Some(v.clone());
                            }
                            ui.add(egui::Label::new(RichText::new(v.as_str()).monospace().small()).wrap());
                        });
                    }
                }
                Some(Err(e)) => {
                    let d = pal(ui).danger;
                    ui.label(RichText::new(e).color(d));
                }
                None => {}
            }
            if let Some(v) = copy {
                ui.ctx().copy_text(v);
                self.msg = "Hash copied.".into();
            }
        });
    }

    fn shredder(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            section(ui, "Secure delete");
            weak(ui, "Overwrites a file with random data, then deletes it. On SSDs and copy-on-write file systems, old copies may survive; full-disk encryption is the reliable protection there.");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.shred_path).hint_text("File path").desired_width(ui.available_width() - 90.0));
                if ui.button("Browse…").clicked() {
                    if let Some(p) = pick_file("Choose a file to shred") {
                        self.shred_path = p.display().to_string();
                        self.shred_ok = false;
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.add(egui::DragValue::new(&mut self.shred_passes).range(1..=7).prefix("Passes: "));
                ui.checkbox(&mut self.shred_ok, "I understand this file can't be recovered");
            });
            let enabled = self.shred_ok && !self.shred_path.trim().is_empty();
            if danger_button(ui, enabled, "Delete securely").clicked() {
                let p = PathBuf::from(self.shred_path.trim());
                match utils::shred_file(&p, self.shred_passes) {
                    Ok(()) => {
                        self.msg = format!("Deleted {} securely.", p.display());
                        self.err.clear();
                        self.shred_path.clear();
                    }
                    Err(e) => self.err = format!("Couldn't delete {}: {e}", p.display()),
                }
                self.shred_ok = false;
            }
        });
    }
}
