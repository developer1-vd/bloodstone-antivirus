//! Authenticator page: encrypted vault of TOTP accounts; add by key, otpauth link, or QR image
//! (file picker, drag & drop, or clipboard paste).
use crate::widgets::*;
use bloodstone_core::{qr, totp, totp::Account, vault, vault::Vault};
use eframe::egui::{self, RichText};
use std::time::{Duration, Instant};

const AUTO_LOCK: Duration = Duration::from_secs(5 * 60);

#[derive(PartialEq)]
enum AddMode {
    Qr,
    Key,
}

pub struct AuthPage {
    vault: Option<Vault>,
    pass: String,
    pass2: String,
    error: String,
    info: String,
    adding: bool,
    mode: AddMode,
    issuer: String,
    name: String,
    secret: String,
    algorithm: totp::Algorithm,
    digits: u32,
    period: u64,
    search: String,
    confirm_delete: Option<usize>,
    last_activity: Instant,
}

impl Default for AuthPage {
    fn default() -> Self {
        AuthPage {
            vault: None, pass: String::new(), pass2: String::new(), error: String::new(), info: String::new(),
            adding: false, mode: AddMode::Qr, issuer: String::new(), name: String::new(), secret: String::new(),
            algorithm: totp::Algorithm::SHA1, digits: 6, period: 30, search: String::new(), confirm_delete: None,
            last_activity: Instant::now(),
        }
    }
}

fn group(code: &str) -> String {
    let mid = code.len() / 2;
    format!("{} {}", &code[..mid], &code[mid..])
}

impl AuthPage {
    pub fn lock(&mut self) {
        self.vault = None;
        self.pass.clear();
        self.pass2.clear();
        self.adding = false;
        self.info = "Locked.".into();
    }

    /// Called every frame (even on other pages) to enforce auto-lock after inactivity.
    pub fn tick(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving()) {
            self.last_activity = Instant::now();
        }
        if self.vault.is_some() {
            if self.last_activity.elapsed() > AUTO_LOCK {
                self.lock();
                self.info = "Locked after 5 minutes of inactivity.".into();
            } else {
                ctx.request_repaint_after(Duration::from_secs(1));
            }
        }
    }

    /// Image dropped on the window while this page is open.
    pub fn handle_drop(&mut self, files: &[Dropped]) {
        if self.vault.is_none() {
            self.error = "Unlock the authenticator first, then drop the QR image again.".into();
            return;
        }
        for f in files {
            let res = match dropped_path(f) { Some(p) => qr::decode_file(&p), None => f.bytes().and_then(|b| qr::decode_bytes(&b)) };
            self.import_qr_result(res);
        }
    }

    fn import_qr_result(&mut self, res: Result<Vec<String>, String>) {
        match res {
            Ok(texts) => {
                for t in texts {
                    self.add_text(&t);
                }
            }
            Err(e) => {
                self.error = e;
                self.info.clear();
            }
        }
    }

    fn add_text(&mut self, text: &str) {
        let parsed = if text.trim_start().starts_with("otpauth") {
            totp::parse_otpauth(text)
        } else {
            Err("this QR code is not a 2FA setup code (expected an otpauth:// link)".into())
        };
        self.add_account(parsed);
    }

    fn add_account(&mut self, a: Result<Account, String>) {
        let Some(v) = &mut self.vault else { return };
        match a.and_then(|a| {
            let label = a.label();
            v.add(a).map(|_| label)
        }) {
            Ok(label) => {
                self.info = format!("Added {label}.");
                self.error.clear();
                self.adding = false;
                self.secret.clear();
                self.issuer.clear();
                self.name.clear();
            }
            Err(e) => {
                self.error = e;
                self.info.clear();
            }
        }
    }

    fn paste(&mut self) {
        let mut cb = match arboard::Clipboard::new() {
            Ok(c) => c,
            Err(e) => {
                self.error = format!("Clipboard unavailable: {e}");
                return;
            }
        };
        if let Ok(img) = cb.get_image() {
            let res = qr::decode_rgba(img.width as u32, img.height as u32, img.bytes.into_owned());
            self.import_qr_result(res);
        } else if let Ok(text) = cb.get_text() {
            if text.trim_start().starts_with("otpauth") {
                self.add_text(&text);
            } else {
                self.mode = AddMode::Key;
                self.secret = text.trim().to_string();
                self.info = "Pasted into the setup key field. Add a name, then choose Add.".into();
            }
        } else {
            self.error = "The clipboard is empty. Copy a QR code screenshot first.".into();
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            heading(ui, "Authenticator");
            if self.vault.is_some() {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Lock").clicked() {
                        self.lock();
                    }
                    if ui.button(if self.adding { "Cancel" } else { "Add account" }).clicked() {
                        self.adding = !self.adding;
                        self.error.clear();
                    }
                });
            }
        });
        weak(ui, "Two-factor sign-in codes, stored encrypted on this device.");
        ui.add_space(8.0);
        if !self.error.is_empty() {
            let d = pal(ui).danger;
            ui.label(RichText::new(&self.error).color(d));
        }
        if !self.info.is_empty() {
            let o = pal(ui).ok;
            ui.label(RichText::new(&self.info).color(o));
        }
        ui.add_space(4.0);
        if self.vault.is_none() {
            self.unlock_ui(ui);
            return;
        }
        if self.adding {
            self.add_ui(ui);
            ui.add_space(10.0);
        }
        self.list_ui(ui);
    }

    fn unlock_ui(&mut self, ui: &mut egui::Ui) {
        let path = vault::default_path();
        let exists = Vault::exists(&path);
        card(ui, |ui| {
            ui.set_max_width(420.0);
            section(ui, if exists { "Unlock authenticator" } else { "Set up authenticator" });
            if !exists {
                weak(ui, "Choose a passphrase of at least 8 characters. It encrypts your codes and can't be recovered if you forget it.");
            }
            ui.add_space(6.0);
            let r1 = ui.add(egui::TextEdit::singleline(&mut self.pass).password(true).hint_text("Passphrase").desired_width(300.0));
            let mut submit = r1.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if !exists {
                let r2 = ui.add(egui::TextEdit::singleline(&mut self.pass2).password(true).hint_text("Repeat passphrase").desired_width(300.0));
                submit = r2.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let (_, s) = bloodstone_core::utils::password_strength(&self.pass);
                weak(ui, format!("Strength: {}", s.label()));
            }
            ui.add_space(6.0);
            if primary(ui, if exists { "Unlock" } else { "Create" }).clicked() || submit {
                let res = if exists {
                    Vault::unlock(&path, &self.pass)
                } else if self.pass != self.pass2 {
                    Err("passphrases do not match".into())
                } else {
                    Vault::create(&path, &self.pass)
                };
                match res {
                    Ok(v) => {
                        self.vault = Some(v);
                        self.error.clear();
                        self.info.clear();
                        self.last_activity = Instant::now();
                    }
                    Err(e) => self.error = e,
                }
                self.pass.clear();
                self.pass2.clear();
            }
        });
    }

    fn add_ui(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.mode, AddMode::Qr, "From a QR code");
                ui.selectable_value(&mut self.mode, AddMode::Key, "Enter a setup key");
            });
            ui.separator();
            match self.mode {
                AddMode::Qr => {
                    ui.label("Use the QR code a website shows when you turn on two-factor authentication.");
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if primary(ui, "Open image…").clicked() {
                            if let Some(p) = rfd::FileDialog::new().add_filter("Images", &["png", "jpg", "jpeg", "gif", "bmp", "webp"]).pick_file() {
                                self.import_qr_result(qr::decode_file(&p));
                            }
                        }
                        if ui.button("Paste from clipboard").clicked() {
                            self.paste();
                        }
                    });
                    weak(ui, "You can also drop a screenshot of the QR code onto this window.");
                }
                AddMode::Key => {
                    egui::Grid::new("addkey").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                        ui.label("Service");
                        ui.add(egui::TextEdit::singleline(&mut self.issuer).hint_text("e.g. GitHub"));
                        ui.end_row();
                        ui.label("Account");
                        ui.add(egui::TextEdit::singleline(&mut self.name).hint_text("e.g. you@example.com"));
                        ui.end_row();
                        ui.label("Setup key");
                        ui.add(egui::TextEdit::singleline(&mut self.secret).hint_text("Base32 key or otpauth:// link").desired_width(320.0));
                        ui.end_row();
                    });
                    egui::CollapsingHeader::new("Advanced").show(ui, |ui| {
                        ui.horizontal(|ui| {
                            egui::ComboBox::from_label("Algorithm").selected_text(format!("{:?}", self.algorithm)).show_ui(ui, |ui| {
                                for a in totp::Algorithm::ALL {
                                    ui.selectable_value(&mut self.algorithm, a, format!("{a:?}"));
                                }
                            });
                            ui.add(egui::DragValue::new(&mut self.digits).range(6..=10).prefix("digits "));
                            ui.add(egui::DragValue::new(&mut self.period).range(10..=300).prefix("period ").suffix(" s"));
                        });
                    });
                    if primary(ui, "Add").clicked() {
                        let acct = totp::parse_input(&self.issuer, &self.name, &self.secret).map(|mut a| {
                            if !self.secret.trim_start().starts_with("otpauth") {
                                a.algorithm = self.algorithm;
                                a.digits = self.digits;
                                a.period = self.period;
                            }
                            a
                        });
                        let acct = acct.and_then(|a| if a.issuer.is_empty() && a.name.is_empty() { Err("give the account a name".into()) } else { Ok(a) });
                        self.add_account(acct);
                    }
                }
            }
        });
    }

    fn list_ui(&mut self, ui: &mut egui::Ui) {
        let v = self.vault.as_ref().unwrap();
        if v.accounts.is_empty() {
            if !self.adding {
                ui.add_space(30.0);
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("No accounts yet").size(16.0).strong());
                    weak(ui, "Choose Add account, then use the QR code from a website's two-factor setup.");
                });
            }
            return;
        }
        ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Search").desired_width(260.0));
        ui.add_space(6.0);
        let q = self.search.to_lowercase();
        let mut delete = None;
        let mut copied = None;
        egui::ScrollArea::vertical().id_salt("accounts").show(ui, |ui| {
            for (i, a) in v.accounts.iter().enumerate().filter(|(_, a)| q.is_empty() || a.label().to_lowercase().contains(&q)) {
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            let title = if a.issuer.is_empty() { a.name.clone() } else if a.name.is_empty() { a.issuer.clone() } else { format!("{}  ·  {}", a.issuer, a.name) };
                            let w = pal(ui).weak;
                            ui.label(RichText::new(title).color(w));
                            ui.horizontal(|ui| {
                                let strong = ui.visuals().strong_text_color();
                                let code = ui.add(egui::Label::new(RichText::new(group(&a.code())).monospace().size(26.0).color(strong)).sense(egui::Sense::click()));
                                if code.on_hover_text("Click to copy").clicked() {
                                    copied = Some((a.code(), a.label()));
                                }
                                ui.add_space(10.0);
                                let rem = a.remaining();
                                let p = pal(ui);
                                let col = if rem <= 5 { p.warn } else { p.weak };
                                ui.vertical(|ui| {
                                    ui.add_space(8.0);
                                    ui.label(RichText::new(format!("{rem}s")).color(col));
                                    meter(ui, rem as f32 / a.period as f32, col, 44.0);
                                });
                            });
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if self.confirm_delete == Some(i) {
                                if danger_button(ui, true, "Remove").clicked() {
                                    delete = Some(i);
                                }
                                if ui.button("Cancel").clicked() {
                                    self.confirm_delete = None;
                                }
                            } else if ui.button("Remove").clicked() {
                                self.confirm_delete = Some(i);
                            }
                            if ui.button("Copy").clicked() {
                                copied = Some((a.code(), a.label()));
                            }
                        });
                    });
                });
                ui.add_space(6.0);
            }
        });
        if let Some((code, label)) = copied {
            ui.ctx().copy_text(code);
            self.info = format!("Copied code for {label}.");
        }
        if let Some(i) = delete {
            self.confirm_delete = None;
            match self.vault.as_mut().unwrap().remove(i) {
                Ok(a) => self.info = format!("Removed {}.", a.label()),
                Err(e) => self.error = e,
            }
        }
    }
}
