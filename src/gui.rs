//! CYOPG doğal masaüstü (native client) arayüzü — `eframe` / `egui` + `rfd`.
//!
//! Modern, tarayıcısız ve konsol penceresiz yerel Windows istemcisi:
//! - Özel tasarlanmış çerçevesiz (frameless) üst navbar (sürükleme, küçült/büyüt/kapat)
//! - Sol yan menü (Genel Bakış, Pay Katmanları, Yeni Kasa, Kurtar & Doğrula, Zaman Simülasyonu)
//! - Doğal Windows dosya/klasör seçme ve kaydetme pencereleri (`rfd`)

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::Utc;
use eframe::egui::{
    self, Align, Color32, FontData, FontDefinitions, FontFamily, Frame, Layout, Margin, Pos2,
    Rect, RichText, Rounding, ScrollArea, Sense, Stroke, Vec2, ViewportCommand,
};

mod elements;

use elements::{draw_logo, draw_share_icon, load_logo_icon, load_logo_texture};

use crate::crypto::CipherKind;
use crate::storage::escrow::EscrowPolicy;
use crate::storage::timelock::TimelockPolicy;
use crate::storage::{format_duration, read_json, ShareKind};
use crate::vault::{
    checkin_escrow, decrypt_vault, encrypt_file, inspect_status, load_manifest, release_escrow,
    unlock_timelock, verify_vault, DecryptOptions, EncryptOptions, ShareVerifyState,
    VaultStatusReport, VaultVerifyReport, MANIFEST_FILE,
};

// Siyah, düşük kontrastlı yüzeyler üzerinde kontrollü kırmızı vurgu.
const BG: Color32 = Color32::from_rgb(7, 7, 9);
const SIDEBAR_BG: Color32 = Color32::from_rgb(10, 10, 13);
const NAVBAR_BG: Color32 = Color32::from_rgb(11, 11, 14);
const BG_ELEV: Color32 = Color32::from_rgb(15, 15, 19);
const CARD: Color32 = Color32::from_rgb(19, 19, 23);
const CARD_ALT: Color32 = Color32::from_rgb(26, 26, 31);
const BORDER: Color32 = Color32::from_rgb(43, 43, 50);
const BORDER_BRIGHT: Color32 = Color32::from_rgb(67, 62, 69);
const TEXT: Color32 = Color32::from_rgb(245, 245, 247);
const MUTED: Color32 = Color32::from_rgb(166, 166, 173);
const DIM: Color32 = Color32::from_rgb(119, 119, 127);

const ACCENT: Color32 = Color32::from_rgb(225, 29, 72);
const ACCENT_HOVER: Color32 = Color32::from_rgb(244, 63, 94);
const ACCENT_BG: Color32 = Color32::from_rgb(54, 11, 22);
const ACCENT_LIGHT: Color32 = Color32::from_rgb(255, 145, 164);

const OK: Color32 = Color32::from_rgb(75, 170, 135);
const OK_TEXT: Color32 = Color32::from_rgb(153, 218, 190);
const OK_BG: Color32 = Color32::from_rgb(15, 34, 28);

const WARN: Color32 = Color32::from_rgb(206, 155, 72);
const WARN_TEXT: Color32 = Color32::from_rgb(235, 199, 128);
const WARN_BG: Color32 = Color32::from_rgb(39, 30, 18);

const ERR: Color32 = ACCENT_HOVER;
const ERR_TEXT: Color32 = Color32::from_rgb(255, 174, 188);
const ERR_BG: Color32 = ACCENT_BG;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Overview,
    Shares,
    Encrypt,
    Recover,
    Simulator,
}

#[derive(Clone)]
struct DiscoveredVault {
    name: String,
    path: PathBuf,
    filename: String,
    threshold: u8,
    total_shares: u8,
}

#[derive(Clone)]
struct InspectFileEntry {
    name: String,
    path: String,
    content: String,
}

struct InspectModal {
    title: String,
    files: Vec<InspectFileEntry>,
}

struct Toast {
    text: String,
    is_error: bool,
    created_at: Instant,
}

struct EncryptForm {
    input_file: Option<PathBuf>,
    vault_name: String,
    parent_dir: PathBuf,
    cipher: CipherKind,
    selected_share_types: [bool; 5],
    threshold: u8,
    timelock_secs: i64,
    escrow_timeout_secs: i64,
    beneficiary: String,
    usb_dir: String,
}

impl EncryptForm {
    fn selected_share_kinds(&self) -> Vec<ShareKind> {
        let kinds = [
            ShareKind::Device,
            ShareKind::Usb,
            ShareKind::Cloud,
            ShareKind::Timelock,
            ShareKind::Escrow,
        ];
        self.selected_share_types
            .iter()
            .zip(kinds)
            .filter_map(|(&selected, kind)| selected.then_some(kind))
            .collect()
    }
}

pub struct CyopgApp {
    logo_texture: egui::TextureHandle,
    active_tab: NavTab,
    base_dir: PathBuf,
    vaults: Vec<DiscoveredVault>,
    selected_vault: Option<PathBuf>,
    status_report: Option<VaultStatusReport>,
    timelock_policy: Option<TimelockPolicy>,
    escrow_policy: Option<EscrowPolicy>,
    verify_report: Option<VaultVerifyReport>,
    inspect_modal: Option<InspectModal>,
    sim_offset_secs: i64,
    toast: Option<Toast>,
    encrypt_form: EncryptForm,
}

/// Doğal masaüstü istemcisini özel çerçevesiz navbar ile başlatır.
pub fn launch_desktop_client() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("CYOPG — Kasa Yöneticisi")
            .with_icon(load_logo_icon())
            .with_decorations(false)
            .with_inner_size([1240.0, 800.0])
            .with_min_inner_size([920.0, 620.0]),
        ..Default::default()
    };

    eframe::run_native(
        "CYOPG",
        options,
        Box::new(|cc| Ok(Box::new(CyopgApp::new(cc)))),
    )
}

impl CyopgApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_theme(&cc.egui_ctx);
        setup_turkish_font(&cc.egui_ctx);
        let logo_texture = load_logo_texture(&cc.egui_ctx);

        let base_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let mut app = Self {
            logo_texture,
            active_tab: NavTab::Overview,
            base_dir: base_dir.clone(),
            vaults: Vec::new(),
            selected_vault: None,
            status_report: None,
            timelock_policy: None,
            escrow_policy: None,
            verify_report: None,
            inspect_modal: None,
            sim_offset_secs: 0,
            toast: None,
            encrypt_form: EncryptForm {
                input_file: None,
                vault_name: String::new(),
                parent_dir: base_dir,
                cipher: CipherKind::XChaCha20Poly1305,
                selected_share_types: [true; 5],
                threshold: 3,
                timelock_secs: 3600,
                escrow_timeout_secs: 86_400,
                beneficiary: "aile@example.com".into(),
                usb_dir: String::new(),
            },
        };
        app.discover_and_refresh(None);
        app
    }

    fn effective_now(&self) -> i64 {
        Utc::now().timestamp() + self.sim_offset_secs
    }

    fn notify_ok(&mut self, msg: impl Into<String>) {
        self.toast = Some(Toast {
            text: msg.into(),
            is_error: false,
            created_at: Instant::now(),
        });
    }

    fn notify_err(&mut self, msg: impl Into<String>) {
        self.toast = Some(Toast {
            text: msg.into(),
            is_error: true,
            created_at: Instant::now(),
        });
    }

    fn discover_and_refresh(&mut self, prefer: Option<PathBuf>) {
        let mut list = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.base_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() && p.join(MANIFEST_FILE).exists() {
                    if let Ok(m) = load_manifest(&p) {
                        list.push(DiscoveredVault {
                            name: entry.file_name().to_string_lossy().to_string(),
                            path: p,
                            filename: m.original_filename,
                            threshold: m.threshold,
                            total_shares: m.total_shares,
                        });
                    }
                }
            }
        }
        if let Some(ref sel) = prefer {
            if !list.iter().any(|v| &v.path == sel) && sel.join(MANIFEST_FILE).exists() {
                if let Ok(m) = load_manifest(sel) {
                    let name = sel
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| "kasa".into());
                    list.push(DiscoveredVault {
                        name,
                        path: sel.clone(),
                        filename: m.original_filename,
                        threshold: m.threshold,
                        total_shares: m.total_shares,
                    });
                }
            }
        }
        list.sort_by(|a, b| a.name.cmp(&b.name));
        self.vaults = list;

        if let Some(p) = prefer {
            self.selected_vault = Some(p);
        } else if self.selected_vault.is_none()
            || !self
                .vaults
                .iter()
                .any(|v| Some(&v.path) == self.selected_vault.as_ref())
        {
            self.selected_vault = self.vaults.first().map(|v| v.path.clone());
        }
        self.reload_selected_status();
    }

    fn reload_selected_status(&mut self) {
        let Some(ref vault_dir) = self.selected_vault.clone() else {
            self.status_report = None;
            self.timelock_policy = None;
            self.escrow_policy = None;
            return;
        };
        let now = self.effective_now();
        match inspect_status(vault_dir, None, now) {
            Ok(report) => {
                self.timelock_policy = report
                    .manifest
                    .shares
                    .iter()
                    .find(|s| s.kind == ShareKind::Timelock)
                    .and_then(|s| read_json(&vault_dir.join(&s.dir).join("policy.json")).ok());
                self.escrow_policy = report
                    .manifest
                    .shares
                    .iter()
                    .find(|s| s.kind == ShareKind::Escrow)
                    .and_then(|s| read_json(&vault_dir.join(&s.dir).join("policy.json")).ok());
                self.status_report = Some(report);
            }
            Err(e) => {
                self.status_report = None;
                self.notify_err(e.to_string());
            }
        }
    }

    fn action_verify(&mut self) {
        let Some(ref vault_dir) = self.selected_vault.clone() else {
            return;
        };
        match verify_vault(vault_dir, None, self.effective_now()) {
            Ok(rep) => {
                let valid = rep.valid_count;
                let total = rep.total_shares;
                self.verify_report = Some(rep);
                self.notify_ok(format!("Doğrulama tamamlandı: {valid}/{total} pay geçerli."));
            }
            Err(e) => self.notify_err(e.to_string()),
        }
    }

    fn action_checkin(&mut self) {
        let Some(ref vault_dir) = self.selected_vault.clone() else {
            return;
        };
        match checkin_escrow(vault_dir, self.effective_now()) {
            Ok(policy) => {
                self.reload_selected_status();
                self.notify_ok(format!(
                    "Check-in kaydedildi! Yeni son tarih: {} UTC",
                    short_iso(&policy.due_at_iso)
                ));
            }
            Err(e) => self.notify_err(e.to_string()),
        }
    }

    fn action_unlock_timelock(&mut self) {
        let Some(ref vault_dir) = self.selected_vault.clone() else {
            return;
        };
        match unlock_timelock(vault_dir, self.effective_now()) {
            Ok(_) => {
                self.reload_selected_status();
                self.notify_ok("Timelock payının kilidi açıldı!");
            }
            Err(e) => self.notify_err(e.to_string()),
        }
    }

    fn action_release_escrow(&mut self) {
        let Some(ref vault_dir) = self.selected_vault.clone() else {
            return;
        };
        match release_escrow(vault_dir, self.effective_now()) {
            Ok(_) => {
                self.reload_selected_status();
                self.notify_ok("Dead-Man Escrow payı serbest bırakıldı!");
            }
            Err(e) => self.notify_err(e.to_string()),
        }
    }

    fn action_decrypt(&mut self) {
        let Some(ref vault_dir) = self.selected_vault.clone() else {
            return;
        };
        let default_name = self
            .status_report
            .as_ref()
            .map(|r| r.manifest.original_filename.clone())
            .unwrap_or_else(|| "cozulmus_dosya.bin".into());

        let Some(output_file) = rfd::FileDialog::new()
            .set_title("Çözülen dosyayı nereye kaydedelim?")
            .set_file_name(&default_name)
            .save_file()
        else {
            return;
        };

        match decrypt_vault(DecryptOptions {
            vault_dir: vault_dir.clone(),
            output_file: output_file.clone(),
            usb_dir: None,
            explicit_share_files: vec![],
            now: self.effective_now(),
        }) {
            Ok((header, used)) => {
                self.notify_ok(format!(
                    "Çözüldü: {} → {} (Share {:?})",
                    header.original_filename,
                    output_file.display(),
                    used
                ));
            }
            Err(e) => self.notify_err(e.to_string()),
        }
    }

    fn action_inspect_share(&mut self, index: u8) {
        let Some(ref vault_dir) = self.selected_vault.clone() else {
            return;
        };
        let Some(ref report) = self.status_report else {
            return;
        };
        let Some(entry) = report.manifest.shares.iter().find(|s| s.index == index) else {
            return;
        };
        let dir = vault_dir.join(&entry.dir);
        let mut files = Vec::new();
        if let Ok(rd) = fs::read_dir(&dir) {
            for item in rd.flatten() {
                let p = item.path();
                if p.is_file() {
                    let name = item.file_name().to_string_lossy().to_string();
                    let content =
                        fs::read_to_string(&p).unwrap_or_else(|_| "<ikili dosya>".into());
                    files.push(InspectFileEntry {
                        name,
                        path: p.display().to_string(),
                        content,
                    });
                }
            }
        }
        files.sort_by(|a, b| a.name.cmp(&b.name));
        self.inspect_modal = Some(InspectModal {
            title: format!("Share #{} — {}", entry.index, entry.label),
            files,
        });
    }

    fn action_open_vault_folder(&mut self) {
        if let Some(folder) = rfd::FileDialog::new()
            .set_title("Kasa klasörünü seç (vault.json içeren)")
            .set_directory(&self.base_dir)
            .pick_folder()
        {
            if folder.join(MANIFEST_FILE).exists() {
                self.verify_report = None;
                self.sim_offset_secs = 0;
                self.discover_and_refresh(Some(folder));
                self.active_tab = NavTab::Overview;
                self.notify_ok("Kasa açıldı.");
            } else {
                self.notify_err("Seçilen klasörde vault.json bulunamadı.");
            }
        }
    }

    fn action_submit_encrypt(&mut self) {
        let share_kinds = self.encrypt_form.selected_share_kinds();
        if share_kinds.len() < 2 {
            self.notify_err("Kasayı oluşturmak için en az iki pay türü seçin.");
            return;
        }
        if self.encrypt_form.threshold as usize > share_kinds.len() {
            self.notify_err("Kurtarma eşiği seçili pay sayısından büyük olamaz.");
            return;
        }
        let Some(ref input_file) = self.encrypt_form.input_file.clone() else {
            self.notify_err("Önce şifrelenecek dosyayı seçin.");
            return;
        };
        let name = self.encrypt_form.vault_name.trim().to_string();
        if name.is_empty() {
            self.notify_err("Kasa klasör adı boş olamaz.");
            return;
        }
        let vault_dir = self.encrypt_form.parent_dir.join(&name);
        let usb_dir = if share_kinds.contains(&ShareKind::Usb) {
            let trimmed = self.encrypt_form.usb_dir.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(trimmed))
            }
        } else {
            None
        };

        let opts = EncryptOptions {
            input_file: input_file.clone(),
            vault_dir: vault_dir.clone(),
            cipher: self.encrypt_form.cipher,
            threshold: self.encrypt_form.threshold,
            total_shares: share_kinds.len() as u8,
            share_kinds: Some(share_kinds),
            usb_dir,
            timelock_secs: self.encrypt_form.timelock_secs,
            escrow_timeout_secs: self.encrypt_form.escrow_timeout_secs,
            beneficiary: self.encrypt_form.beneficiary.trim().to_string(),
            now: Utc::now().timestamp(),
        };

        match encrypt_file(opts) {
            Ok(_) => {
                self.encrypt_form.input_file = None;
                self.encrypt_form.vault_name.clear();
                self.sim_offset_secs = 0;
                self.verify_report = None;
                self.discover_and_refresh(Some(vault_dir));
                self.active_tab = NavTab::Overview;
                self.notify_ok(format!("Yeni kasa oluşturuldu: {name}"));
            }
            Err(e) => self.notify_err(e.to_string()),
        }
    }

    // ------------------------------------------------------------------
    // Üst Özel Navbar (Windows 11 Tarzı Vektör Kontroller + Sürükleme)
    // ------------------------------------------------------------------
    fn draw_navbar(&mut self, ctx: &egui::Context) {
        let nav_h = 52.0;
        egui::TopBottomPanel::top("custom_navbar")
            .exact_height(nav_h)
            .frame(Frame::none().fill(NAVBAR_BG))
            .show(ctx, |ui| {
                let full_rect = ui.max_rect();
                let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));

                // Alt kenarlık çizgisi
                ui.painter().line_segment(
                    [
                        Pos2::new(full_rect.left(), full_rect.bottom() - 0.5),
                        Pos2::new(full_rect.right(), full_rect.bottom() - 0.5),
                    ],
                    Stroke::new(1.0_f32, BORDER),
                );
                ui.painter().line_segment(
                    [
                        Pos2::new(full_rect.left() + 18.0, full_rect.top() + 0.5),
                        Pos2::new(full_rect.left() + 92.0, full_rect.top() + 0.5),
                    ],
                    Stroke::new(2.0_f32, ACCENT),
                );

                // Eşit ölçülü kontrol alanları ve sağ/ara boşluklar hizalamayı sabit tutar.
                let ctrl_w = 46.0;
                let ctrl_gap = 4.0;
                let controls_right = full_rect.right() - 8.0;
                let controls_left = controls_right - ctrl_w * 3.0 - ctrl_gap * 2.0;

                let min_rect = Rect::from_min_size(
                    Pos2::new(controls_left, full_rect.top()),
                    Vec2::new(ctrl_w, full_rect.height()),
                );
                let max_rect = Rect::from_min_size(
                    Pos2::new(controls_left + ctrl_w + ctrl_gap, full_rect.top()),
                    Vec2::new(ctrl_w, full_rect.height()),
                );
                let close_rect = Rect::from_min_size(
                    Pos2::new(controls_left + (ctrl_w + ctrl_gap) * 2.0, full_rect.top()),
                    Vec2::new(ctrl_w, full_rect.height()),
                );

                if draw_win_ctrl(ui, "win_min", min_rect, WinCtrlIcon::Minimize, false).clicked() {
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
                }
                if draw_win_ctrl(
                    ui,
                    "win_max",
                    max_rect,
                    if is_max {
                        WinCtrlIcon::Restore
                    } else {
                        WinCtrlIcon::Maximize
                    },
                    false,
                )
                .clicked()
                {
                    ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_max));
                }
                if draw_win_ctrl(ui, "win_close", close_rect, WinCtrlIcon::Close, true).clicked() {
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }

                // Sol + Orta + Hızlı butonlar alanı (kontrollerin solunda)
                let content_rect = Rect::from_min_max(
                    Pos2::new(full_rect.left() + 16.0, full_rect.top()),
                    Pos2::new(controls_left - 8.0, full_rect.bottom()),
                );

                // Arka plandaki boş alan: sürükleme ve çift tıkla büyütme
                let bg_drag = ui.interact(
                    content_rect,
                    egui::Id::new("navbar_drag_zone"),
                    Sense::click_and_drag(),
                );
                if bg_drag.drag_started_by(egui::PointerButton::Primary) {
                    ctx.send_viewport_cmd(ViewportCommand::StartDrag);
                }
                if bg_drag.double_clicked() {
                    ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_max));
                }

                ui.allocate_new_ui(
                    egui::UiBuilder::new()
                        .max_rect(content_rect)
                        .layout(Layout::left_to_right(Align::Center)),
                    |ui| {
                        // Marka logosu + başlık
                        draw_logo(ui, &self.logo_texture, 28.0);
                        ui.add_space(4.0);
                        ui.label(RichText::new("CYOPG").strong().size(15.5).color(TEXT));
                        ui.add_space(10.0);
                        let (sep_rect, _) =
                            ui.allocate_exact_size(Vec2::new(1.0, 20.0), Sense::hover());
                        ui.painter().rect_filled(sep_rect, 0.0, BORDER_BRIGHT);
                        ui.add_space(10.0);

                        // Aktif kasa durum hapı
                        if let Some(ref rep) = self.status_report {
                            let vault_name = self
                                .selected_vault
                                .as_ref()
                                .and_then(|p| p.file_name())
                                .map(|s| s.to_string_lossy().to_string())
                                .unwrap_or_else(|| "kasa".into());
                            Frame::none()
                                .fill(BG_ELEV)
                                .stroke(Stroke::new(1.0_f32, BORDER))
                                .rounding(Rounding::same(8.0))
                                .inner_margin(Margin::symmetric(10.0, 5.0))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let (dot_rect, _) =
                                            ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                        ui.painter().circle_filled(
                                            dot_rect.center(),
                                            3.5,
                                            if rep.recoverable { OK } else { ERR },
                                        );
                                        ui.label(
                                            RichText::new(&vault_name)
                                                .strong()
                                                .size(12.0)
                                                .color(TEXT),
                                        );
                                        ui.label(RichText::new("·").size(12.0).color(DIM));
                                        ui.label(
                                            RichText::new(format!(
                                                "{}/{} Açık",
                                                rep.available_count, rep.manifest.total_shares
                                            ))
                                            .size(11.5)
                                            .strong()
                                            .color(if rep.recoverable { OK_TEXT } else { ERR_TEXT }),
                                        );
                                    });
                                });
                        }

                        if self.sim_offset_secs != 0 {
                            ui.add_space(6.0);
                            status_badge(
                                ui,
                                &format!("Simülasyon: +{}", fmt_offset(self.sim_offset_secs)),
                                WARN_BG,
                                WARN,
                                WARN_TEXT,
                            );
                        }

                        // Sağ hızlı aksiyon butonları
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let (sep2, _) =
                                ui.allocate_exact_size(Vec2::new(1.0, 20.0), Sense::hover());
                            ui.painter().rect_filled(sep2, 0.0, BORDER);
                            ui.add_space(6.0);
                            if ghost_button_sm(ui, "Yenile").clicked() {
                                self.verify_report = None;
                                let cur = self.selected_vault.clone();
                                self.discover_and_refresh(cur);
                                self.notify_ok("Kasa durumu yenilendi.");
                            }
                            if primary_button_sm(ui, "+ Yeni Kasa").clicked() {
                                self.active_tab = NavTab::Encrypt;
                            }
                        });
                    },
                );
            });
    }

    // ------------------------------------------------------------------
    // Sol Yan Menü (Sidebar Navigasyon + Hızlı Kasa Seçici)
    // ------------------------------------------------------------------
    fn draw_sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("sidebar")
            .exact_width(238.0)
            .resizable(false)
            .frame(
                Frame::none()
                    .fill(SIDEBAR_BG)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::symmetric(14.0, 16.0)),
            )
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("MENÜ")
                        .size(10.5)
                        .strong()
                        .color(DIM),
                );
                ui.add_space(6.0);

                let nav_items = [
                    (NavTab::Overview, "Genel Bakış", "Kasa özeti ve akış"),
                    (NavTab::Shares, "Pay Katmanları", "Cihaz, USB, Bulut, Kilitler"),
                    (NavTab::Encrypt, "Yeni Kasa (Şifrele)", "Dosya kilitle & dağıt"),
                    (NavTab::Recover, "Kurtar & Doğrula", "Çözme ve SHA-256"),
                    (NavTab::Simulator, "Zaman Simülasyonu", "Timelock & Escrow testi"),
                ];

                for (tab, title, sub) in nav_items {
                    let selected = self.active_tab == tab;
                    if sidebar_nav_item(ui, title, sub, selected).clicked() {
                        self.active_tab = tab;
                    }
                    ui.add_space(4.0);
                }

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    ui.label(RichText::new("KASALAR").size(10.5).strong().color(DIM));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("Aç…").clicked() {
                            self.action_open_vault_folder();
                        }
                    });
                });
                ui.add_space(6.0);

                let mut pick_vault = None;
                for v in &self.vaults {
                    let active = Some(&v.path) == self.selected_vault.as_ref();
                    let resp = sidebar_vault_item(ui, v, active);
                    if resp.clicked() {
                        pick_vault = Some(v.path.clone());
                    }
                    ui.add_space(3.0);
                }
                if let Some(p) = pick_vault {
                    self.selected_vault = Some(p);
                    self.verify_report = None;
                    self.reload_selected_status();
                }

                if self.vaults.is_empty() {
                    ui.label(RichText::new("Henüz kasa yok").size(11.5).color(DIM));
                }

                // Alt sürüm / mod kartı
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    Frame::none()
                        .fill(BG_ELEV)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .rounding(Rounding::same(10.0))
                        .inner_margin(Margin::same(10.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                ui.painter().circle_filled(r.center(), 3.5, WARN);
                                ui.label(
                                    RichText::new("Yerel Simülasyon Modu")
                                        .size(11.0)
                                        .strong()
                                        .color(WARN_TEXT),
                                );
                            });
                            ui.label(
                                RichText::new("Share 3, 4, 5 test amaçlı yerelde çalışır · v0.1.0")
                                    .size(10.0)
                                    .color(DIM),
                            );
                        });
                });
            });
    }

    // ------------------------------------------------------------------
    // Sayfa 1: Genel Bakış (Dashboard)
    // ------------------------------------------------------------------
    fn draw_page_overview(&mut self, ui: &mut egui::Ui) {
        page_heading(
            ui,
            "Genel Bakış",
            "Kasanın durumu, anahtar akışı ve hızlı işlemler.",
        );

        let Some(report) = self.status_report.clone() else {
            self.draw_no_vault_card(ui);
            return;
        };
        let m = &report.manifest;

        ui.columns(4, |cols| {
            kpi_card(
                &mut cols[0],
                "KASA KİMLİĞİ",
                &format!("{}…", &m.vault_id[..12.min(m.vault_id.len())]),
                &format!("{} · {}", shorten_path(&m.original_filename, 22), fmt_bytes(m.original_size)),
                ACCENT_LIGHT,
            );
            kpi_card(
                &mut cols[1],
                "ALGORİTMA",
                m.cipher.display_name(),
                "AEAD · başlık doğrulamalı",
                TEXT,
            );
            kpi_card(
                &mut cols[2],
                "KURTARMA DURUMU",
                &format!("{} / {} Açık", report.available_count, m.total_shares),
                if report.recoverable {
                    "KURTARILABİLİR (Eşik sağlandı)"
                } else {
                    "YETERSİZ PAY (Eşik altında)"
                },
                if report.recoverable { OK_TEXT } else { ERR_TEXT },
            );
            kpi_card(
                &mut cols[3],
                "EŞİK DÜZENİ",
                &format!("{}-of-{}", m.threshold, m.total_shares),
                &format!("{} UTC", short_iso(&m.created_at_iso)),
                TEXT,
            );
        });

        ui.add_space(18.0);

        Frame::none()
            .fill(CARD)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::same(16.0))
            .inner_margin(Margin::same(20.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("VERİ AKIŞI").size(12.0).strong().color(TEXT));
                    ui.add_space(8.0);
                    ui.label(RichText::new("Şifrelemeden pay dağıtımına").size(11.5).color(DIM));
                });
                ui.add_space(14.0);

                let width = ui.available_width();
                let stage_width = (width - 72.0) / 3.0;
                ui.horizontal(|ui| {
                    flow_node(
                        ui,
                        stage_width,
                        "01 · KAYNAK",
                        "Düz dosya",
                        &shorten_path(&m.original_filename, 28),
                        MUTED,
                    );
                    flow_arrow(ui);
                    flow_node(
                        ui,
                        stage_width,
                        "02 · AEAD",
                        m.cipher.display_name(),
                        "Başlık doğrulamalı",
                        MUTED,
                    );
                    flow_arrow(ui);
                    flow_node(
                        ui,
                        stage_width,
                        "03 · SHAMIR",
                        "Anahtar bölme",
                        &format!("{} eşik · {} pay · GF(256)", m.threshold, m.total_shares),
                        MUTED,
                    );
                });

                ui.add_space(18.0);
                ui.label(RichText::new("PAY DAĞILIMI").size(10.5).strong().color(DIM));
                ui.add_space(8.0);

                let share_count = report.shares.len().max(1);
                let share_gap = 10.0 * share_count.saturating_sub(1) as f32;
                let share_width =
                    ((ui.available_width() - share_gap) / share_count as f32).max(0.0);
                ui.horizontal(|ui| {
                    for s in &report.shares {
                        let short = match s.kind {
                            ShareKind::Device => "Cihaz",
                            ShareKind::Usb => "USB",
                            ShareKind::Cloud => "Bulut",
                            ShareKind::Timelock => "Timelock",
                            ShareKind::Escrow => "Escrow",
                            ShareKind::Extra => "Ek",
                        };
                        let (_, _, status_color) = share_colors(s.available, &s.detail);
                        let is_locked = !s.available
                            && (s.detail.to_lowercase().contains("kilit")
                                || s.detail.to_lowercase().contains("emanet"));
                        let state = if s.available {
                            "AÇIK"
                        } else if is_locked {
                            "KİLİTLİ"
                        } else {
                            "EKSİK"
                        };
                        flow_node(
                            ui,
                            share_width,
                            &format!("PAY #{:02}", s.index),
                            short,
                            state,
                            status_color,
                        );
                    }
                });
            });

        ui.add_space(18.0);

        ui.columns(2, |cols| {
            Frame::none()
                .fill(CARD)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(Rounding::same(16.0))
                .inner_margin(Margin::same(20.0))
                .show(&mut cols[0], |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Hızlı işlemler").strong().size(16.0).color(TEXT));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            status_badge(
                                ui,
                                if report.recoverable { "KURTARILABİLİR" } else { "EŞİK EKSİK" },
                                if report.recoverable { OK_BG } else { ERR_BG },
                                if report.recoverable { OK } else { ERR },
                                if report.recoverable { OK_TEXT } else { ERR_TEXT },
                            );
                        });
                    });
                    ui.label(
                        RichText::new("En çok kullanılan işlemlere doğrudan eriş.")
                            .size(12.0)
                            .color(DIM),
                    );
                    ui.add_space(16.0);
                    ui.add_enabled_ui(report.recoverable, |ui| {
                        if full_width_primary_btn(ui, "Dosyayı çöz ve kaydet").clicked() {
                            self.action_decrypt();
                        }
                    });
                    ui.add_space(10.0);
                    ui.columns(2, |actions| {
                        if full_width_btn(&mut actions[0], "Bütünlüğü doğrula").clicked() {
                            self.action_verify();
                            self.active_tab = NavTab::Recover;
                        }
                        if full_width_btn(&mut actions[1], "Payları görüntüle").clicked() {
                            self.active_tab = NavTab::Shares;
                        }
                    });
                    ui.add_space(10.0);
                    if full_width_colored_btn(
                        ui,
                        "Check-in kaydet",
                        ACCENT_BG,
                        ACCENT,
                        ACCENT_LIGHT,
                    )
                    .clicked()
                    {
                        self.action_checkin();
                    }
                });

            Frame::none()
                .fill(CARD)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(Rounding::same(16.0))
                .inner_margin(Margin::same(20.0))
                .show(&mut cols[1], |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Pay özeti").strong().size(16.0).color(TEXT));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            status_badge(
                                ui,
                                &format!("{}/{} AÇIK", report.available_count, m.total_shares),
                                CARD_ALT,
                                BORDER_BRIGHT,
                                MUTED,
                            );
                        });
                    });
                    ui.add_space(12.0);
                    let mut inspect_idx = None;
                    for s in &report.shares {
                        let (bg, bd, fg) = share_colors(s.available, &s.detail);
                        let is_locked = !s.available
                            && (s.detail.to_lowercase().contains("kilit")
                                || s.detail.to_lowercase().contains("emanet"));
                        let badge = if s.available {
                            "AÇIK"
                        } else if is_locked {
                            "KİLİTLİ"
                        } else {
                            "EKSİK"
                        };
                        Frame::none()
                            .fill(BG_ELEV)
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .rounding(Rounding::same(10.0))
                            .inner_margin(Margin::symmetric(10.0, 6.0))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                let action_width = 82.0;
                                let text_width = (ui.available_width() - 158.0).max(72.0);
                                ui.horizontal(|ui| {
                                    draw_share_icon(ui, s.kind, fg, 22.0);
                                    ui.add_space(8.0);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(text_width, 50.0),
                                        Layout::top_down(Align::Min),
                                        |text_ui| {
                                            text_ui.add(
                                                egui::Label::new(
                                                    RichText::new(format!(
                                                        "Pay #{:02} · {}",
                                                        s.index, s.label
                                                    ))
                                                    .strong()
                                                    .size(12.0),
                                                )
                                                .truncate(),
                                            );
                                            text_ui
                                                .add(
                                                    egui::Label::new(
                                                        RichText::new(&s.detail)
                                                            .size(10.5)
                                                            .color(MUTED),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(&s.detail);
                                        },
                                    );
                                    ui.add_space(4.0);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(action_width, 50.0),
                                        Layout::top_down(Align::Center),
                                        |actions_ui| {
                                            actions_ui.add_space(1.0);
                                            status_badge(actions_ui, badge, bg, bd, fg);
                                            actions_ui.add_space(3.0);
                                            if ghost_button_sm(actions_ui, "İncele").clicked() {
                                                inspect_idx = Some(s.index);
                                            }
                                        },
                                    );
                                });
                            });
                        ui.add_space(7.0);
                    }
                    if let Some(i) = inspect_idx {
                        self.action_inspect_share(i);
                    }
                });
        });
    }

    // ------------------------------------------------------------------
    // Sayfa 2: Pay Katmanları (Detaylı Kartlar)
    // ------------------------------------------------------------------
    fn draw_page_shares(&mut self, ui: &mut egui::Ui) {
        page_heading(
            ui,
            "Pay Katmanları",
            "32-byte DEK anahtarı Shamir Secret Sharing ile bölünerek seçili katmanlara dağıtıldı.",
        );

        let Some(report) = self.status_report.clone() else {
            self.draw_no_vault_card(ui);
            return;
        };

        let mut clicked_inspect: Option<u8> = None;
        let mut clicked_unlock = false;
        let mut clicked_checkin = false;
        let mut clicked_release = false;

        let cols = if ui.available_width() > 860.0 { 2 } else { 1 };
        for chunk in report.shares.chunks(cols) {
            ui.columns(cols, |uis| {
                for (i, s) in chunk.iter().enumerate() {
                    let ui = &mut uis[i];
                    let (b_bg, accent_col, b_fg) = share_colors(s.available, &s.detail);
                    let is_locked = !s.available
                        && (s.detail.to_lowercase().contains("kilit")
                            || s.detail.to_lowercase().contains("emanet"));
                    let badge_txt = if s.available {
                        "AÇIK"
                    } else if is_locked {
                        "KİLİTLİ"
                    } else {
                        "EKSİK"
                    };

                    Frame::none()
                        .fill(CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .rounding(Rounding::same(14.0))
                        .inner_margin(Margin::same(18.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let rect = ui.available_rect_before_wrap();
                            ui.painter().line_segment(
                                [rect.left_top(), rect.right_top()],
                                Stroke::new(3.0_f32, accent_col),
                            );
                            ui.add_space(8.0);

                            ui.horizontal(|ui| {
                                Frame::none()
                                    .fill(BG_ELEV)
                                    .stroke(Stroke::new(1.0_f32, BORDER))
                                    .rounding(Rounding::same(10.0))
                                    .inner_margin(Margin::same(8.0))
                                    .show(ui, |ui| {
                                        draw_share_icon(ui, s.kind, accent_col, 24.0);
                                    });
                                ui.add_space(4.0);
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new(format!("SHARE #{}", s.index))
                                            .size(10.5)
                                            .strong()
                                            .color(ACCENT_LIGHT),
                                    );
                                    ui.label(RichText::new(&s.label).strong().size(16.0).color(TEXT));
                                });
                                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                    status_badge(ui, badge_txt, b_bg, accent_col, b_fg);
                                });
                            });
                            ui.add_space(10.0);

                            Frame::none()
                                .fill(BG_ELEV)
                                .stroke(Stroke::new(1.0_f32, BORDER))
                                .rounding(Rounding::same(8.0))
                                .inner_margin(Margin::same(10.0))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(RichText::new(&s.detail).size(12.5).color(TEXT));
                                });

                            ui.add_space(8.0);
                            ui.horizontal_wrapped(|ui| {
                                status_badge(ui, &format!("Mod: {}", s.mode), CARD_ALT, BORDER_BRIGHT, MUTED);
                                if s.kind == ShareKind::Timelock {
                                    if let Some(ref tl) = self.timelock_policy {
                                        status_badge(
                                            ui,
                                            &format!("Açılma: {} UTC", short_iso(&tl.unlock_at_iso)),
                                            CARD_ALT,
                                            BORDER_BRIGHT,
                                            MUTED,
                                        );
                                    }
                                }
                                if s.kind == ShareKind::Escrow {
                                    if let Some(ref es) = self.escrow_policy {
                                        status_badge(
                                            ui,
                                            &format!("Lehtar: {}", es.beneficiary),
                                            CARD_ALT,
                                            BORDER_BRIGHT,
                                            MUTED,
                                        );
                                    }
                                }
                            });
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(shorten_path(&s.location, 68))
                                    .size(11.0)
                                    .monospace()
                                    .color(DIM),
                            );

                            ui.add_space(12.0);
                            ui.horizontal_wrapped(|ui| {
                                if s.kind == ShareKind::Timelock
                                    && colored_button(ui, "Kilidi Aç", WARN_BG, WARN, WARN_TEXT)
                                        .clicked()
                                {
                                    clicked_unlock = true;
                                }
                                if s.kind == ShareKind::Escrow {
                                    if colored_button(ui, "Hayattayım (Check-in)", OK_BG, OK, OK_TEXT)
                                        .clicked()
                                    {
                                        clicked_checkin = true;
                                    }
                                    if colored_button(
                                        ui,
                                        "Emaneti Serbest Bırak",
                                        WARN_BG,
                                        WARN,
                                        WARN_TEXT,
                                    )
                                    .clicked()
                                    {
                                        clicked_release = true;
                                    }
                                }
                                if ui.button("Dosyayı İncele").clicked() {
                                    clicked_inspect = Some(s.index);
                                }
                            });
                        });
                }
            });
            ui.add_space(12.0);
        }

        if let Some(idx) = clicked_inspect {
            self.action_inspect_share(idx);
        }
        if clicked_unlock {
            self.action_unlock_timelock();
        }
        if clicked_checkin {
            self.action_checkin();
        }
        if clicked_release {
            self.action_release_escrow();
        }
    }

    // ------------------------------------------------------------------
    // Sayfa 3: Yeni Kasa Oluştur (Tam Sayfa Şifreleme)
    // ------------------------------------------------------------------
    fn draw_page_encrypt(&mut self, ui: &mut egui::Ui) {
        page_heading(
            ui,
            "Yeni Kasa Oluştur (Dosya Şifrele)",
            "Herhangi bir dosyayı AEAD ile şifreleyip 32-byte DEK anahtarını k-of-n paylara bölün.",
        );

        let mut pick_file = false;
        let mut pick_parent = false;
        let mut pick_usb = false;
        let mut submit = false;

        Frame::none()
            .fill(CARD)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::same(14.0))
            .inner_margin(Margin::same(22.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());

                // 1) Dosya seçme alanı
                let chosen = self
                    .encrypt_form
                    .input_file
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|s| s.to_string_lossy().to_string());

                Frame::none()
                    .fill(BG_ELEV)
                    .stroke(Stroke::new(
                        1.5_f32,
                        if chosen.is_some() { OK } else { BORDER_BRIGHT },
                    ))
                    .rounding(Rounding::same(12.0))
                    .inner_margin(Margin::same(18.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                if let Some(ref fname) = chosen {
                                    ui.label(
                                        RichText::new(format!("Seçilen dosya: {fname}"))
                                            .strong()
                                            .size(15.0)
                                            .color(OK_TEXT),
                                    );
                                    if let Some(ref p) = self.encrypt_form.input_file {
                                        ui.label(
                                            RichText::new(p.display().to_string())
                                                .size(11.0)
                                                .monospace()
                                                .color(DIM),
                                        );
                                    }
                                } else {
                                    ui.label(
                                        RichText::new("Şifrelenecek dosyayı seçin")
                                            .strong()
                                            .size(15.0)
                                            .color(TEXT),
                                    );
                                    ui.label(
                                        RichText::new("Dosya diskten doğrudan okunur ve bilgisayarınızdan dışarı çıkmaz.")
                                            .size(12.0)
                                            .color(MUTED),
                                    );
                                }
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if primary_button_sm(ui, "Dosya Seç…").clicked() {
                                    pick_file = true;
                                }
                            });
                        });
                    });

                ui.add_space(18.0);

                // 2) Algoritma kart seçimi
                ui.label(RichText::new("ŞİFRELEME ALGORİTMASI").size(11.0).strong().color(DIM));
                ui.add_space(6.0);
                ui.columns(2, |cols| {
                    let is_xchacha = self.encrypt_form.cipher == CipherKind::XChaCha20Poly1305;
                    if cipher_option_card(
                        &mut cols[0],
                        "XChaCha20-Poly1305 (Önerilen)",
                        "24 byte rastgele nonce · Yazılımda çok hızlı ve modern AEAD standardı",
                        is_xchacha,
                    )
                    .clicked()
                    {
                        self.encrypt_form.cipher = CipherKind::XChaCha20Poly1305;
                    }
                    let is_aes = self.encrypt_form.cipher == CipherKind::Aes256Gcm;
                    if cipher_option_card(
                        &mut cols[1],
                        "AES-256-GCM",
                        "12 byte nonce · Bankacılık ve TLS dünyasında klasik altın standart",
                        is_aes,
                    )
                    .clicked()
                    {
                        self.encrypt_form.cipher = CipherKind::Aes256Gcm;
                    }
                });

                ui.add_space(18.0);

                Frame::none()
                    .fill(BG_ELEV)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .rounding(Rounding::same(12.0))
                    .inner_margin(14.0)
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("KULLANILACAK PAY TÜRLERİ")
                                .size(11.0)
                                .strong()
                                .color(DIM),
                        );
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            let choices = [
                                ("Cihaz", "Bu bilgisayarda saklanan pay"),
                                ("USB", "Harici USB veya yerel USB simülasyonu"),
                                ("Bulut", "Yerel bulut simülasyonu"),
                                ("Timelock", "Zaman kilidi açıldıktan sonra kullanılabilir"),
                                ("Escrow", "Dead-Man süresi ve lehtar ayarlarıyla"),
                            ];
                            for (index, (label, description)) in choices.iter().enumerate() {
                                ui.checkbox(
                                    &mut self.encrypt_form.selected_share_types[index],
                                    *label,
                                )
                                .on_hover_text(*description);
                            }
                        });
                        ui.label(
                            RichText::new(
                                "Yalnızca seçtiğiniz türler için pay oluşturulur; her türden bir pay eklenir.",
                            )
                            .size(11.5)
                            .color(MUTED),
                        );
                    });

                let selected_count = self
                    .encrypt_form
                    .selected_share_types
                    .iter()
                    .filter(|selected| **selected)
                    .count();
                let max_threshold = selected_count.max(2) as u8;
                self.encrypt_form.threshold =
                    self.encrypt_form.threshold.clamp(2, max_threshold);
                let include_usb = self.encrypt_form.selected_share_types[1];
                let include_timelock = self.encrypt_form.selected_share_types[3];
                let include_escrow = self.encrypt_form.selected_share_types[4];

                ui.add_space(18.0);

                // 3) Ayarlar formu
                egui::Grid::new("enc_page_grid")
                    .num_columns(2)
                    .spacing([20.0, 12.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Kasa Klasör Adı").strong().color(MUTED));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.encrypt_form.vault_name)
                                .desired_width(300.0)
                                .hint_text("örn. benim_kasam"),
                        );
                        ui.end_row();

                        ui.label(RichText::new("Konum").strong().color(MUTED));
                        ui.horizontal(|ui| {
                            if ui.button("Değiştir…").clicked() {
                                pick_parent = true;
                            }
                            ui.label(
                                RichText::new(self.encrypt_form.parent_dir.display().to_string())
                                    .size(11.5)
                                    .monospace()
                                    .color(DIM),
                            );
                        });
                        ui.end_row();

                        ui.label(RichText::new("Kurtarma eşiği").strong().color(MUTED));
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::DragValue::new(&mut self.encrypt_form.threshold)
                                    .range(2..=max_threshold)
                                    .prefix("k = "),
                            );
                            ui.label(
                                RichText::new(format!("of {selected_count} seçili pay"))
                                    .color(DIM),
                            );
                        });
                        ui.end_row();

                        if include_timelock {
                            ui.label(RichText::new("Timelock süresi").strong().color(MUTED));
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::DragValue::new(&mut self.encrypt_form.timelock_secs)
                                        .range(0..=315_360_000)
                                        .suffix(" sn"),
                                );
                                for (lbl, v) in [("1 dk", 60), ("1 saat", 3600), ("1 gün", 86_400), ("7 gün", 604_800)] {
                                    if ui.small_button(lbl).clicked() {
                                        self.encrypt_form.timelock_secs = v;
                                    }
                                }
                            });
                            ui.end_row();
                        }

                        if include_escrow {
                            ui.label(RichText::new("Dead-Man süresi").strong().color(MUTED));
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::DragValue::new(&mut self.encrypt_form.escrow_timeout_secs)
                                        .range(0..=315_360_000)
                                        .suffix(" sn"),
                                );
                                for (lbl, v) in [("1 saat", 3600), ("1 gün", 86_400), ("7 gün", 604_800), ("30 gün", 2_592_000)] {
                                    if ui.small_button(lbl).clicked() {
                                        self.encrypt_form.escrow_timeout_secs = v;
                                    }
                                }
                            });
                            ui.end_row();

                            ui.label(RichText::new("Lehtar (Beneficiary)").strong().color(MUTED));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.encrypt_form.beneficiary)
                                    .desired_width(300.0),
                            );
                            ui.end_row();
                        }

                        if include_usb {
                            ui.label(RichText::new("Harici USB (opsiyonel)").strong().color(MUTED));
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.encrypt_form.usb_dir)
                                        .desired_width(240.0)
                                        .hint_text("boş bırakılırsa yerel simülasyon"),
                                );
                                if ui.button("Seç…").clicked() {
                                    pick_usb = true;
                                }
                            });
                            ui.end_row();
                        }
                    });

                ui.add_space(20.0);
                ui.add_enabled_ui(selected_count >= 2, |ui| {
                    if primary_button(ui, "Şifrele ve Kasayı Oluştur").clicked() {
                        submit = true;
                    }
                });
                if selected_count < 2 {
                    ui.label(
                        RichText::new("Kasa oluşturmak için en az iki pay türü seçin.")
                            .size(11.5)
                            .color(ERR_TEXT),
                    );
                }
            });

        if pick_file {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("Şifrelenecek dosyayı seç")
                .pick_file()
            {
                if self.encrypt_form.vault_name.trim().is_empty() {
                    let stem = p
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| "yeni".into());
                    let clean: String = stem
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .take(24)
                        .collect();
                    self.encrypt_form.vault_name = format!("{clean}_kasa");
                }
                self.encrypt_form.input_file = Some(p);
            }
        }
        if pick_parent {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("Kasanın oluşturulacağı üst klasör")
                .set_directory(&self.encrypt_form.parent_dir)
                .pick_folder()
            {
                self.encrypt_form.parent_dir = p;
            }
        }
        if pick_usb {
            if let Some(p) = rfd::FileDialog::new()
                .set_title("Harici USB sürücü klasörünü seç")
                .pick_folder()
            {
                self.encrypt_form.usb_dir = p.display().to_string();
            }
        }
        if submit {
            self.action_submit_encrypt();
        }
    }

    // ------------------------------------------------------------------
    // Sayfa 4: Kurtar & Doğrula
    // ------------------------------------------------------------------
    fn draw_page_recover(&mut self, ui: &mut egui::Ui) {
        page_heading(
            ui,
            "Kurtarma & Bütünlük Doğrulama",
            "Erişilebilir paylarla özgün dosyayı geri çıkarın veya tüm payların SHA-256 parmak izlerini kontrol edin.",
        );

        let Some(report) = self.status_report.clone() else {
            self.draw_no_vault_card(ui);
            return;
        };
        let m = &report.manifest;

        ui.columns(2, |cols| {
            // Sol kart: Kurtarma
            Frame::none()
                .fill(CARD)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(Rounding::same(14.0))
                .inner_margin(Margin::same(20.0))
                .show(&mut cols[0], |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("Dosyayı Kurtar (Decrypt)").strong().size(16.0).color(TEXT));
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!(
                            "Özgün dosya: {} ({})",
                            m.original_filename,
                            fmt_bytes(m.original_size)
                        ))
                        .size(12.5)
                        .color(MUTED),
                    );
                    ui.add_space(12.0);

                    let ratio = (report.available_count as f32 / m.threshold.max(1) as f32).min(1.0);
                    let bar_col = if report.recoverable { OK } else { ERR };
                    draw_progress_bar(
                        ui,
                        ratio,
                        bar_col,
                        &format!(
                            "{} / {} gerekli pay hazır",
                            report.available_count.min(m.threshold as usize),
                            m.threshold
                        ),
                    );

                    ui.add_space(14.0);
                    ui.add_enabled_ui(report.recoverable, |ui| {
                        if full_width_primary_btn(ui, "Dosyayı Çöz ve Kaydet…").clicked() {
                            self.action_decrypt();
                        }
                    });
                    if !report.recoverable {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("En az k pay açık olmadan dosya matematiksel olarak çözülemez.")
                                .size(11.5)
                                .color(ERR_TEXT),
                        );
                    }
                });

            // Sağ kart: Doğrulama
            Frame::none()
                .fill(CARD)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(Rounding::same(14.0))
                .inner_margin(Margin::same(20.0))
                .show(&mut cols[1], |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("SHA-256 Bütünlük Doğrulama").strong().size(16.0).color(TEXT));
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("payload.cyopg başlığı ve erişilebilir tüm payların özeti kontrol edilir.")
                            .size(12.5)
                            .color(MUTED),
                    );
                    ui.add_space(14.0);
                    if full_width_btn(ui, "Doğrulamayı Başlat").clicked() {
                        self.action_verify();
                    }

                    if let Some(ref vrep) = self.verify_report {
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Payload Başlığı:").strong().size(12.5));
                            if vrep.payload_header_ok {
                                status_badge(ui, "GEÇERLİ", OK_BG, OK, OK_TEXT);
                            } else {
                                status_badge(ui, "HATALI", ERR_BG, ERR, ERR_TEXT);
                            }
                        });
                        ui.add_space(8.0);
                        for s in &vrep.shares {
                            let (txt, bg, bd, fg, note) = match &s.state {
                                ShareVerifyState::Valid => ("GEÇERLİ", OK_BG, OK, OK_TEXT, "SHA-256 tamam"),
                                ShareVerifyState::Locked(r) => ("KİLİTLİ", WARN_BG, WARN, WARN_TEXT, r.as_str()),
                                ShareVerifyState::InvalidOrMissing(r) => ("HATALI/EKSİK", ERR_BG, ERR, ERR_TEXT, r.as_str()),
                            };
                            ui.horizontal(|ui| {
                                status_badge(ui, txt, bg, bd, fg);
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(format!("Share #{} · {}", s.index, s.label)).strong().size(12.0));
                                    ui.label(RichText::new(note).size(11.0).color(MUTED));
                                });
                            });
                            ui.add_space(5.0);
                        }
                    }
                });
        });
    }

    // ------------------------------------------------------------------
    // Sayfa 5: Zaman Simülasyonu
    // ------------------------------------------------------------------
    fn draw_page_simulator(&mut self, ui: &mut egui::Ui) {
        page_heading(
            ui,
            "Zaman Simülasyonu (Timelock & Dead-Man Escrow)",
            "Günlerce beklemeden zaman kilidi ve hareketsizlik emanetinin nasıl açıldığını canlı test edin.",
        );

        let Some(report) = self.status_report.clone() else {
            self.draw_no_vault_card(ui);
            return;
        };
        let now = report.now;

        Frame::none()
            .fill(CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_BRIGHT))
            .rounding(Rounding::same(14.0))
            .inner_margin(Margin::same(18.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Simüle Edilen Zamanı Seç").strong().size(14.5).color(TEXT));
                ui.label(
                    RichText::new(format!("Etkin saat (UTC): {} ({now})", short_iso(&report.now_iso)))
                        .size(12.0)
                        .monospace()
                        .color(ACCENT_LIGHT),
                );
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    for (lbl, secs) in [
                        ("Şimdiye Dön", 0),
                        ("+15 dk", 900),
                        ("+1 Saat", 3_600),
                        ("+1 Gün", 86_400),
                        ("+7 Gün", 604_800),
                        ("+30 Gün", 2_592_000),
                    ] {
                        let active = self.sim_offset_secs == secs;
                        let btn = if active {
                            egui::Button::new(RichText::new(lbl).strong().color(Color32::WHITE))
                                .fill(ACCENT)
                        } else {
                            egui::Button::new(lbl)
                        };
                        if ui.add(btn).clicked() {
                            self.sim_offset_secs = secs;
                            self.verify_report = None;
                            self.reload_selected_status();
                        }
                    }
                });
            });

        ui.add_space(16.0);

        ui.columns(2, |cols| {
            // Timelock Timeline Kartı
            Frame::none()
                .fill(CARD)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(Rounding::same(14.0))
                .inner_margin(Margin::same(18.0))
                .show(&mut cols[0], |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("Timelock").strong().size(15.5).color(TEXT));
                    ui.add_space(8.0);
                    if let Some(ref tl) = self.timelock_policy {
                        let total = (tl.unlock_at - tl.created_at).max(1) as f32;
                        let elapsed = (now - tl.created_at).max(0) as f32;
                        let ratio = (elapsed / total).clamp(0.0, 1.0);
                        let ready = tl.unlocked || now >= tl.unlock_at;
                        let tl_label = if tl.unlocked {
                            "Kilit açıldı".to_string()
                        } else if ready {
                            "Süre doldu — açılabilir!".to_string()
                        } else {
                            format!("Kalan: {}", format_duration(tl.unlock_at - now))
                        };
                        draw_progress_bar(
                            ui,
                            if ready { 1.0 } else { ratio },
                            if ready { OK } else { WARN },
                            &tl_label,
                        );
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(format!("Açılma tarihi: {} UTC", short_iso(&tl.unlock_at_iso)))
                                .size(11.5)
                                .color(MUTED),
                        );
                        ui.add_space(12.0);
                        if colored_button(ui, "Timelock Kilidini Aç", WARN_BG, WARN, WARN_TEXT)
                            .clicked()
                        {
                            self.action_unlock_timelock();
                        }
                    } else {
                        ui.label(RichText::new("Bu kasada Timelock politikası yok.").color(DIM));
                    }
                });

            // Dead-Man Escrow Timeline Kartı
            Frame::none()
                .fill(CARD)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(Rounding::same(14.0))
                .inner_margin(Margin::same(18.0))
                .show(&mut cols[1], |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("Dead-Man Escrow").strong().size(15.5).color(TEXT));
                    ui.add_space(8.0);
                    if let Some(ref es) = self.escrow_policy {
                        let total = es.timeout_seconds.max(1) as f32;
                        let elapsed = (now - es.last_checkin_at).max(0) as f32;
                        let ratio = (elapsed / total).clamp(0.0, 1.0);
                        let due = es.released || now >= es.due_at;
                        let es_label = if es.released {
                            "Emanet serbest bırakıldı".to_string()
                        } else if due {
                            "Süre doldu — serbest bırakılabilir!".to_string()
                        } else {
                            format!("Tetiklenmeye kalan: {}", format_duration(es.due_at - now))
                        };
                        draw_progress_bar(
                            ui,
                            if due { 1.0 } else { ratio },
                            if due { OK } else { WARN },
                            &es_label,
                        );
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(format!(
                                "Son check-in: {} UTC · Lehtar: {}",
                                short_iso(&es.last_checkin_iso),
                                es.beneficiary
                            ))
                            .size(11.5)
                            .color(MUTED),
                        );
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if colored_button(ui, "Hayattayım (Check-in)", OK_BG, OK, OK_TEXT)
                                .clicked()
                            {
                                self.action_checkin();
                            }
                            if colored_button(ui, "Serbest Bırak", WARN_BG, WARN, WARN_TEXT)
                                .clicked()
                            {
                                self.action_release_escrow();
                            }
                        });
                    } else {
                        ui.label(RichText::new("Bu kasada Escrow politikası yok.").color(DIM));
                    }
                });
        });
    }

    fn draw_no_vault_card(&mut self, ui: &mut egui::Ui) {
        Frame::none()
            .fill(CARD)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::same(14.0))
            .inner_margin(Margin::same(40.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("Henüz bir kasa seçili değil").strong().size(18.0));
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Soldan yeni bir kasa oluşturabilir veya mevcut bir kasa klasörünü açabilirsiniz.")
                            .color(MUTED),
                    );
                    ui.add_space(16.0);
                    if primary_button(ui, "+ İlk Kasayı Oluştur").clicked() {
                        self.active_tab = NavTab::Encrypt;
                    }
                });
            });
    }

    fn draw_inspect_window(&mut self, ctx: &egui::Context) {
        let mut still_open = true;
        if let Some(ref modal) = self.inspect_modal {
            egui::Window::new(&modal.title)
                .open(&mut still_open)
                .resizable(true)
                .default_size([660.0, 460.0])
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ScrollArea::vertical().show(ui, |ui| {
                        if modal.files.is_empty() {
                            ui.label(RichText::new("Bu klasörde dosya bulunamadı.").color(MUTED));
                        }
                        for f in &modal.files {
                            ui.label(RichText::new(&f.name).strong().monospace().color(OK_TEXT));
                            ui.label(RichText::new(&f.path).size(11.0).monospace().color(DIM));
                            Frame::none()
                                .fill(Color32::from_rgb(8, 10, 16))
                                .stroke(Stroke::new(1.0_f32, BORDER))
                                .rounding(Rounding::same(8.0))
                                .inner_margin(Margin::same(10.0))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    let mut txt = f.content.as_str();
                                    ui.add(
                                        egui::TextEdit::multiline(&mut txt)
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(f32::INFINITY)
                                            .desired_rows(10),
                                    );
                                });
                            ui.add_space(12.0);
                        }
                    });
                });
        }
        if !still_open {
            self.inspect_modal = None;
        }
    }
}

impl eframe::App for CyopgApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(ref toast) = self.toast {
            if toast.created_at.elapsed() > Duration::from_secs(6) {
                self.toast = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(500));
            }
        }

        // Özel çerçevesiz üst navbar
        self.draw_navbar(ctx);

        // Sol yan menü
        self.draw_sidebar(ctx);

        // Alt bildirim çubuğu
        if let Some((text, is_err)) = self.toast.as_ref().map(|t| (t.text.clone(), t.is_error)) {
            egui::TopBottomPanel::bottom("toast_bar")
                .frame(
                    Frame::none()
                        .fill(if is_err { ERR_BG } else { OK_BG })
                        .stroke(Stroke::new(1.0_f32, if is_err { ERR } else { OK }))
                        .inner_margin(Margin::symmetric(18.0, 10.0)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(text)
                                .strong()
                                .color(if is_err { ERR_TEXT } else { OK_TEXT }),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Tamam").clicked() {
                                self.toast = None;
                            }
                        });
                    });
                });
        }

        // Ana içerik alanı
        egui::CentralPanel::default()
            .frame(Frame::none().fill(BG).inner_margin(Margin::same(22.0)))
            .show(ctx, |ui| {
                ScrollArea::vertical().show(ui, |ui| match self.active_tab {
                    NavTab::Overview => self.draw_page_overview(ui),
                    NavTab::Shares => self.draw_page_shares(ui),
                    NavTab::Encrypt => self.draw_page_encrypt(ui),
                    NavTab::Recover => self.draw_page_recover(ui),
                    NavTab::Simulator => self.draw_page_simulator(ui),
                });
            });

        // Dosya inceleme alt penceresi
        self.draw_inspect_window(ctx);

        // Çerçevesiz pencere için ince dış kenarlık (maksimumda değilken)
        let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        if !is_max {
            let screen = ctx.screen_rect().shrink(0.5);
            ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("window_border"),
            ))
            .rect_stroke(screen, 0.0, Stroke::new(1.0_f32, BORDER_BRIGHT));
        }
    }
}

// ------------------------------------------------------------------
// Tema, font ve özel çizilmiş bileşenler
// ------------------------------------------------------------------

fn setup_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_ELEV;
    visuals.panel_fill = BG;
    visuals.faint_bg_color = BG_ELEV;
    visuals.extreme_bg_color = Color32::from_rgb(4, 4, 6);
    visuals.window_rounding = Rounding::same(14.0);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.bg_fill = CARD_ALT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.rounding = Rounding::same(10.0);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(40, 27, 32);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT_LIGHT);
    visuals.widgets.hovered.rounding = Rounding::same(10.0);
    visuals.widgets.active.bg_fill = ACCENT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_HOVER);
    visuals.widgets.active.rounding = Rounding::same(10.0);
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(225, 29, 72, 120);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.interaction.selectable_labels = false;
    style.spacing.button_padding = Vec2::new(16.0, 9.0);
    style.spacing.item_spacing = Vec2::new(10.0, 9.0);
    ctx.set_style(style);
}

fn setup_turkish_font(ctx: &egui::Context) {
    for path in [
        "C:\\Windows\\Fonts\\segoeui.ttf",
        "C:\\Windows\\Fonts\\arial.ttf",
    ] {
        if Path::new(path).exists() {
            if let Ok(bytes) = fs::read(path) {
                let mut fonts = FontDefinitions::default();
                fonts
                    .font_data
                    .insert("turkish_ui".into(), FontData::from_owned(bytes));
                fonts
                    .families
                    .entry(FontFamily::Proportional)
                    .or_default()
                    .insert(0, "turkish_ui".into());
                ctx.set_fonts(fonts);
                break;
            }
        }
    }
}

#[derive(Clone, Copy)]
enum WinCtrlIcon {
    Minimize,
    Maximize,
    Restore,
    Close,
}

fn draw_win_ctrl(
    ui: &mut egui::Ui,
    id: &str,
    rect: Rect,
    icon: WinCtrlIcon,
    is_close: bool,
) -> egui::Response {
    let resp = ui
        .interact(rect, egui::Id::new(id), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let p = ui.painter();

    let button_rect = rect.shrink(3.0);
    let pressed = resp.is_pointer_button_down_on();
    let hover = ui.ctx().animate_bool_with_time(
        egui::Id::new(("window_control_hover", id)),
        resp.hovered(),
        0.14,
    );
    let base_fill = if is_close {
        if pressed {
            Color32::from_rgb(170, 20, 45)
        } else {
            ACCENT
        }
    } else {
        Color32::from_rgb(45, 37, 40)
    };
    let alpha = if pressed {
        255
    } else {
        (hover * 220.0).round() as u8
    };
    let button_fill = if alpha > 0 {
        let fill = Color32::from_rgba_unmultiplied(
            base_fill.r(),
            base_fill.g(),
            base_fill.b(),
            alpha,
        );
        p.rect_filled(button_rect, Rounding::same(7.0), fill);
        Some(fill)
    } else {
        None
    };

    let fg = if resp.hovered() && is_close {
        Color32::WHITE
    } else if resp.hovered() {
        TEXT
    } else {
        MUTED
    };

    let cx = rect.center().x.round();
    let cy = rect.center().y.round();
    let c = Pos2::new(cx, cy);
    let st = Stroke::new(1.25_f32, fg);

    match icon {
        WinCtrlIcon::Minimize => {
            p.line_segment([Pos2::new(c.x - 5.0, c.y), Pos2::new(c.x + 5.0, c.y)], st);
        }
        WinCtrlIcon::Maximize => {
            let r = Rect::from_center_size(c, Vec2::splat(9.0));
            p.rect_stroke(r, Rounding::same(1.0), st);
        }
        WinCtrlIcon::Restore => {
            let back = Rect::from_center_size(Pos2::new(c.x + 1.5, c.y - 1.5), Vec2::splat(7.5));
            let front = Rect::from_center_size(Pos2::new(c.x - 1.5, c.y + 1.5), Vec2::splat(7.5));
            p.rect_stroke(back, 0.0, st);
            p.rect_filled(front, 0.0, button_fill.unwrap_or(NAVBAR_BG));
            p.rect_stroke(front, 0.0, st);
        }
        WinCtrlIcon::Close => {
            let d = 5.0;
            p.line_segment([Pos2::new(c.x - d, c.y - d), Pos2::new(c.x + d, c.y + d)], st);
            p.line_segment([Pos2::new(c.x + d, c.y - d), Pos2::new(c.x - d, c.y + d)], st);
        }
    }

    resp
}

fn ghost_button_sm(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).size(12.0).color(MUTED))
            .fill(CARD)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::same(10.0))
            .min_size(Vec2::new(0.0, 30.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn sidebar_vault_item(ui: &mut egui::Ui, v: &DiscoveredVault, active: bool) -> egui::Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 52.0), Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let bg = if active {
        ACCENT_BG
    } else if resp.hovered() {
        CARD
    } else {
        Color32::TRANSPARENT
    };
    let bd = if active {
        ACCENT
    } else if resp.hovered() {
        BORDER_BRIGHT
    } else {
        Color32::TRANSPARENT
    };
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(10.0), bg);
    p.rect_stroke(rect, Rounding::same(10.0), Stroke::new(1.0_f32, bd));
    p.text(
        Pos2::new(rect.left() + 12.0, rect.top() + 17.0),
        egui::Align2::LEFT_CENTER,
        &v.name,
        egui::FontId::proportional(12.5),
        if active { TEXT } else { MUTED },
    );
    p.text(
        Pos2::new(rect.left() + 12.0, rect.top() + 36.0),
        egui::Align2::LEFT_CENTER,
        format!("{}-of-{} · {}", v.threshold, v.total_shares, v.filename),
        egui::FontId::proportional(10.5),
        DIM,
    );
    resp
}

fn sidebar_nav_item(ui: &mut egui::Ui, title: &str, sub: &str, selected: bool) -> egui::Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 52.0), Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let selected_t = ui.ctx().animate_bool_with_time(
        egui::Id::new(("sidebar_nav_selected", title)),
        selected,
        0.18,
    );
    let hover_t = ui.ctx().animate_bool_with_time(
        egui::Id::new(("sidebar_nav_hover", title)),
        resp.hovered(),
        0.12,
    );
    let p = ui.painter();
    let rounding = Rounding::same(11.0);
    p.rect_filled(
        rect,
        rounding,
        Color32::from_rgba_unmultiplied(
            ACCENT_BG.r(),
            ACCENT_BG.g(),
            ACCENT_BG.b(),
            (selected_t * 235.0).round() as u8,
        ),
    );
    p.rect_filled(
        rect,
        rounding,
        Color32::from_rgba_unmultiplied(255, 255, 255, (hover_t * 10.0).round() as u8),
    );
    let (border, border_alpha) = if selected {
        (ACCENT, (selected_t * 210.0).round() as u8)
    } else {
        (BORDER_BRIGHT, (hover_t * 90.0).round() as u8)
    };
    p.rect_stroke(
        rect,
        rounding,
        Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(
                border.r(),
                border.g(),
                border.b(),
                border_alpha,
            ),
        ),
    );
    if selected_t > 0.0 {
        let bar = Rect::from_min_size(
            Pos2::new(rect.left() + 5.0, rect.center().y - 12.0),
            Vec2::new(3.0, 24.0),
        );
        p.rect_filled(
            bar,
            Rounding::same(2.0),
            Color32::from_rgba_unmultiplied(
                ACCENT_LIGHT.r(),
                ACCENT_LIGHT.g(),
                ACCENT_LIGHT.b(),
                (selected_t * 255.0).round() as u8,
            ),
        );
    }
    let tx = rect.left() + 12.0 + selected_t * 4.0;
    p.text(
        Pos2::new(tx, rect.top() + 17.0),
        egui::Align2::LEFT_CENTER,
        title,
        egui::FontId::proportional(13.0),
        if selected_t > 0.5 || resp.hovered() { TEXT } else { MUTED },
    );
    p.text(
        Pos2::new(tx, rect.top() + 36.0),
        egui::Align2::LEFT_CENTER,
        sub,
        egui::FontId::proportional(10.5),
        DIM,
    );
    resp
}

fn page_heading(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).strong().size(24.0).color(TEXT));
    ui.add_space(4.0);
    ui.label(RichText::new(subtitle).size(13.0).color(MUTED));
    ui.add_space(20.0);
}

fn flow_node(
    ui: &mut egui::Ui,
    width: f32,
    eyebrow: &str,
    title: &str,
    detail: &str,
    detail_color: Color32,
) {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 76.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        Rounding::same(12.0),
        if response.hovered() { CARD_ALT } else { BG_ELEV },
    );
    painter.rect_stroke(
        rect,
        Rounding::same(12.0),
        Stroke::new(
            1.0_f32,
            if response.hovered() {
                BORDER_BRIGHT
            } else {
                BORDER
            },
        ),
    );
    painter.rect_filled(
        Rect::from_min_size(rect.left_top(), Vec2::new(26.0, 2.0)),
        Rounding::same(1.0),
        ACCENT,
    );

    ui.allocate_new_ui(
        egui::UiBuilder::new()
            .max_rect(rect.shrink2(Vec2::new(8.0, 5.0)))
            .layout(Layout::top_down(Align::Center)),
        |ui| {
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(RichText::new(eyebrow).strong().size(9.0).color(ACCENT_LIGHT))
                    .truncate(),
            );
            ui.add(
                egui::Label::new(RichText::new(title).strong().size(12.0).color(TEXT)).truncate(),
            );
            ui.add(
                egui::Label::new(RichText::new(detail).size(10.0).color(detail_color)).truncate(),
            );
        },
    );
}

fn flow_arrow(ui: &mut egui::Ui) {
    ui.label(RichText::new("→").strong().size(15.0).color(ACCENT_LIGHT));
}

fn draw_progress_bar(ui: &mut egui::Ui, ratio: f32, color: Color32, label: &str) {
    let desired = Vec2::new(ui.available_width(), 24.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(8.0), BG_ELEV);
    p.rect_stroke(rect, Rounding::same(8.0), Stroke::new(1.0_f32, BORDER));
    let fill_w = (rect.width() * ratio.clamp(0.0, 1.0)).max(if ratio > 0.0 { 8.0 } else { 0.0 });
    let fill_rect = Rect::from_min_size(rect.min, Vec2::new(fill_w, rect.height()));
    p.rect_filled(fill_rect, Rounding::same(8.0), color.gamma_multiply(0.32));
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(11.5),
        TEXT,
    );
}

fn cipher_option_card(ui: &mut egui::Ui, title: &str, desc: &str, selected: bool) -> egui::Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 60.0), Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let bg = if selected {
        ACCENT_BG
    } else if resp.hovered() {
        CARD_ALT
    } else {
        BG_ELEV
    };
    let bd = if selected {
        ACCENT
    } else if resp.hovered() {
        BORDER_BRIGHT
    } else {
        BORDER
    };
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(10.0), bg);
    p.rect_stroke(rect, Rounding::same(10.0), Stroke::new(if selected { 1.5_f32 } else { 1.0_f32 }, bd));
    // Radyo dairesi
    let rc = Pos2::new(rect.left() + 20.0, rect.center().y);
    p.circle_stroke(rc, 7.0, Stroke::new(1.5_f32, if selected { ACCENT_LIGHT } else { DIM }));
    if selected {
        p.circle_filled(rc, 3.8, ACCENT_LIGHT);
    }
    p.text(
        Pos2::new(rect.left() + 38.0, rect.top() + 21.0),
        egui::Align2::LEFT_CENTER,
        title,
        egui::FontId::proportional(13.0),
        if selected { TEXT } else { MUTED },
    );
    p.text(
        Pos2::new(rect.left() + 38.0, rect.top() + 40.0),
        egui::Align2::LEFT_CENTER,
        desc,
        egui::FontId::proportional(11.0),
        DIM,
    );
    resp
}

fn primary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).strong().color(Color32::WHITE))
            .fill(ACCENT)
            .stroke(Stroke::new(1.0_f32, ACCENT_HOVER))
            .rounding(Rounding::same(10.0))
            .min_size(Vec2::new(0.0, 36.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn primary_button_sm(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).strong().size(12.0).color(Color32::WHITE))
            .fill(ACCENT)
            .stroke(Stroke::new(1.0_f32, ACCENT_HOVER))
            .rounding(Rounding::same(9.0))
            .min_size(Vec2::new(0.0, 30.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn full_width_primary_btn(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add_sized(
        [ui.available_width(), 40.0],
        egui::Button::new(RichText::new(label).strong().color(Color32::WHITE))
            .fill(ACCENT)
            .stroke(Stroke::new(1.0_f32, ACCENT_HOVER))
            .rounding(Rounding::same(10.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn full_width_btn(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add_sized(
        [ui.available_width(), 38.0],
        egui::Button::new(RichText::new(label).color(TEXT))
            .fill(CARD_ALT)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::same(10.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn full_width_colored_btn(
    ui: &mut egui::Ui,
    label: &str,
    bg: Color32,
    border: Color32,
    fg: Color32,
) -> egui::Response {
    ui.add_sized(
        [ui.available_width(), 38.0],
        egui::Button::new(RichText::new(label).strong().color(fg))
            .fill(bg)
            .stroke(Stroke::new(1.0_f32, border))
            .rounding(Rounding::same(10.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn colored_button(
    ui: &mut egui::Ui,
    label: &str,
    bg: Color32,
    border: Color32,
    fg: Color32,
) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).strong().size(12.0).color(fg))
            .fill(bg)
            .stroke(Stroke::new(1.0_f32, border))
            .rounding(Rounding::same(9.0))
            .min_size(Vec2::new(0.0, 32.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn status_badge(ui: &mut egui::Ui, label: &str, bg: Color32, border: Color32, fg: Color32) {
    Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(99.0))
        .inner_margin(Margin::symmetric(9.0, 3.0))
        .show(ui, |ui| {
            ui.label(RichText::new(label).strong().size(10.5).color(fg));
        });
}

fn kpi_card(ui: &mut egui::Ui, label: &str, value: &str, sub: &str, value_color: Color32) {
    Frame::none()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(Rounding::same(14.0))
        .inner_margin(Margin::same(16.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(90.0);
            ui.label(RichText::new(label).size(10.0).strong().color(DIM));
            ui.add_space(7.0);
            ui.add(egui::Label::new(RichText::new(value).strong().size(16.0).color(value_color)).truncate());
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(sub).size(10.5).color(MUTED)).truncate())
                .on_hover_text(sub);
        });
}

fn share_colors(available: bool, detail: &str) -> (Color32, Color32, Color32) {
    if available {
        (OK_BG, OK, OK_TEXT)
    } else if detail.to_lowercase().contains("kilit") || detail.to_lowercase().contains("emanet") {
        (WARN_BG, WARN, WARN_TEXT)
    } else {
        (ERR_BG, ERR, ERR_TEXT)
    }
}

fn fmt_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} byte")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.2} MB", n as f64 / (1024.0 * 1024.0))
    }
}

fn fmt_offset(secs: i64) -> String {
    if secs >= 86_400 {
        format!("{} gün", secs / 86_400)
    } else if secs >= 3_600 {
        format!("{} saat", secs / 3_600)
    } else if secs >= 60 {
        format!("{} dk", secs / 60)
    } else {
        format!("{secs} sn")
    }
}

fn short_iso(iso: &str) -> String {
    iso.replace('T', " ").chars().take(19).collect()
}

fn shorten_path(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s.to_string()
    } else {
        let tail: String = chars[chars.len() - (max_chars - 1)..].iter().collect();
        format!("…{tail}")
    }
}
