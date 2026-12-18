use crate::actions::open_location;
use crate::dialogs::{self, Dialog};
use crate::engine::{self, Busy, Engine, Msg, Phase, Shared};
use crate::history::History;
use crate::pipeline::ScanMode;
use crate::settings::{self, Settings};
use crate::theme;
use crate::view;
use crate::{i18n, tr};
use eframe::egui::{self, Align, Layout, RichText, Sense, Vec2};

pub struct Ui {
    pub tab: usize,
    pub dialog: Dialog,
}

pub struct App {
    engine: Engine,
    ui: Ui,
    logo: egui::TextureHandle,
    history: History,
    last_geometry: Option<[f32; 4]>,
    hide_frames: Option<u8>,
    #[cfg(windows)]
    tray: Option<crate::tray::Tray>,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        target: Option<String>,
        listener: Option<std::net::TcpListener>,
        background: bool,
    ) -> Self {
        let st = settings::load();
        theme::load_fonts(&cc.egui_ctx);
        theme::set_light(theme::resolve(&st.theme, &cc.egui_ctx));
        theme::apply(&cc.egui_ctx);
        i18n::set(&st.lang);
        let history = History::open_default();
        let (engine, tx) = engine::start(cc.egui_ctx.clone(), st, history.clone());
        if let Some(l) = listener {
            crate::instance::serve(l, tx.clone());
        }
        let image = crate::assets::logo_rgba();
        let logo = cc.egui_ctx.load_texture(
            "logo",
            egui::ColorImage::from_rgba_unmultiplied(
                [image.width() as usize, image.height() as usize],
                image.as_raw(),
            ),
            egui::TextureOptions::LINEAR,
        );
        #[cfg(windows)]
        let tray = crate::tray::Tray::new(&engine, &cc.egui_ctx);
        engine.send(Msg::DetectAll);
        if let Some(t) = target {
            engine.send(Msg::Request {
                mount: t,
                force: true,
            });
        }
        #[cfg(windows)]
        let hide_frames = (background && tray.is_some()).then_some(0);
        #[cfg(not(windows))]
        let hide_frames = background.then_some(0);
        App {
            hide_frames,
            engine,
            ui: Ui {
                tab: 0,
                dialog: Dialog::None,
            },
            logo,
            history,
            last_geometry: None,
            #[cfg(windows)]
            tray,
        }
    }

    fn quit(&self) -> ! {
        self.engine.shutdown();
        let st = self.engine.lock().settings.clone();
        settings::save(&st);
        std::process::exit(0)
    }

    fn save_geometry(&mut self, ctx: &egui::Context) {
        let g = ctx.input(|i| {
            let v = i.viewport();
            match (v.outer_rect, v.minimized, v.maximized) {
                (Some(r), Some(false) | None, Some(false) | None) => {
                    Some([r.min.x, r.min.y, r.width(), r.height()])
                }
                _ => None,
            }
        });
        if let Some(g) = g {
            self.last_geometry = Some(g);
        }
    }

    fn header(&mut self, ui: &mut egui::Ui, sh: &mut Shared, cmds: &mut Vec<Msg>) {
        ui.horizontal(|ui| {
            ui.image((self.logo.id(), Vec2::splat(34.0)));
            ui.vertical(|ui| {
                ui.label(RichText::new("UsbSentinel").size(18.0).strong());
                ui.label(RichText::new(&sh.status).color(theme::muted()).size(12.0));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button(tr!("btn_settings")).clicked() {
                    self.ui.dialog = Dialog::Settings(Box::new(sh.settings.clone()));
                }
                if ui.button(tr!("btn_journal")).clicked() {
                    self.ui.dialog = Dialog::Journal(self.history.devices());
                }
                if ui.button(tr!("btn_pick")).clicked() {
                    self.ui.dialog = dialogs::pick();
                }
                if ui.button(tr!("btn_image")).clicked() {
                    if let Some(file) = rfd::FileDialog::new()
                        .add_filter(tr!("image_filter"), crate::image::extensions())
                        .pick_file()
                    {
                        cmds.push(Msg::OpenImage(file.to_string_lossy().into_owned()));
                    }
                }
                if ui.button(tr!("btn_folder")).clicked() {
                    if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                        cmds.push(Msg::Request {
                            mount: dir
                                .to_string_lossy()
                                .trim_end_matches(['\\', '/'])
                                .to_string(),
                            force: true,
                        });
                    }
                }
                if ui.button(tr!("btn_detect")).clicked() {
                    cmds.push(Msg::DetectAll);
                }
                let cur = ScanMode::from_id(&sh.settings.scan_mode);
                egui::ComboBox::from_id_salt("scan_mode")
                    .selected_text(cur.short_label())
                    .show_ui(ui, |ui| {
                        for m in [ScanMode::Quick, ScanMode::Standard, ScanMode::Full] {
                            if ui.selectable_label(m == cur, m.label()).clicked() {
                                sh.settings.scan_mode = m.id().to_string();
                                settings::save(&sh.settings);
                            }
                        }
                    });
            });
        });
    }

    fn list(&mut self, ui: &mut egui::Ui, sh: &mut Shared) {
        if sh.entries.is_empty() {
            ui.add_space(20.0);
            ui.label(RichText::new(tr!("list_empty")).color(theme::muted()));
            return;
        }
        let mut select = None;
        for e in &sh.entries {
            let selected = sh.current.as_deref() == Some(e.mount.as_str());
            let (rect, resp) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 52.0), Sense::click());
            let p = ui.painter();
            if selected {
                p.rect_filled(rect, 6.0, theme::hover());
                p.rect_stroke(rect, 6.0, egui::Stroke::new(1.0_f32, theme::accent()));
            } else if resp.hovered() {
                p.rect_filled(rect, 6.0, theme::panel());
            }
            let color = e
                .report
                .as_ref()
                .map(|r| theme::level_color(r.level))
                .unwrap_or(theme::muted());
            p.circle_filled(rect.left_center() + Vec2::new(16.0, 0.0), 6.0, color);
            let name = e
                .device
                .as_ref()
                .map(|d| {
                    if !d.label.is_empty() {
                        d.label.clone()
                    } else {
                        d.model.clone()
                    }
                })
                .filter(|n| !n.is_empty())
                .unwrap_or_default();
            let title = if name.is_empty() {
                e.mount.clone()
            } else {
                format!("{} ({})", name, e.mount)
            };
            let sub = match (&e.phase, &e.report) {
                (_, Some(r)) => tr!("list_score", r.score, r.level.label()),
                (Phase::Waiting, _) => tr!("list_waiting"),
                (Phase::Queued, _) => tr!("list_queued"),
                (Phase::Running, _) => tr!("list_running", e.progress),
                (Phase::Failed(_), _) => tr!("list_failed"),
                _ => String::new(),
            };
            let p = p.with_clip_rect(egui::Rect::from_min_max(
                rect.min,
                egui::pos2(rect.max.x - 8.0, rect.max.y),
            ));
            let font = egui::FontId::proportional(13.0);
            p.text(
                rect.left_top() + Vec2::new(34.0, 10.0),
                egui::Align2::LEFT_TOP,
                title,
                font,
                theme::text(),
            );
            p.text(
                rect.left_top() + Vec2::new(34.0, 30.0),
                egui::Align2::LEFT_TOP,
                sub,
                egui::FontId::proportional(11.0),
                theme::muted(),
            );
            if resp.clicked() {
                select = Some(e.mount.clone());
            }
        }
        if let Some(m) = select {
            sh.current = Some(m);
        }
    }

    fn footer(&mut self, ui: &mut egui::Ui, sh: &mut Shared, cmds: &mut Vec<Msg>) {
        let note = sh.note.clone();
        let busy_cap = match &sh.busy {
            Some(Busy::Capacity { progress, .. }) => Some(*progress),
            _ => None,
        };
        let cur = sh.current_entry().map(|e| {
            (
                e.mount.clone(),
                e.phase.clone(),
                e.progress,
                e.stage.clone(),
                e.report.is_some(),
                e.report
                    .as_ref()
                    .is_some_and(|r| r.device.optical || r.device.read_only),
                e.device
                    .as_ref()
                    .is_some_and(|d| d.kind.is_virtual_source()),
            )
        });
        let progress_row =
            busy_cap.is_some() || !note.is_empty() || matches!(&cur, Some((_, Phase::Running, ..)));
        if progress_row {
            ui.horizontal(|ui| {
                if let Some(p) = busy_cap {
                    ui.add(
                        egui::ProgressBar::new(p as f32 / 100.0)
                            .desired_width(240.0)
                            .text(format!("{} %", p)),
                    );
                    if ui.button(tr!("btn_cancel")).clicked() {
                        cmds.push(Msg::CancelCapacity);
                    }
                } else if let Some((mount, Phase::Running, p, _, _, _, _)) = &cur {
                    ui.add(
                        egui::ProgressBar::new(*p as f32 / 100.0)
                            .desired_width(240.0)
                            .text(format!("{} %", p)),
                    );
                    if ui.button(tr!("btn_cancel")).clicked() {
                        cmds.push(Msg::CancelAudit(mount.clone()));
                    }
                }
                let line = match (&cur, busy_cap) {
                    (_, Some(_)) => note,
                    (Some((_, Phase::Running, _, stage, _, _, _)), _) => stage.clone(),
                    _ => note,
                };
                if !line.is_empty() {
                    ui.label(RichText::new(line).color(theme::muted()).size(12.0));
                }
            });
        }
        let Some((mount, phase, _, _, has_report, optical, folder)) = cur else {
            return;
        };
        let idle = sh.busy.is_none() && sh.ejecting.is_none();
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(idle && phase != Phase::Running, |ui| {
                if ui.button(tr!("btn_rescan")).clicked() {
                    cmds.push(Msg::Rescan(mount.clone()));
                }
            });
            if ui.button(tr!("btn_open")).clicked() {
                open_location(&mount, "");
            }
            if folder {
                if ui.button(tr!("btn_close_folder")).clicked() {
                    cmds.push(Msg::Removed(mount.clone()));
                }
            } else {
                ui.add_enabled_ui(idle, |ui| {
                    if ui.button(tr!("btn_eject")).clicked() {
                        cmds.push(Msg::Eject(mount.clone()));
                    }
                });
            }
            if has_report {
                if let Some(r) = sh.current_entry().and_then(|e| e.report.as_ref()) {
                    let d = &r.device;
                    if d.is_usb && !d.optical && d.disk_number.is_some() {
                        let suspect = r.level != crate::models::Level::Green && !d.read_only;
                        let text = RichText::new(crate::i18n::trn(if d.read_only {
                            "btn_readonly_off"
                        } else {
                            "btn_readonly_on"
                        }));
                        let text = if suspect {
                            text.color(theme::orange())
                        } else {
                            text
                        };
                        ui.add_enabled_ui(idle, |ui| {
                            if ui.button(text).clicked() {
                                cmds.push(Msg::SetReadOnly {
                                    mount: mount.clone(),
                                    on: !d.read_only,
                                });
                            }
                        });
                    }
                }
                let attention = sh
                    .current_entry()
                    .and_then(|e| e.report.as_ref())
                    .is_some_and(|r| {
                        crate::remedy_ui::needs_attention(
                            r.level,
                            r.device.optical,
                            r.device.has_virtual_cd,
                        )
                    });
                if attention {
                    ui.add_enabled_ui(idle, |ui| {
                        if ui
                            .button(RichText::new(tr!("btn_remedy")).color(theme::orange()))
                            .clicked()
                        {
                            self.ui.dialog = Dialog::Remedy(mount.clone());
                        }
                    });
                }
                ui.add_enabled_ui(idle && !optical && !folder, |ui| {
                    if ui.button(tr!("btn_capacity")).clicked() {
                        self.ui.dialog = Dialog::Capacity(mount.clone(), 1);
                    }
                    if ui.button(tr!("btn_clean")).clicked() {
                        self.ui.dialog = Dialog::CleanChoice(mount.clone());
                    }
                });
                let mut exported: Option<(std::path::PathBuf, std::io::Result<()>)> = None;
                let mut to_verify = false;
                ui.menu_button(tr!("btn_export"), |ui| {
                    if let Some(r) = sh.current_entry().and_then(|e| e.report.as_ref()) {
                        let stem =
                            format!("UsbSentinel_{}", r.generated_at.replace([':', 'T'], "-"));
                        for (label, ext) in [("PDF", "pdf"), ("HTML", "html"), ("JSON", "json")] {
                            if ui.button(label).clicked() {
                                if let Some(p) = rfd::FileDialog::new()
                                    .set_file_name(format!("{}.{}", stem, ext))
                                    .add_filter(label, &[ext])
                                    .save_file()
                                {
                                    let res = match ext {
                                        "pdf" => crate::report::export_pdf(r, &p),
                                        "html" => crate::report::export_html(r, &p),
                                        _ => crate::report::export_json(r, &p),
                                    };
                                    exported = Some((p, res));
                                }
                                ui.close_menu();
                            }
                        }
                        if ui.button(tr!("export_copy")).clicked() {
                            ui.ctx().copy_text(crate::report::summary_text(r));
                            ui.close_menu();
                        }
                        ui.separator();
                    }
                    if ui.button(tr!("export_verify")).clicked() {
                        to_verify = true;
                        ui.close_menu();
                    }
                });
                if let Some((path, res)) = exported {
                    sh.popups.push(crate::seal::sealed_popup(&path, res));
                }
                if to_verify {
                    if let Some(p) = rfd::FileDialog::new().pick_file() {
                        sh.popups.push(crate::seal::verified_popup(&p));
                    }
                }
            }
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let light = theme::resolve(&self.engine.lock().settings.theme, ctx);
        if light != theme::is_light() {
            theme::set_light(light);
            theme::apply(ctx);
        }
        self.save_geometry(ctx);
        if let Some(frames) = self.hide_frames {
            if frames >= 1 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.hide_frames = None;
            } else {
                self.hide_frames = Some(frames + 1);
                ctx.request_repaint();
            }
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            let to_tray = self.engine.lock().settings.tray_on_close && cfg!(windows);
            if to_tray {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            } else {
                if let Some(g) = self.last_geometry {
                    self.engine.lock().settings.window = Some(g);
                }
                self.quit();
            }
        }
        for f in ctx.input(|i| i.raw.dropped_files.clone()) {
            if let Some(p) = f.path {
                let s = p.to_string_lossy().to_string();
                let s = s.trim_start_matches(r"\\?\").to_string();
                if p.is_file() && crate::image::supported(&p) {
                    self.engine.send(Msg::OpenImage(s));
                } else if p.is_dir() && s.trim_end_matches(['\\', '/']).len() > 2 {
                    self.engine.send(Msg::Request {
                        mount: s.trim_end_matches(['\\', '/']).to_string(),
                        force: true,
                    });
                } else if s.len() >= 2 && s.as_bytes()[1] == b':' {
                    self.engine.send(Msg::Request {
                        mount: s[..2].to_string(),
                        force: true,
                    });
                }
            }
        }
        let mut cmds: Vec<Msg> = Vec::new();
        let mut popup = None;
        let mut update = None;
        let request;
        {
            let engine = self.engine.clone();
            let mut sh = engine.lock();
            request = sh.ui_request.take();
            if self.ui.dialog.is_none() {
                update = sh.update_offer.take();
            }
            if self.ui.dialog.is_none() && !sh.popups.is_empty() {
                popup = Some(sh.popups.remove(0));
            }
            egui::TopBottomPanel::top("header")
                .frame(egui::Frame::none().fill(theme::panel()).inner_margin(12.0))
                .show(ctx, |ui| self.header(ui, &mut sh, &mut cmds));
            egui::TopBottomPanel::bottom("footer")
                .frame(egui::Frame::none().fill(theme::panel()).inner_margin(10.0))
                .show(ctx, |ui| self.footer(ui, &mut sh, &mut cmds));
            egui::SidePanel::left("list")
                .exact_width(250.0)
                .resizable(false)
                .frame(egui::Frame::none().fill(theme::bg()).inner_margin(8.0))
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| self.list(ui, &mut sh));
                });
            egui::CentralPanel::default()
                .frame(egui::Frame::none().fill(theme::bg()).inner_margin(14.0))
                .show(ctx, |ui| {
                    view::show(ui, &mut sh, &mut self.ui, &mut cmds);
                });
        }
        if let Some(req) = request {
            self.open_request(req);
        }
        if let Some(info) = update {
            self.ui.dialog = Dialog::Update(info);
        }
        if let Some(p) = popup {
            self.ui.dialog = Dialog::Message(p);
        }
        let mut settings_changed = None;
        dialogs::show(
            ctx,
            &mut self.ui.dialog,
            &self.engine,
            &self.history,
            &mut cmds,
            &mut settings_changed,
        );
        if let Some(new) = settings_changed {
            self.apply_settings(new);
        }
        for c in cmds {
            self.engine.send(c);
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(500));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.engine.shutdown();
        let mut st = self.engine.lock().settings.clone();
        if let Some(g) = self.last_geometry {
            st.window = Some(g);
        }
        settings::save(&st);
    }
}

impl App {
    fn open_request(&mut self, req: engine::UiRequest) {
        self.ui.dialog = match req {
            engine::UiRequest::Pick => dialogs::pick(),
            engine::UiRequest::Journal => Dialog::Journal(self.history.devices()),
            engine::UiRequest::Settings => {
                Dialog::Settings(Box::new(self.engine.lock().settings.clone()))
            }
        };
    }

    fn apply_settings(&mut self, mut new: Settings) {
        let old = self.engine.lock().settings.clone();
        new.window = old.window;
        new.disabled = old.disabled;
        if new.lang != old.lang {
            i18n::set(&new.lang);
        }
        settings::save(&new);
        #[cfg(windows)]
        if let Some(t) = &self.tray {
            t.set_auto(new.auto_audit);
        }
        self.engine.lock().settings = new;
    }
}
