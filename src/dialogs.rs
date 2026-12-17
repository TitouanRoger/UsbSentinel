use crate::autostart;
use crate::cleanup::{propose_actions, Action, ActionKind};
use crate::engine::{Engine, Msg, Popup};
use crate::history::{DeviceRow, History};
use crate::i18n;
use crate::models::Level;
use crate::policy::{self, Mode};
use crate::reformat::{sanitize_label, validate, ALLOWED_FS};
use crate::remedy::Remedy;
use crate::settings::Settings;
use crate::theme;
use crate::tr;
use crate::util::{fmt_gb, fmt_size};
use crate::volumes::{is_system_volume, Volume};
use eframe::egui::{self, Align2, RichText};

pub enum Dialog {
    None,
    Message(Popup),
    Pick(Vec<Volume>),
    Settings(Box<Settings>),
    Journal(Vec<DeviceRow>),
    Update(crate::selfupdate::Info),
    Capacity(String, usize),
    CleanChoice(String),
    Remedy(String),
    Policy {
        mode: Mode,
        autorun: bool,
        ack: bool,
    },
    Cleanup {
        mount: String,
        actions: Vec<Action>,
        checked: Vec<bool>,
    },
    Reformat {
        mount: String,
        fs: String,
        label: String,
        letter: String,
        ack: bool,
    },
}

pub fn policy() -> Dialog {
    Dialog::Policy {
        mode: policy::current(),
        autorun: policy::autorun_blocked(),
        ack: false,
    }
}

pub fn pick() -> Dialog {
    Dialog::Pick(
        crate::volumes::list()
            .into_iter()
            .filter(|v| !is_system_volume(&v.mount))
            .collect(),
    )
}

impl Dialog {
    pub fn is_none(&self) -> bool {
        matches!(self, Dialog::None)
    }
}

fn window(title: String, width: f32) -> egui::Window<'static> {
    egui::Window::new(title)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .min_width(width)
}

pub fn show(
    ctx: &egui::Context,
    dialog: &mut Dialog,
    engine: &Engine,
    history: &History,
    cmds: &mut Vec<Msg>,
    settings_out: &mut Option<Settings>,
) {
    let mut d = std::mem::replace(dialog, Dialog::None);
    let mut next: Option<Dialog> = None;
    let keep = match &mut d {
        Dialog::None => false,
        Dialog::Message(p) => {
            let mut open = true;
            window(p.title.clone(), 380.0).show(ctx, |ui| {
                ui.add(
                    egui::Label::new(RichText::new(&p.body).color(if p.warning {
                        theme::orange()
                    } else {
                        theme::text()
                    }))
                    .wrap(),
                );
                ui.add_space(8.0);
                if ui.button(tr!("btn_ok")).clicked() {
                    open = false;
                }
            });
            open
        }
        Dialog::Pick(vols) => {
            let mut open = true;
            window(tr!("pick_title"), 360.0).show(ctx, |ui| {
                if vols.is_empty() {
                    ui.label(tr!("pick_none"));
                }
                for v in vols.iter() {
                    let text = format!("{}  {}  ({})", v.mount, v.label, fmt_size(v.total));
                    if ui.button(text).clicked() {
                        cmds.push(Msg::Request {
                            mount: v.mount.trim_end_matches('\\').to_string(),
                            force: true,
                        });
                        open = false;
                    }
                }
                ui.add_space(6.0);
                if ui.button(tr!("btn_close")).clicked() {
                    open = false;
                }
            });
            open
        }
        Dialog::Settings(s) => {
            let mut open = true;
            window(tr!("settings_title"), 420.0).show(ctx, |ui| {
                ui.checkbox(&mut s.auto_audit, tr!("set_auto_audit"));
                ui.checkbox(&mut s.check_updates, tr!("set_check_updates"));
                ui.checkbox(&mut s.notifications, tr!("set_notifications"));
                ui.add_enabled_ui(s.notifications, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(tr!("set_notify_mode"));
                        ui.radio_value(
                            &mut s.notify_mode,
                            "always".to_string(),
                            tr!("set_notify_always"),
                        );
                        ui.radio_value(
                            &mut s.notify_mode,
                            "problems".to_string(),
                            tr!("set_notify_problems"),
                        );
                    });
                });
                ui.checkbox(&mut s.tray_on_close, tr!("set_tray"));
                if autostart::supported() {
                    let mut on = autostart::is_enabled();
                    if ui.checkbox(&mut on, tr!("set_autostart")).changed() {
                        let _ = autostart::set_enabled(on);
                    }
                }
                ui.checkbox(&mut s.signatures, tr!("set_signatures"));
                ui.checkbox(&mut s.virustotal, tr!("set_virustotal"));
                ui.add_enabled_ui(s.virustotal, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(tr!("set_vt_key"));
                        ui.add(
                            egui::TextEdit::singleline(&mut s.vt_key)
                                .password(true)
                                .desired_width(220.0),
                        );
                    });
                    ui.label(
                        RichText::new(tr!("set_vt_hint"))
                            .color(theme::muted())
                            .size(12.0),
                    );
                });
                ui.checkbox(&mut s.defender_scan, tr!("set_defender"));
                ui.add_enabled_ui(s.defender_scan, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(tr!("set_defender_timeout"));
                        egui::ComboBox::from_id_salt("def_timeout")
                            .selected_text(format!("{} min", s.defender_timeout))
                            .show_ui(ui, |ui| {
                                for m in [5u64, 10, 30, 60] {
                                    ui.selectable_value(
                                        &mut s.defender_timeout,
                                        m,
                                        format!("{} min", m),
                                    );
                                }
                            });
                    });
                });
                ui.horizontal(|ui| {
                    ui.label(tr!("set_bench_size"));
                    let name = |mb: u64| match mb {
                        50 => tr!("bench_50"),
                        256 => tr!("bench_256"),
                        1024 => tr!("bench_1024"),
                        other => format!("{} {}", other, tr!("unit_mb")),
                    };
                    egui::ComboBox::from_id_salt("bench_mb")
                        .selected_text(name(s.bench_mb))
                        .show_ui(ui, |ui| {
                            for mb in [50u64, 256, 1024] {
                                ui.selectable_value(&mut s.bench_mb, mb, name(mb));
                            }
                        });
                });
                ui.label(
                    RichText::new(tr!("set_note"))
                        .color(theme::muted())
                        .size(12.0),
                );
                ui.horizontal(|ui| {
                    ui.label(tr!("set_theme"));
                    let name = |code: &str| match code {
                        "light" => tr!("set_theme_light"),
                        "system" => tr!("set_theme_system"),
                        _ => tr!("set_theme_dark"),
                    };
                    egui::ComboBox::from_id_salt("theme")
                        .selected_text(name(&s.theme))
                        .show_ui(ui, |ui| {
                            for code in ["dark", "light", "system"] {
                                ui.selectable_value(&mut s.theme, code.to_string(), name(code));
                            }
                        });
                });
                ui.horizontal(|ui| {
                    ui.label(tr!("set_language"));
                    egui::ComboBox::from_id_salt("lang")
                        .selected_text(
                            i18n::available()
                                .iter()
                                .find(|(c, _)| *c == s.lang)
                                .map(|(_, n)| n.clone())
                                .unwrap_or_default(),
                        )
                        .show_ui(ui, |ui| {
                            for (code, name) in i18n::available() {
                                ui.selectable_value(&mut s.lang, code.to_string(), name);
                            }
                        });
                });
                let disabled = engine.lock().settings.disabled.clone();
                if !disabled.is_empty() {
                    ui.separator();
                    ui.label(RichText::new(tr!("set_disabled_title")).strong());
                    for item in disabled {
                        ui.horizontal(|ui| {
                            ui.label(&item.label);
                            if ui.button(tr!("btn_restore")).clicked() {
                                cmds.push(Msg::Remedy(Remedy::Restore(item.clone())));
                                open = false;
                            }
                        });
                    }
                }
                ui.separator();
                if ui.button(tr!("set_policy")).clicked() {
                    *settings_out = Some((**s).clone());
                    next = Some(policy());
                    open = false;
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(tr!("btn_save")).clicked() {
                        *settings_out = Some((**s).clone());
                        open = false;
                    }
                    if ui.button(tr!("btn_cancel")).clicked() {
                        open = false;
                    }
                });
            });
            open
        }
        Dialog::Update(info) => {
            let mut open = true;
            let auto = cfg!(windows) && info.asset.is_some();
            window(tr!("update_title"), 380.0).show(ctx, |ui| {
                ui.add(
                    egui::Label::new(tr!(
                        "update_body",
                        info.tag,
                        env!("CARGO_PKG_VERSION"),
                        i18n::trn(if auto {
                            "update_ask_install"
                        } else {
                            "update_ask_page"
                        })
                    ))
                    .wrap(),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(i18n::trn(if auto {
                            "update_install"
                        } else {
                            "update_open"
                        }))
                        .clicked()
                    {
                        if auto {
                            cmds.push(Msg::SelfUpdate(info.clone()));
                        } else {
                            #[cfg(windows)]
                            crate::selfupdate::open_page(&info.page);
                        }
                        open = false;
                    }
                    if ui.button(tr!("update_later")).clicked() {
                        open = false;
                    }
                });
            });
            open
        }
        Dialog::Journal(rows) => {
            let mut open = true;
            let mut delete = None;
            window(tr!("journal_title"), 640.0).show(ctx, |ui| {
                if rows.is_empty() {
                    ui.label(tr!("journal_empty"));
                }
                egui::ScrollArea::vertical()
                    .max_height(360.0)
                    .show(ui, |ui| {
                        egui::Grid::new("journal")
                            .striped(true)
                            .spacing([16.0, 6.0])
                            .show(ui, |ui| {
                                for r in rows.iter() {
                                    let name = if r.model.is_empty() {
                                        r.label.clone()
                                    } else {
                                        r.model.clone()
                                    };
                                    ui.label(name);
                                    ui.label(format!("{} {}", r.kind, r.serial));
                                    ui.label(&r.vidpid);
                                    ui.label(tr!(
                                        "journal_seen",
                                        r.first_seen.replace('T', " "),
                                        r.last_seen.replace('T', " ")
                                    ));
                                    ui.label(tr!("journal_audits", r.audits));
                                    if let (Some(s), Some(l)) = (r.last_score, &r.last_level) {
                                        ui.colored_label(
                                            theme::level_color(Level::from_id(l)),
                                            s.to_string(),
                                        );
                                    } else {
                                        ui.label("—");
                                    }
                                    if ui.small_button(tr!("btn_forget")).clicked() {
                                        delete = Some(r.key.clone());
                                    }
                                    ui.end_row();
                                }
                            });
                    });
                if ui.button(tr!("btn_close")).clicked() {
                    open = false;
                }
            });
            if let Some(k) = delete {
                history.delete_device(&k);
                *rows = history.devices();
            }
            open
        }
        Dialog::Capacity(mount, choice) => {
            let mut open = true;
            let (free, w, r) = engine
                .lock()
                .entry(mount)
                .and_then(|e| {
                    e.report
                        .as_ref()
                        .map(|r| (r.device.free, r.bench.write_mbps, r.bench.read_mbps))
                })
                .unwrap_or((0, 0.0, 0.0));
            let usable = free.saturating_sub(64 << 20);
            let options: [(String, u64); 4] = [
                (tr!("cap_quick"), (1u64 << 30).min(usable)),
                (tr!("cap_25"), usable / 4),
                (tr!("cap_50"), usable / 2),
                (tr!("cap_full"), usable),
            ];
            window(tr!("cap_title"), 520.0).show(ctx, |ui| {
                ui.add(egui::Label::new(tr!("cap_explain")).wrap());
                ui.add_space(6.0);
                egui::ComboBox::from_id_salt("cap_choice")
                    .width(460.0)
                    .selected_text(options[*choice].0.clone())
                    .show_ui(ui, |ui| {
                        for (i, (label, _)) in options.iter().enumerate() {
                            ui.selectable_value(choice, i, label);
                        }
                    });
                let size = options[*choice].1;
                let (w, r) = (w.max(5.0), r.max(5.0));
                let mb = size as f64 / 1_048_576.0;
                let secs = mb / w + mb / r;
                let duration = if secs > 5400.0 {
                    format!("{:.1} h", secs / 3600.0)
                } else {
                    format!("{} min", (secs / 60.0).round().max(1.0))
                };
                ui.label(
                    RichText::new(tr!("cap_estimate", fmt_gb(size, 1), duration))
                        .color(theme::muted())
                        .size(12.0),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(size >= 4 << 20, egui::Button::new(tr!("btn_start_test")))
                        .clicked()
                    {
                        cmds.push(Msg::StartCapacity {
                            mount: mount.clone(),
                            target: size,
                        });
                        open = false;
                    }
                    if ui.button(tr!("btn_cancel")).clicked() {
                        open = false;
                    }
                });
            });
            open
        }
        Dialog::CleanChoice(mount) => {
            let mut open = true;
            let (count, can_format) = engine
                .lock()
                .entry(mount)
                .and_then(|e| {
                    e.report.as_ref().map(|r| {
                        (
                            propose_actions(mount, &r.scan.findings).len(),
                            r.device.is_usb
                                && !r.device.optical
                                && !is_system_volume(mount)
                                && cfg!(windows),
                        )
                    })
                })
                .unwrap_or((0, false));
            window(tr!("clean_title"), 420.0).show(ctx, |ui| {
                ui.add(egui::Label::new(tr!("clean_explain")).wrap());
                if count == 0 && !can_format {
                    ui.label(RichText::new(tr!("clean_nothing")).color(theme::muted()));
                }
                ui.add_space(6.0);
                if ui
                    .add_enabled(count > 0, egui::Button::new(tr!("clean_guided", count)))
                    .clicked()
                {
                    let actions = engine
                        .lock()
                        .entry(mount)
                        .and_then(|e| {
                            e.report
                                .as_ref()
                                .map(|r| propose_actions(mount, &r.scan.findings))
                        })
                        .unwrap_or_default();
                    if actions.is_empty() {
                        next = Some(Dialog::Message(Popup {
                            title: tr!("clean_title"),
                            body: tr!("clean_nothing"),
                            warning: false,
                        }));
                    } else {
                        let checked = vec![true; actions.len()];
                        next = Some(Dialog::Cleanup {
                            mount: mount.clone(),
                            actions,
                            checked,
                        });
                    }
                    open = false;
                }
                if ui
                    .add_enabled(can_format, egui::Button::new(tr!("clean_reformat")))
                    .clicked()
                {
                    next = Some(Dialog::Reformat {
                        mount: mount.clone(),
                        fs: "exFAT".into(),
                        label: String::new(),
                        letter: String::new(),
                        ack: false,
                    });
                    open = false;
                }
                if ui.button(tr!("btn_cancel")).clicked() {
                    open = false;
                }
            });
            open
        }
        Dialog::Remedy(mount) => crate::remedy_ui::show(ctx, mount, engine, cmds, &mut next),
        Dialog::Policy { mode, autorun, ack } => {
            let mut open = true;
            window(tr!("policy_title"), 440.0).show(ctx, |ui| {
                ui.add(egui::Label::new(tr!("policy_explain")).wrap());
                ui.add_space(6.0);
                ui.radio_value(mode, Mode::Allow, tr!("policy_allow"));
                ui.radio_value(mode, Mode::ReadOnly, tr!("policy_readonly"));
                ui.radio_value(mode, Mode::Block, tr!("policy_block"));
                ui.checkbox(autorun, tr!("policy_autorun"));
                if *mode == Mode::Block {
                    ui.checkbox(ack, tr!("policy_ack"));
                }
                ui.add(
                    egui::Label::new(
                        RichText::new(tr!("policy_note"))
                            .color(theme::muted())
                            .size(12.0),
                    )
                    .wrap(),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let ready = cfg!(windows) && (*mode != Mode::Block || *ack);
                    if ui
                        .add_enabled(ready, egui::Button::new(tr!("policy_apply")))
                        .clicked()
                    {
                        cmds.push(Msg::ApplyPolicy {
                            mode: *mode,
                            autorun: *autorun,
                        });
                        open = false;
                    }
                    if ui.button(tr!("btn_cancel")).clicked() {
                        open = false;
                    }
                });
            });
            open
        }
        Dialog::Cleanup {
            mount,
            actions,
            checked,
        } => {
            let mut open = true;
            window(tr!("cleanup_title"), 520.0).show(ctx, |ui| {
                ui.add(
                    egui::Label::new(RichText::new(tr!("cleanup_warning")).color(theme::orange()))
                        .wrap(),
                );
                egui::ScrollArea::vertical()
                    .max_height(300.0)
                    .show(ui, |ui| {
                        for (a, c) in actions.iter().zip(checked.iter_mut()) {
                            let color = if a.kind == ActionKind::Delete {
                                theme::red()
                            } else {
                                theme::text()
                            };
                            ui.checkbox(c, RichText::new(a.label.render()).color(color));
                        }
                    });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            checked.iter().any(|c| *c),
                            egui::Button::new(tr!("btn_apply")),
                        )
                        .clicked()
                    {
                        let selected: Vec<Action> = actions
                            .iter()
                            .zip(checked.iter())
                            .filter(|(_, c)| **c)
                            .map(|(a, _)| a.clone())
                            .collect();
                        cmds.push(Msg::ApplyCleanup {
                            mount: mount.clone(),
                            actions: selected,
                        });
                        open = false;
                    }
                    if ui.button(tr!("btn_cancel")).clicked() {
                        open = false;
                    }
                });
            });
            open
        }
        Dialog::Reformat {
            mount,
            fs,
            label,
            letter,
            ack,
        } => {
            let mut open = true;
            let info = engine
                .lock()
                .entry(mount)
                .and_then(|e| e.report.as_ref().map(|r| (r.device.is_usb, r.device.total)));
            let (is_usb, size) = info.unwrap_or((false, 0));
            let expected = mount
                .chars()
                .next()
                .map(|c| c.to_ascii_uppercase().to_string())
                .unwrap_or_default();
            window(tr!("fmt_title"), 440.0).show(ctx, |ui| {
                ui.add(
                    egui::Label::new(RichText::new(tr!("fmt_warning", mount)).color(theme::red()))
                        .wrap(),
                );
                ui.horizontal(|ui| {
                    ui.label(tr!("fmt_fs"));
                    for f in ALLOWED_FS {
                        ui.radio_value(fs, f.to_string(), f);
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(tr!("fmt_label"));
                    ui.text_edit_singleline(label);
                });
                ui.checkbox(ack, tr!("fmt_ack"));
                ui.horizontal(|ui| {
                    ui.label(tr!("fmt_type_letter", expected));
                    ui.add(egui::TextEdit::singleline(letter).desired_width(40.0));
                });
                let problem = validate(mount, is_usb, fs, size, is_system_volume(mount));
                if let Some(p) = &problem {
                    ui.colored_label(theme::orange(), p);
                }
                let ready =
                    problem.is_none() && *ack && letter.trim().eq_ignore_ascii_case(&expected);
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(ready, egui::Button::new(tr!("btn_format")))
                        .clicked()
                    {
                        cmds.push(Msg::Reformat {
                            mount: mount.clone(),
                            fs: fs.clone(),
                            label: sanitize_label(label, fs),
                        });
                        open = false;
                    }
                    if ui.button(tr!("btn_cancel")).clicked() {
                        open = false;
                    }
                });
            });
            open
        }
    };
    *dialog = match (keep, next) {
        (_, Some(n)) => n,
        (true, None) => d,
        (false, None) => Dialog::None,
    };
}
