use crate::cleanup::propose_actions;
use crate::dialogs::Dialog;
use crate::engine::{Engine, Msg};
use crate::models::Level;
use crate::policy;
use crate::remedy::{bare_letter, vendor_url, Remedy};
use crate::theme;
use crate::tr;
use crate::volumes::is_system_volume;
use eframe::egui::{self, Align2, RichText};

struct View {
    level: Level,
    is_usb: bool,
    optical: bool,
    read_only: bool,
    disk_number: Option<i64>,
    cd_letter: Option<String>,
    cd_instance: String,
    vendor: String,
    product: String,
    keyboard: bool,
    files: usize,
}

fn view(engine: &Engine, mount: &str) -> Option<View> {
    let sh = engine.lock();
    let r = sh.entry(mount)?.report.as_ref()?;
    let d = &r.device;
    let cd_letter = if d.optical {
        Some(bare_letter(mount))
    } else {
        d.cd_letters.first().map(|l| bare_letter(l))
    };
    Some(View {
        level: r.level,
        is_usb: d.is_usb,
        optical: d.optical,
        read_only: d.read_only,
        disk_number: d.disk_number,
        cd_letter,
        cd_instance: d.cd_instance.clone(),
        vendor: d.vendor_id.clone(),
        product: d.product_id.clone(),
        keyboard: d.hid_interfaces.iter().any(|x| x.starts_with("Keyboard")),
        files: propose_actions(mount, &r.scan.findings).len(),
    })
}

fn row(ui: &mut egui::Ui, title: String, hint: String, enabled: bool) -> bool {
    let mut clicked = false;
    ui.add_space(4.0);
    ui.add_enabled_ui(enabled, |ui| {
        clicked = ui.button(title).clicked();
    });
    ui.label(RichText::new(hint).color(theme::muted()).size(12.0));
    clicked
}

pub fn needs_attention(level: Level, optical: bool, has_virtual_cd: bool) -> bool {
    level != Level::Green || optical || has_virtual_cd
}

pub fn show(
    ctx: &egui::Context,
    mount: &str,
    engine: &Engine,
    cmds: &mut Vec<Msg>,
    next: &mut Option<Dialog>,
) -> bool {
    let Some(v) = view(engine, mount) else {
        return false;
    };
    let mut open = true;
    let windows = cfg!(windows);
    egui::Window::new(tr!("remedy_title"))
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .min_width(460.0)
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .max_height(520.0)
                .show(ui, |ui| {
                    let intro = match v.level {
                        Level::Red => "remedy_intro_red",
                        Level::Orange => "remedy_intro_orange",
                        Level::Green => "remedy_intro_green",
                    };
                    ui.add(egui::Label::new(crate::i18n::trn(intro)).wrap());
                    if let Some(letter) = v.cd_letter.clone().filter(|_| v.is_usb) {
                        ui.add_space(8.0);
                        ui.label(RichText::new(tr!("remedy_cd_section", letter)).strong());
                        ui.add(
                            egui::Label::new(
                                RichText::new(tr!("remedy_cd_explain")).color(theme::muted()),
                            )
                            .wrap(),
                        );
                        let can_disable = windows && !v.cd_instance.is_empty();
                        if row(
                            ui,
                            tr!("remedy_cd_disable"),
                            tr!("remedy_cd_disable_hint"),
                            can_disable,
                        ) {
                            cmds.push(Msg::Remedy(Remedy::DisableCd {
                                instance: v.cd_instance.clone(),
                                label: format!("{}:", letter),
                            }));
                            open = false;
                        }
                        if row(
                            ui,
                            tr!("remedy_cd_letter", letter),
                            tr!("remedy_cd_letter_hint"),
                            windows,
                        ) {
                            cmds.push(Msg::Remedy(Remedy::RemoveLetter {
                                letter: letter.clone(),
                            }));
                            open = false;
                        }
                        if row(
                            ui,
                            tr!("remedy_cd_eject"),
                            tr!("remedy_cd_eject_hint"),
                            windows,
                        ) {
                            cmds.push(Msg::Remedy(Remedy::EjectMedia {
                                letter: letter.clone(),
                            }));
                            open = false;
                        }
                        let blocked = policy::autorun_blocked();
                        if row(
                            ui,
                            tr!("remedy_autorun"),
                            crate::i18n::trn(if blocked {
                                "remedy_autorun_already"
                            } else {
                                "remedy_autorun_hint"
                            }),
                            windows && !blocked,
                        ) {
                            cmds.push(Msg::Remedy(Remedy::Autorun(true)));
                            open = false;
                        }
                        let url = vendor_url(&v.vendor, &v.product);
                        if row(
                            ui,
                            tr!("remedy_cd_vendor"),
                            tr!("remedy_cd_vendor_hint"),
                            windows && url.is_some(),
                        ) {
                            #[cfg(windows)]
                            if let Some(url) = &url {
                                crate::selfupdate::open_page(url);
                            }
                        }
                    }
                    if v.keyboard && v.is_usb {
                        ui.add_space(8.0);
                        if row(
                            ui,
                            tr!("remedy_hid_disable"),
                            tr!("remedy_hid_hint"),
                            windows && !v.vendor.is_empty(),
                        ) {
                            cmds.push(Msg::Remedy(Remedy::DisableHid {
                                vendor: v.vendor.clone(),
                                product: v.product.clone(),
                            }));
                            open = false;
                        }
                    }
                    if v.files > 0 {
                        ui.add_space(8.0);
                        if row(
                            ui,
                            tr!("remedy_files", v.files),
                            tr!("remedy_files_hint"),
                            true,
                        ) {
                            *next = Some(Dialog::CleanChoice(mount.to_string()));
                            open = false;
                        }
                    }
                    if v.is_usb && !v.optical && v.disk_number.is_some() && v.level != Level::Green
                    {
                        ui.add_space(8.0);
                        if row(
                            ui,
                            crate::i18n::trn(if v.read_only {
                                "btn_readonly_off"
                            } else {
                                "btn_readonly_on"
                            }),
                            tr!("remedy_readonly_hint"),
                            windows,
                        ) {
                            cmds.push(Msg::SetReadOnly {
                                mount: mount.to_string(),
                                on: !v.read_only,
                            });
                            open = false;
                        }
                    }
                    if v.level != Level::Green || v.optical {
                        ui.add_space(8.0);
                        if row(
                            ui,
                            tr!("remedy_defender"),
                            tr!("remedy_defender_hint"),
                            windows,
                        ) {
                            cmds.push(Msg::Defender(mount.to_string()));
                            open = false;
                        }
                    }
                    if v.is_usb
                        && !v.optical
                        && v.level == Level::Red
                        && windows
                        && !is_system_volume(mount)
                    {
                        ui.add_space(8.0);
                        if row(ui, tr!("remedy_format"), tr!("remedy_format_hint"), true) {
                            *next = Some(Dialog::Reformat {
                                mount: mount.to_string(),
                                fs: "exFAT".into(),
                                label: String::new(),
                                letter: String::new(),
                                ack: false,
                            });
                            open = false;
                        }
                    }
                    ui.add_space(10.0);
                    if ui.button(tr!("btn_close")).clicked() {
                        open = false;
                    }
                });
        });
    open
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_button_shows_for_problems_and_virtual_cds_only() {
        assert!(!needs_attention(Level::Green, false, false));
        assert!(needs_attention(Level::Orange, false, false));
        assert!(needs_attention(Level::Green, true, false));
        assert!(needs_attention(Level::Green, false, true));
    }
}
