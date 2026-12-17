use crate::actions::open_location;
use crate::app::Ui;
use crate::engine::{Entry, Msg, Phase, Shared};
use crate::models::{
    shown_path, AuditReport, Severity, SpeedGrade, PATH_DEVICE, PATH_ROOT, PATH_SEVERAL,
};
use crate::report::comparison_text;
use crate::theme;
use crate::tr;
use crate::util::{fmt_gb, fmt_mbps, fmt_size};
use eframe::egui::{self, Align2, Color32, FontId, RichText, Sense, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};

pub fn show(ui: &mut egui::Ui, sh: &mut Shared, st: &mut Ui, cmds: &mut Vec<Msg>) {
    let Some(e) = sh.current_entry() else {
        ui.centered_and_justified(|ui| {
            ui.label(
                RichText::new(tr!("empty_hint"))
                    .color(theme::muted())
                    .size(15.0),
            )
        });
        return;
    };
    match &e.report {
        Some(r) => {
            egui::ScrollArea::vertical()
                .auto_shrink([false; 2])
                .show(ui, |ui| report_page(ui, e, r, st));
        }
        None => pending(ui, e, cmds),
    }
}

fn pending(ui: &mut egui::Ui, e: &Entry, cmds: &mut Vec<Msg>) {
    ui.add_space(30.0);
    ui.label(RichText::new(&e.mount).size(22.0).strong());
    if let Some(d) = &e.device {
        ui.label(RichText::new(format!("{} {}", d.model, d.label)).color(theme::muted()));
    }
    ui.add_space(10.0);
    match &e.phase {
        Phase::Waiting => {
            ui.label(tr!("pending_waiting"));
            if ui.button(tr!("btn_analyze")).clicked() {
                cmds.push(Msg::Rescan(e.mount.clone()));
            }
        }
        Phase::Queued => {
            ui.label(tr!("list_queued"));
        }
        Phase::Running => {
            ui.label(&e.stage);
            ui.add(
                egui::ProgressBar::new(e.progress as f32 / 100.0)
                    .desired_width(360.0)
                    .text(format!("{} %", e.progress)),
            );
        }
        Phase::Failed(err) => {
            ui.colored_label(theme::red(), tr!("pending_failed", err));
            if ui.button(tr!("btn_rescan")).clicked() {
                cmds.push(Msg::Rescan(e.mount.clone()));
            }
        }
        Phase::Done => {}
    }
}

fn arc(p: &egui::Painter, center: egui::Pos2, radius: f32, from: f32, to: f32, stroke: Stroke) {
    let steps = 64;
    let pts: Vec<egui::Pos2> = (0..=steps)
        .map(|i| {
            let a = from + (to - from) * i as f32 / steps as f32;
            center + Vec2::new(a.cos(), a.sin()) * radius
        })
        .collect();
    p.add(egui::Shape::line(pts, stroke));
}

fn gauge(ui: &mut egui::Ui, r: &AuditReport) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(150.0), Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let start = std::f32::consts::PI * 0.75;
    let sweep = std::f32::consts::PI * 1.5;
    arc(
        p,
        c,
        62.0,
        start,
        start + sweep,
        Stroke::new(12.0_f32, theme::border()),
    );
    let frac = (r.score.clamp(0, 100) as f32) / 100.0;
    if frac > 0.0 {
        arc(
            p,
            c,
            62.0,
            start,
            start + sweep * frac,
            Stroke::new(12.0_f32, theme::level_color(r.level)),
        );
    }
    p.text(
        c - Vec2::new(0.0, 6.0),
        Align2::CENTER_CENTER,
        r.score.to_string(),
        FontId::proportional(38.0),
        theme::text(),
    );
    p.text(
        c + Vec2::new(0.0, 28.0),
        Align2::CENTER_CENTER,
        r.level.label(),
        FontId::proportional(13.0),
        theme::level_color(r.level),
    );
}

fn card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(theme::panel())
        .stroke(Stroke::new(1.0_f32, theme::border()))
        .rounding(8.0)
        .inner_margin(14.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui);
        });
}

fn field(ui: &mut egui::Ui, k: String, v: String) {
    ui.label(RichText::new(k).color(theme::muted()));
    ui.label(if v.is_empty() { "—".to_string() } else { v });
}

fn bar(ui: &mut egui::Ui, label: String, mbps: f64, max: f64, color: Color32) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [90.0, 18.0],
            egui::Label::new(RichText::new(label).color(theme::muted())),
        );
        let frac = if max > 0.0 {
            (mbps / max).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };
        let (rect, _) = ui.allocate_exact_size(Vec2::new(320.0, 14.0), Sense::hover());
        ui.painter().rect_filled(rect, 7.0, theme::border());
        let mut fill = rect;
        fill.set_width(rect.width() * frac.max(0.02));
        ui.painter().rect_filled(fill, 7.0, color);
        ui.label(fmt_mbps(mbps));
    });
}

fn report_page(ui: &mut egui::Ui, e: &Entry, r: &AuditReport, st: &mut Ui) {
    let d = &r.device;
    ui.horizontal_wrapped(|ui| {
        let name = if d.model.is_empty() {
            d.label.clone()
        } else {
            d.model.clone()
        };
        ui.label(
            RichText::new(format!("{} — {}", d.mount, name))
                .size(20.0)
                .strong(),
        );
        if e.is_new {
            ui.colored_label(theme::orange(), tr!("badge_new"));
        }
        if d.read_only {
            ui.colored_label(theme::green(), tr!("badge_readonly"));
        }
    });
    ui.add_space(6.0);
    ui.horizontal_top(|ui| {
        egui::Frame::none()
            .fill(theme::panel())
            .stroke(Stroke::new(1.0_f32, theme::border()))
            .rounding(8.0)
            .inner_margin(14.0)
            .show(ui, |ui| {
                ui.set_width(220.0);
                ui.vertical_centered(|ui| {
                    gauge(ui, r);
                    ui.add(egui::Label::new(&r.summary).wrap());
                    if let Some(grade) = r.speed_grade() {
                        let color = if grade == SpeedGrade::Good {
                            theme::green()
                        } else {
                            theme::orange()
                        };
                        ui.label(RichText::new(grade.label()).color(color).size(12.0));
                    }
                    egui::CollapsingHeader::new(tr!("score_title"))
                        .id_salt(("score_detail", &r.generated_at))
                        .show(ui, |ui| {
                            for line in r.score_breakdown() {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(line).color(theme::muted()).size(12.0),
                                    )
                                    .wrap(),
                                );
                            }
                        });
                    let cmp = comparison_text(&r.comparison);
                    if !cmp.is_empty() {
                        ui.label(RichText::new(cmp).color(theme::muted()).size(12.0));
                    }
                });
            });
        egui::Frame::none()
            .fill(theme::panel())
            .stroke(Stroke::new(1.0_f32, theme::border()))
            .rounding(8.0)
            .inner_margin(14.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                info_grid(ui, r);
            });
    });
    ui.add_space(8.0);
    card(ui, |ui| {
        let max = r.bench.read_mbps.max(r.bench.write_mbps).max(1.0);
        bar(
            ui,
            tr!("bench_write"),
            r.bench.write_mbps,
            max,
            theme::accent(),
        );
        bar(
            ui,
            tr!("bench_read"),
            r.bench.read_mbps,
            max,
            theme::green(),
        );
        if let Some(v) = &r.bench.verdict {
            ui.label(RichText::new(v.render()).color(theme::muted()).size(12.0));
        }
        if let Some(v) = r.capacity.as_ref().and_then(|c| c.verdict.as_ref()) {
            ui.label(
                RichText::new(tr!("capacity_line", v.render()))
                    .color(theme::muted())
                    .size(12.0),
            );
        }
    });
    ui.add_space(10.0);
    let n = r
        .scan
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Info)
        .count();
    ui.horizontal(|ui| {
        for (i, label) in [
            tr!("tab_alerts", n),
            tr!("tab_speed"),
            tr!("tab_partitions"),
            tr!("tab_history"),
        ]
        .into_iter()
        .enumerate()
        {
            ui.selectable_value(&mut st.tab, i, label);
        }
    });
    ui.separator();
    match st.tab {
        0 => alerts(ui, e, r),
        1 => speed(ui, r),
        2 => partitions(ui, e, r),
        _ => history(ui, e),
    }
}

fn alerts(ui: &mut egui::Ui, e: &Entry, r: &AuditReport) {
    let mut idx: Vec<usize> = (0..r.scan.findings.len()).collect();
    idx.sort_by_key(|&i| std::cmp::Reverse(r.scan.findings[i].severity));
    if idx.is_empty() {
        ui.label(RichText::new(tr!("alerts_none")).color(theme::green()));
        return;
    }
    TableBuilder::new(ui)
        .striped(true)
        .sense(Sense::click())
        .column(Column::exact(90.0))
        .column(Column::exact(170.0))
        .column(Column::exact(220.0))
        .column(Column::remainder())
        .min_scrolled_height(0.0)
        .max_scroll_height(380.0)
        .header(22.0, |mut h| {
            for t in [
                tr!("col_severity"),
                tr!("col_category"),
                tr!("col_path"),
                tr!("col_detail"),
            ] {
                h.col(|ui| {
                    ui.label(RichText::new(t).color(theme::muted()));
                });
            }
        })
        .body(|body| {
            body.rows(24.0, idx.len(), |mut row| {
                let f = &r.scan.findings[idx[row.index()]];
                let (label, color) = match f.severity {
                    Severity::Critical => (tr!("sev_critical"), theme::red()),
                    Severity::Warning => (tr!("sev_warning"), theme::orange()),
                    Severity::Info => (tr!("sev_info"), theme::muted()),
                };
                let path = shown_path(&f.path);
                let detail = f.message.render();
                row.col(|ui| {
                    ui.colored_label(color, label);
                });
                row.col(|ui| {
                    ui.label(f.category.label());
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(&path).truncate());
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(&detail).truncate());
                });
                let resp = row.response();
                if resp.double_clicked()
                    && ![PATH_DEVICE, PATH_SEVERAL, PATH_ROOT].contains(&f.path.as_str())
                {
                    open_location(&e.mount, &f.path);
                }
                resp.context_menu(|ui| {
                    if ui.button(tr!("copy_path")).clicked() {
                        ui.ctx().copy_text(path.clone());
                        ui.close_menu();
                    }
                    if ui.button(tr!("copy_detail")).clicked() {
                        ui.ctx().copy_text(detail.clone());
                        ui.close_menu();
                    }
                });
            });
        });
}

fn speed(ui: &mut egui::Ui, r: &AuditReport) {
    let (w, rd) = (&r.bench.write_curve, &r.bench.read_curve);
    if w.is_empty() && rd.is_empty() {
        ui.label(RichText::new(tr!("speed_none")).color(theme::muted()));
        return;
    }
    let max = w.iter().chain(rd.iter()).cloned().fold(1.0_f64, f64::max);
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width().min(760.0), 200.0),
        Sense::hover(),
    );
    let p = ui.painter();
    p.rect_filled(rect, 6.0, theme::panel());
    p.rect_stroke(rect, 6.0, Stroke::new(1.0_f32, theme::border()));
    for (curve, color) in [(w, theme::accent()), (rd, theme::green())] {
        if curve.len() < 2 {
            continue;
        }
        let pts: Vec<egui::Pos2> = curve
            .iter()
            .enumerate()
            .map(|(i, v)| {
                egui::pos2(
                    rect.left()
                        + 10.0
                        + (rect.width() - 20.0) * i as f32 / (curve.len() - 1) as f32,
                    rect.bottom() - 10.0 - (rect.height() - 24.0) * (*v / max) as f32,
                )
            })
            .collect();
        p.add(egui::Shape::line(pts, Stroke::new(2.0_f32, color)));
    }
    p.text(
        rect.left_top() + Vec2::new(10.0, 4.0),
        Align2::LEFT_TOP,
        fmt_mbps(max),
        FontId::proportional(11.0),
        theme::muted(),
    );
    ui.horizontal(|ui| {
        ui.colored_label(theme::accent(), tr!("bench_write"));
        ui.colored_label(theme::green(), tr!("bench_read"));
    });
}

fn partitions(ui: &mut egui::Ui, e: &Entry, r: &AuditReport) {
    let d = &r.device;
    if d.partitions.is_empty() {
        ui.label(RichText::new(tr!("partitions_none")).color(theme::muted()));
        return;
    }
    ui.label(
        RichText::new(tr!("partition_style", d.partition_style, d.media_type))
            .color(theme::muted()),
    );
    egui::Grid::new("parts")
        .striped(true)
        .spacing([24.0, 6.0])
        .show(ui, |ui| {
            for t in [
                tr!("col_number"),
                tr!("col_letter"),
                tr!("col_type"),
                tr!("col_size"),
                tr!("col_status"),
            ] {
                ui.label(RichText::new(t).color(theme::muted()));
            }
            ui.end_row();
            for p in &d.partitions {
                ui.label(p.number.to_string());
                let letter = p.letter.to_uppercase();
                ui.label(if letter.is_empty() {
                    String::new()
                } else {
                    format!("{}:", letter)
                });
                ui.label(&p.kind);
                ui.label(fmt_size(p.size));
                let current = e
                    .mount
                    .chars()
                    .next()
                    .map(|c| c.to_uppercase().to_string())
                    .unwrap_or_default();
                ui.label(if letter == current {
                    tr!("part_analyzed")
                } else if !letter.is_empty() {
                    tr!("part_neighbor")
                } else {
                    tr!("part_none")
                });
                ui.end_row();
            }
        });
}

fn history(ui: &mut egui::Ui, e: &Entry) {
    if e.recent.is_empty() {
        ui.label(RichText::new(tr!("history_none")).color(theme::muted()));
        return;
    }
    egui::Grid::new("hist")
        .striped(true)
        .spacing([24.0, 6.0])
        .show(ui, |ui| {
            for t in [
                tr!("col_date"),
                tr!("col_score"),
                tr!("col_read"),
                tr!("col_write"),
                tr!("col_hidden"),
                tr!("col_files"),
            ] {
                ui.label(RichText::new(t).color(theme::muted()));
            }
            ui.end_row();
            for a in &e.recent {
                ui.label(a.ts.replace('T', " "));
                ui.label(a.score.to_string());
                ui.label(fmt_mbps(a.read));
                ui.label(fmt_mbps(a.write));
                ui.label(a.hidden.to_string());
                ui.label(a.files.to_string());
                ui.end_row();
            }
        });
}

fn info_grid(ui: &mut egui::Ui, r: &AuditReport) {
    let d = &r.device;
    egui::Grid::new("info")
        .num_columns(4)
        .spacing([24.0, 6.0])
        .show(ui, |ui| {
            field(ui, tr!("f_kind"), d.kind.label());
            field(ui, tr!("f_fs"), d.filesystem.clone());
            ui.end_row();
            field(ui, tr!("f_serial"), d.serial.clone());
            field(
                ui,
                tr!("f_vidpid"),
                format!("{}:{}", d.vendor_id, d.product_id),
            );
            ui.end_row();
            field(
                ui,
                tr!("f_size"),
                tr!(
                    "f_size_value",
                    fmt_gb(d.total, 1),
                    fmt_gb(d.used, 1),
                    fmt_gb(d.free, 1)
                ),
            );
            field(
                ui,
                tr!("f_bus"),
                if d.bus_capable.is_empty() {
                    d.declared_bus.clone()
                } else {
                    tr!("bus_capable", d.declared_bus, d.bus_capable)
                },
            );
            ui.end_row();
            field(ui, tr!("f_interface"), d.interface.clone());
            field(ui, tr!("f_firmware"), d.firmware.clone());
            ui.end_row();
            field(
                ui,
                tr!("f_scan"),
                tr!(
                    "f_scan_value",
                    r.scan.files_scanned,
                    r.scan.dirs_scanned,
                    fmt_size(r.scan.total_file_bytes)
                ),
            );
            field(
                ui,
                tr!("f_hidden"),
                tr!(
                    "f_hidden_value",
                    r.scan.hidden_count,
                    fmt_size(r.scan.hidden_bytes)
                ),
            );
            ui.end_row();
            field(ui, tr!("f_smart"), crate::smart::smart_text(&d.smart));
            ui.end_row();
        });
    if !d.usb_note.is_empty() {
        ui.label(RichText::new(&d.usb_note).color(theme::orange()).size(12.0));
    }
}
