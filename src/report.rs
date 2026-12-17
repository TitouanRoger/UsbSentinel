use crate::models::{shown_path, AuditReport, Comparison, Level, Severity};
use crate::pdf::{Pdf, BLACK};
use crate::tr;
use crate::util::{fmt_gb, fmt_mbps};
use serde_json::{json, Value};

pub fn comparison_text(c: &Option<Comparison>) -> String {
    let Some(c) = c else {
        return tr!("cmp_first");
    };
    let pct = |v: Option<f64>| {
        v.map(|v| format!("{:+.0} %", if v.abs() < 0.5 { 0.0 } else { v }))
            .unwrap_or_else(|| "n/a".into())
    };
    let mut lines = vec![
        tr!(
            "cmp_previous",
            c.previous_at.replace('T', " "),
            c.previous_score,
            format!("{:+}", c.score_delta)
        ),
        tr!(
            "cmp_details",
            pct(c.read_delta_pct),
            pct(c.write_delta_pct),
            format!("{:+}", c.hidden_delta),
            format!("{:+}", c.files_delta)
        ),
    ];
    if !c.new_findings.is_empty() {
        lines.push(tr!(
            "cmp_new",
            c.new_findings.len(),
            c.new_findings
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ; ")
        ));
    }
    if c.resolved > 0 {
        lines.push(tr!("cmp_resolved", c.resolved));
    }
    lines.join("\n")
}

pub fn summary_text(r: &AuditReport) -> String {
    let (d, s, b) = (&r.device, &r.scan, &r.bench);
    let crit = s
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let warn = s
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let model = if d.model.is_empty() {
        tr!("unknown_model")
    } else {
        d.model.clone()
    };
    let dash = |s: &str| {
        if s.is_empty() {
            "—".to_string()
        } else {
            s.to_string()
        }
    };
    let mut txt = format!(
        "{}\n{}\n{}\n{}\n",
        tr!("sum_head", d.mount, d.label, d.kind.label(), model),
        tr!(
            "sum_score",
            r.score,
            r.level.id(),
            crit,
            warn,
            s.hidden_count
        ),
        tr!(
            "sum_speed",
            fmt_mbps(b.read_mbps),
            fmt_mbps(b.write_mbps),
            d.declared_bus
        ),
        tr!(
            "sum_fs",
            d.filesystem,
            dash(&d.serial),
            d.vendor_id,
            d.product_id
        ),
    );
    if let Some(v) = r.capacity.as_ref().and_then(|c| c.verdict.as_ref()) {
        txt += &format!("{}\n", tr!("sum_capacity", v.render()));
    }
    txt + &tr!("sum_date", r.generated_at.replace('T', " "))
}

pub fn report_json(r: &AuditReport) -> Value {
    let mut v = serde_json::to_value(r).unwrap_or(Value::Null);
    v["scan"]["findings"] = Value::Array(
        r.scan
            .findings
            .iter()
            .map(|f| json!({"severity": f.severity.id(), "category": f.category.id(), "path": f.path, "message": f.message.render()}))
            .collect(),
    );
    v["device"]["kind"] = json!(r.device.kind.label());
    v["speed"] = json!(r.speed_grade().map(|g| g.id()));
    v["bench"]["verdict"] = json!(r.bench.verdict.as_ref().map(|t| t.render()));
    v["bench"]["error"] = json!(r.bench.error.as_ref().map(|t| t.render()));
    if let Some(c) = &r.capacity {
        v["capacity"]["verdict"] = json!(c.verdict.as_ref().map(|t| t.render()));
        v["capacity"]["error"] = json!(c.error.as_ref().map(|t| t.render()));
    }
    v
}

pub fn export_json(r: &AuditReport, path: &std::path::Path) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(&report_json(r)).map_err(std::io::Error::other)?;
    std::fs::write(path, text)
}

pub fn export_pdf(r: &AuditReport, path: &std::path::Path) -> std::io::Result<()> {
    let (d, s, b) = (&r.device, &r.scan, &r.bench);
    let color = match r.level {
        Level::Green => (0.09, 0.64, 0.29),
        Level::Orange => (0.85, 0.47, 0.02),
        Level::Red => (0.86, 0.15, 0.15),
    };
    let mut p = Pdf::new();
    p.text(20.0, true, BLACK, &tr!("pdf_title"));
    p.text(
        9.0,
        false,
        BLACK,
        &tr!("pdf_generated", r.generated_at.replace('T', " ")),
    );
    p.space(8.0);
    p.text(15.0, true, color, &tr!("pdf_score", r.score));
    p.text(10.0, false, BLACK, &r.summary);
    p.space(4.0);
    p.text(10.0, true, BLACK, &tr!("score_title"));
    for line in r.score_breakdown() {
        p.text(9.0, false, BLACK, &line);
    }
    p.space(8.0);
    p.text(13.0, true, BLACK, &tr!("pdf_device"));
    let bus = if d.bus_capable.is_empty() {
        d.declared_bus.clone()
    } else {
        tr!("bus_capable", d.declared_bus, d.bus_capable)
    };
    let dash = |s: &str| {
        if s.is_empty() {
            "—".to_string()
        } else {
            s.to_string()
        }
    };
    for (k, v) in [
        (tr!("info_type"), d.kind.label()),
        (tr!("info_volume"), format!("{} {}", d.mount, d.label)),
        (tr!("info_model"), dash(&d.model)),
        (tr!("info_serial"), dash(&d.serial)),
        (
            tr!("info_vidpid"),
            format!("{}:{}", d.vendor_id, d.product_id),
        ),
        (tr!("info_fs"), d.filesystem.clone()),
        (
            tr!("pdf_capacity_used"),
            format!("{} / {}", fmt_gb(d.total, 2), fmt_gb(d.used, 2)),
        ),
        (tr!("info_bus"), bus),
    ] {
        p.text(10.0, false, BLACK, &format!("{} : {}", k, v));
    }
    p.space(4.0);
    p.text(10.0, false, BLACK, &comparison_text(&r.comparison));
    p.space(8.0);
    p.text(13.0, true, BLACK, &tr!("pdf_performance"));
    let verdict = b
        .verdict
        .as_ref()
        .or(b.error.as_ref())
        .map(|t| t.render())
        .unwrap_or_default();
    p.text(
        10.0,
        false,
        BLACK,
        &tr!(
            "pdf_perf_line",
            fmt_mbps(b.read_mbps),
            fmt_mbps(b.write_mbps),
            verdict
        ),
    );
    if let Some(v) = r.capacity.as_ref().and_then(|c| c.verdict.as_ref()) {
        p.space(6.0);
        p.text(13.0, true, BLACK, &tr!("pdf_real_capacity"));
        p.text(10.0, false, BLACK, &v.render());
    }
    p.space(8.0);
    p.text(13.0, true, BLACK, &tr!("pdf_security"));
    let partial = if s.truncated {
        tr!("pdf_truncated")
    } else {
        String::new()
    };
    p.text(
        10.0,
        false,
        BLACK,
        &tr!(
            "pdf_scan_line",
            s.files_scanned,
            s.dirs_scanned,
            s.hidden_count,
            format!("{:.1}", s.hidden_bytes as f64 / 1048576.0),
            partial
        ),
    );
    p.space(4.0);
    if s.findings.is_empty() {
        p.text(10.0, false, BLACK, &tr!("pdf_nothing"));
    }
    for f in &s.findings {
        let c = match f.severity {
            Severity::Critical => (0.86, 0.15, 0.15),
            Severity::Warning => (0.85, 0.47, 0.02),
            Severity::Info => (0.3, 0.3, 0.3),
        };
        p.text(
            9.0,
            true,
            c,
            &format!(
                "[{}] {} — {}",
                f.severity.id().to_uppercase(),
                f.category.label(),
                shown_path(&f.path)
            ),
        );
        p.text(9.0, false, BLACK, &format!("    {}", f.message.render()));
    }
    std::fs::write(path, p.finish())
}

fn esc(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn html(r: &AuditReport) -> String {
    let (d, s, b) = (&r.device, &r.scan, &r.bench);
    let color = match r.level {
        Level::Green => "#16a34a",
        Level::Orange => "#d97706",
        Level::Red => "#dc2626",
    };
    let dash = |v: &str| {
        if v.is_empty() {
            "—".to_string()
        } else {
            v.to_string()
        }
    };
    let rows: Vec<(String, String)> = vec![
        (tr!("info_type"), d.kind.label()),
        (tr!("info_volume"), format!("{} {}", d.mount, d.label)),
        (tr!("info_model"), dash(&d.model)),
        (tr!("info_serial"), dash(&d.serial)),
        (
            tr!("info_vidpid"),
            format!("{}:{}", d.vendor_id, d.product_id),
        ),
        (tr!("info_fs"), d.filesystem.clone()),
        (
            tr!("pdf_capacity_used"),
            format!("{} / {}", fmt_gb(d.total, 2), fmt_gb(d.used, 2)),
        ),
    ];
    let table: String = rows
        .iter()
        .map(|(k, v)| format!("<tr><th>{}</th><td>{}</td></tr>", esc(k), esc(v)))
        .collect();
    let verdict = b
        .verdict
        .as_ref()
        .or(b.error.as_ref())
        .map(|t| t.render())
        .unwrap_or_default();
    let findings: String = if s.findings.is_empty() {
        format!("<p>{}</p>", esc(&tr!("pdf_nothing")))
    } else {
        s.findings
            .iter()
            .map(|f| {
                format!(
                    "<li class=\"{}\"><strong>{}</strong> — {}<br>{}</li>",
                    f.severity.id(),
                    esc(&f.category.label()),
                    esc(&shown_path(&f.path)),
                    esc(&f.message.render())
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };
    let capacity = r
        .capacity
        .as_ref()
        .and_then(|c| c.verdict.as_ref())
        .map(|v| {
            format!(
                "<h2>{}</h2><p>{}</p>",
                esc(&tr!("pdf_real_capacity")),
                esc(&v.render())
            )
        })
        .unwrap_or_default();
    format!(
        "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>{title}</title><style>\
body{{font-family:Segoe UI,Arial,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#111}}\
h1{{font-size:1.6rem}}h2{{font-size:1.15rem;margin-top:1.6rem}}\
.score{{font-size:1.4rem;font-weight:700;color:{color}}}\
table{{border-collapse:collapse}}th{{text-align:left;padding:2px 14px 2px 0;color:#555}}td{{padding:2px 0}}\
li{{margin:.5rem 0}}li.critical{{color:#b91c1c}}li.warning{{color:#b45309}}li.info{{color:#444}}\
</style></head><body><h1>{title}</h1><p>{generated}</p>\
<p class=\"score\">{score}</p><p>{summary}</p>\
<h2>{score_title}</h2><ul>{score_lines}</ul>\
<h2>{device}</h2><table>{table}</table><p>{comparison}</p>\
<h2>{perf}</h2><p>{perf_line}</p>{capacity}\
<h2>{security}</h2><p>{scan_line}</p><ul>{findings}</ul></body></html>\n",
        title = esc(&tr!("pdf_title")),
        color = color,
        generated = esc(&tr!("pdf_generated", r.generated_at.replace('T', " "))),
        score = esc(&tr!("pdf_score", r.score)),
        summary = esc(&r.summary),
        score_title = esc(&tr!("score_title")),
        score_lines = r
            .score_breakdown()
            .iter()
            .map(|l| format!("<li>{}</li>", esc(l)))
            .collect::<String>(),
        device = esc(&tr!("pdf_device")),
        table = table,
        comparison = esc(&comparison_text(&r.comparison)).replace('\n', "<br>"),
        perf = esc(&tr!("pdf_performance")),
        perf_line = esc(&tr!(
            "pdf_perf_line",
            fmt_mbps(b.read_mbps),
            fmt_mbps(b.write_mbps),
            verdict
        )),
        capacity = capacity,
        security = esc(&tr!("pdf_security")),
        scan_line = esc(&tr!(
            "pdf_scan_line",
            s.files_scanned,
            s.dirs_scanned,
            s.hidden_count,
            format!("{:.1}", s.hidden_bytes as f64 / 1048576.0),
            if s.truncated {
                tr!("pdf_truncated")
            } else {
                String::new()
            }
        )),
        findings = findings,
    )
}

pub fn export_html(r: &AuditReport, path: &std::path::Path) -> std::io::Result<()> {
    std::fs::write(path, html(r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Category, DeviceInfo, Finding};
    use crate::msg;
    use crate::scoring::evaluate_report;

    #[test]
    fn html_export_escapes_what_it_shows() {
        let mut d = DeviceInfo::new("E:\\");
        d.label = "<b>KEY</b>".into();
        let mut r = AuditReport::new(d);
        r.scan.findings.push(Finding::new(
            Severity::Critical,
            Category::Autorun,
            "x\"><script>.exe",
            msg!("raw", "a & b"),
        ));
        evaluate_report(&mut r);
        let page = html(&r);
        assert!(page.starts_with("<!DOCTYPE html>"));
        assert!(page.contains("&lt;b&gt;KEY&lt;/b&gt;"));
        assert!(!page.contains("<script>"));
        assert!(page.contains("a &amp; b"));
        assert!(page.contains("class=\"critical\""));
    }

    #[test]
    fn summary_has_the_score() {
        let mut d = DeviceInfo::new("E:\\");
        d.label = "KEY".into();
        let mut r = AuditReport::new(d);
        evaluate_report(&mut r);
        assert!(summary_text(&r).contains("Score : 100/100"));
    }

    #[test]
    fn first_audit_has_no_comparison() {
        assert!(comparison_text(&None).contains("Première analyse"));
    }

    #[test]
    fn exports_are_written() {
        let d = tempfile::tempdir().unwrap();
        let mut r = AuditReport::new(DeviceInfo::new("E:\\"));
        r.scan.findings.push(Finding::new(
            Severity::Critical,
            Category::Autorun,
            "autorun.inf",
            msg!("autorun_present"),
        ));
        evaluate_report(&mut r);
        export_json(&r, &d.path().join("r.json")).unwrap();
        let v: Value =
            serde_json::from_str(&std::fs::read_to_string(d.path().join("r.json")).unwrap())
                .unwrap();
        assert_eq!(v["scan"]["findings"][0]["category"], "Autorun");
        assert_eq!(v["score"], r.score);
        export_pdf(&r, &d.path().join("r.pdf")).unwrap();
        assert!(std::fs::read(d.path().join("r.pdf"))
            .unwrap()
            .starts_with(b"%PDF"));
    }
}
