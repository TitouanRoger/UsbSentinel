use crate::models::{AuditReport, Deduction, Level, Severity, Text};
use crate::util::fmt_mbps;
use crate::{msg, tr};

pub fn evaluate_report(r: &mut AuditReport) {
    let crit = r
        .scan
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count() as i64;
    let warn = r
        .scan
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count() as i64;
    let mut deductions: Vec<Deduction> = Vec::new();
    let mut take = |points: i64, reason: Text| {
        if points > 0 {
            deductions.push(Deduction {
                points: -points,
                reason,
            });
        }
    };
    take((crit * 30).min(60), msg!("score_crit", crit));
    take((warn * 4).min(20), msg!("score_warn", warn));
    if r.device.has_virtual_cd {
        take(6, msg!("score_vcd"));
    }
    let mut notes: Vec<String> = Vec::new();

    let b = &r.bench;
    if let Some(e) = &b.error {
        notes.push(e.render());
    } else if b.size_mb == 0 {
        notes.push(tr!("bench_not_run"));
    } else {
        notes.push(tr!(
            "bench_note",
            r.device.kind.label(),
            fmt_mbps(b.read_mbps),
            fmt_mbps(b.write_mbps)
        ));
    }

    if !r.device.usb_note.is_empty() {
        notes.push(r.device.usb_note.clone());
    }

    let score = 100 + deductions.iter().map(|d| d.points).sum::<i64>();
    let score = score.clamp(0, 100);
    r.score = score;
    r.deductions = deductions;
    r.level = if crit > 0 || score < 50 {
        Level::Red
    } else if score < 80 {
        Level::Orange
    } else {
        Level::Green
    };
    let head = if crit > 0 {
        tr!("summary_critical", crit)
    } else if warn > 0 {
        tr!("summary_warnings", warn)
    } else {
        tr!("summary_clean")
    };
    notes.insert(0, head);
    r.summary = notes.join(" — ");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{BenchResult, Category, DeviceInfo, Finding, SpeedGrade};
    use crate::msg;

    #[test]
    fn clean_report_is_green() {
        let mut r = AuditReport::new(DeviceInfo::new("E:\\"));
        evaluate_report(&mut r);
        assert_eq!((r.score, r.level), (100, Level::Green));
    }

    #[test]
    fn critical_findings_turn_red() {
        let mut r = AuditReport::new(DeviceInfo::new("E:\\"));
        r.scan.findings.push(Finding::new(
            Severity::Critical,
            Category::Autorun,
            "autorun.inf",
            msg!("raw", "x"),
        ));
        r.bench = BenchResult {
            size_mb: 50,
            read_mbps: 100.0,
            write_mbps: 50.0,
            ..Default::default()
        };
        evaluate_report(&mut r);
        assert_eq!((r.score, r.level), (70, Level::Red));
    }

    #[test]
    fn virtual_cd_costs_points() {
        let mut r = AuditReport::new(DeviceInfo::new("E:\\"));
        r.device.has_virtual_cd = true;
        evaluate_report(&mut r);
        assert_eq!(r.score, 94);
    }

    #[test]
    fn every_lost_point_is_explained() {
        let mut r = AuditReport::new(DeviceInfo::new("E:\\"));
        r.device.has_virtual_cd = true;
        r.scan.findings.push(Finding::new(
            Severity::Warning,
            Category::Scan,
            "x",
            msg!("raw", "x"),
        ));
        evaluate_report(&mut r);
        assert_eq!(r.score, 90);
        assert_eq!(r.deductions.iter().map(|d| d.points).sum::<i64>(), -10);
        assert_eq!(r.score_breakdown().len(), 2);
        let mut clean = AuditReport::new(DeviceInfo::new("E:\\"));
        evaluate_report(&mut clean);
        assert!(clean.deductions.is_empty());
        assert_eq!(clean.score_breakdown().len(), 1);
    }

    #[test]
    fn a_slow_but_clean_device_stays_green() {
        let mut r = AuditReport::new(DeviceInfo::new("E:\\"));
        r.bench = BenchResult {
            size_mb: 50,
            read_mbps: 4.0,
            write_mbps: 2.0,
            ratio: Some(0.1),
            ..Default::default()
        };
        evaluate_report(&mut r);
        assert_eq!((r.score, r.level), (100, Level::Green));
        assert_eq!(r.speed_grade(), Some(SpeedGrade::VerySlow));
    }

    #[test]
    fn speed_grades() {
        let grade = |read: f64, write: f64, ratio: Option<f64>| {
            let mut r = AuditReport::new(DeviceInfo::new("E:\\"));
            r.bench = BenchResult {
                size_mb: 50,
                read_mbps: read,
                write_mbps: write,
                ratio,
                ..Default::default()
            };
            r.speed_grade()
        };
        assert_eq!(grade(100.0, 50.0, Some(0.9)), Some(SpeedGrade::Good));
        assert_eq!(grade(100.0, 50.0, Some(0.5)), Some(SpeedGrade::Slow));
        assert_eq!(grade(100.0, 50.0, Some(0.2)), Some(SpeedGrade::VerySlow));
        assert_eq!(
            AuditReport::new(DeviceInfo::new("E:\\")).speed_grade(),
            None
        );
    }
}
