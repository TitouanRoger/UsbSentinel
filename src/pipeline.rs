use crate::benchmark::run_benchmark;
use crate::defender::defender_scan;
use crate::models::{
    AuditReport, Category, DeviceInfo, Finding, Severity, Text, PATH_DEVICE, PATH_ROOT,
};
use crate::scanner::{scan_volume, ScanLimits};
use crate::scoring::evaluate_report;
use crate::signatures::check_signatures;
use crate::smart::smart_findings;
use crate::virustotal::check as virustotal_check;
use crate::{msg, tr};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScanMode {
    Quick,
    Standard,
    Full,
}

impl ScanMode {
    pub fn from_id(s: &str) -> Self {
        match s {
            "quick" => ScanMode::Quick,
            "full" => ScanMode::Full,
            _ => ScanMode::Standard,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            ScanMode::Quick => "quick",
            ScanMode::Standard => "standard",
            ScanMode::Full => "full",
        }
    }

    pub fn label(self) -> String {
        match self {
            ScanMode::Quick => tr!("mode_quick"),
            ScanMode::Standard => tr!("mode_standard"),
            ScanMode::Full => tr!("mode_full"),
        }
    }

    pub fn short_label(self) -> String {
        match self {
            ScanMode::Quick => tr!("mode_quick_short"),
            ScanMode::Standard => tr!("mode_standard_short"),
            ScanMode::Full => tr!("mode_full_short"),
        }
    }

    pub fn limits(self) -> ScanLimits {
        match self {
            ScanMode::Quick => ScanLimits {
                max_entries: 30_000,
                time_budget: Duration::from_secs(20),
            },
            ScanMode::Standard => ScanLimits::standard(),
            ScanMode::Full => ScanLimits {
                max_entries: 5_000_000,
                time_budget: Duration::from_secs(3600),
            },
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuditOptions {
    pub bench_mb: u64,
    pub run_bench: bool,
    pub scan_mode: ScanMode,
    pub signatures: bool,
    pub defender: bool,
    pub defender_timeout_s: u64,
    pub virustotal: bool,
    pub vt_key: String,
}

impl Default for AuditOptions {
    fn default() -> Self {
        AuditOptions {
            bench_mb: 50,
            run_bench: true,
            scan_mode: ScanMode::Standard,
            signatures: true,
            defender: false,
            defender_timeout_s: 600,
            virustotal: false,
            vt_key: String::new(),
        }
    }
}

fn letters(list: &[String]) -> String {
    list.iter()
        .map(|l| l.trim_end_matches('\\'))
        .collect::<Vec<_>>()
        .join(", ")
}

fn composite_messages(d: &DeviceInfo) -> Vec<Text> {
    let mut out = Vec::new();
    if d.optical {
        if !d.sibling_letters.is_empty() {
            out.push(msg!("composite_is_virtual_cd", letters(&d.sibling_letters)));
        }
        return out;
    }
    if !d.cd_letters.is_empty() {
        out.push(msg!("composite_virtual_cd", letters(&d.cd_letters)));
    }
    let disks: Vec<String> = d
        .sibling_letters
        .iter()
        .filter(|l| !d.cd_letters.contains(l))
        .cloned()
        .collect();
    if !disks.is_empty() {
        out.push(msg!("composite_multi", letters(&disks)));
    }
    out
}

pub fn audit_device(
    dev: DeviceInfo,
    opts: &AuditOptions,
    limits: &ScanLimits,
    stage: &dyn Fn(&str),
    progress: &dyn Fn(i32),
    cancelled: &dyn Fn() -> bool,
) -> Option<AuditReport> {
    let mut report = AuditReport::new(dev);
    stage(&tr!("stage_scan"));
    report.scan = scan_volume(
        &report.device,
        limits,
        &|p, s| {
            progress((p * 40.0) as i32);
            stage(s);
        },
        cancelled,
    );
    if cancelled() {
        return None;
    }
    if report.scan.truncated {
        let text = msg!(
            "scan_partial",
            opts.scan_mode.short_label(),
            report.scan.files_scanned
        );
        report.scan.findings.push(Finding::new(
            Severity::Info,
            Category::Scan,
            PATH_ROOT,
            text,
        ));
    }
    report
        .scan
        .findings
        .extend(smart_findings(&report.device.smart));

    if !report.device.hid_interfaces.is_empty() {
        let keyboard = report
            .device
            .hid_interfaces
            .iter()
            .any(|x| x.starts_with("Keyboard"));
        let (sev, text) = if keyboard {
            (Severity::Critical, msg!("badusb_keyboard"))
        } else {
            (Severity::Warning, msg!("badusb_hid"))
        };
        report
            .scan
            .findings
            .push(Finding::new(sev, Category::BadUsb, PATH_DEVICE, text));
    }

    for text in composite_messages(&report.device) {
        report.scan.findings.push(Finding::new(
            Severity::Warning,
            Category::Composite,
            PATH_DEVICE,
            text,
        ));
    }

    if !report.device.usb_note.is_empty() {
        report.scan.findings.push(Finding::new(
            Severity::Info,
            Category::UsbPort,
            PATH_DEVICE,
            msg!("raw", report.device.usb_note),
        ));
    }

    if opts.signatures && !report.scan.exec_paths.is_empty() {
        stage(&tr!("stage_signatures"));
        progress(42);
        let found = check_signatures(&report.scan.exec_paths, &report.device.mount, cancelled);
        report.scan.findings.extend(found);
    }

    if opts.virustotal && !report.scan.exec_paths.is_empty() {
        if opts.vt_key.is_empty() {
            report.scan.findings.push(Finding::new(
                Severity::Info,
                Category::Reputation,
                PATH_ROOT,
                msg!("vt_no_key"),
            ));
        } else {
            stage(&tr!("stage_virustotal"));
            progress(44);
            let found = virustotal_check(
                &report.scan.exec_paths,
                &report.device.mount,
                &opts.vt_key,
                cancelled,
            );
            report.scan.findings.extend(found);
        }
    }

    if opts.defender {
        stage(&tr!("stage_defender"));
        progress(45);
        let found = defender_scan(&report.device.mount, opts.defender_timeout_s, cancelled);
        report.scan.findings.extend(found);
        if cancelled() {
            return None;
        }
    }

    if opts.run_bench && !report.device.optical && !report.device.kind.is_virtual_source() {
        report.bench = run_benchmark(
            &report.device,
            opts.bench_mb,
            &|p, s| {
                progress(55 + (p * 45.0) as i32);
                stage(s);
            },
            cancelled,
        );
    }
    if report
        .bench
        .error
        .as_ref()
        .is_some_and(|e| e.key == "bench_write_failed")
    {
        report.scan.findings.push(Finding::new(
            Severity::Warning,
            Category::DiskHealth,
            PATH_DEVICE,
            msg!("health_io_error"),
        ));
    }
    evaluate_report(&mut report);
    progress(100);
    Some(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Level;

    fn dev(root: &std::path::Path) -> DeviceInfo {
        let mut d = DeviceInfo::new(format!("{}/", root.display()));
        d.total = 1_000_000_000;
        d.free = 1_000_000_000;
        d
    }

    fn quiet() -> AuditOptions {
        AuditOptions {
            run_bench: false,
            signatures: false,
            ..Default::default()
        }
    }

    #[test]
    fn a_clean_volume_is_green() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.txt"), "x").unwrap();
        let r = audit_device(
            dev(d.path()),
            &quiet(),
            &ScanMode::Standard.limits(),
            &|_| {},
            &|_| {},
            &|| false,
        )
        .unwrap();
        assert_eq!((r.level, r.score), (Level::Green, 100));
    }

    #[test]
    fn quick_mode_truncates_and_says_so() {
        let d = tempfile::tempdir().unwrap();
        for i in 0..60 {
            std::fs::write(d.path().join(format!("f{}.txt", i)), "x").unwrap();
        }
        let tiny = ScanLimits {
            max_entries: 20,
            time_budget: Duration::from_secs(5),
        };
        let opts = AuditOptions {
            scan_mode: ScanMode::Quick,
            ..quiet()
        };
        let r = audit_device(dev(d.path()), &opts, &tiny, &|_| {}, &|_| {}, &|| false).unwrap();
        assert!(r.scan.truncated);
        assert!(r.scan.findings.iter().any(|f| f.category == Category::Scan));
        let full = audit_device(
            dev(d.path()),
            &quiet(),
            &ScanMode::Full.limits(),
            &|_| {},
            &|_| {},
            &|| false,
        )
        .unwrap();
        assert!(!full.scan.truncated);
        assert_eq!(full.scan.files_scanned, 60);
    }

    #[test]
    fn a_keyboard_interface_is_critical() {
        let d = tempfile::tempdir().unwrap();
        let mut device = dev(d.path());
        device.hid_interfaces = vec!["Keyboard|HID\\X".into()];
        let r = audit_device(
            device,
            &quiet(),
            &ScanMode::Standard.limits(),
            &|_| {},
            &|_| {},
            &|| false,
        )
        .unwrap();
        assert!(r
            .scan
            .findings
            .iter()
            .any(|f| f.category == Category::BadUsb && f.severity == Severity::Critical));
        assert_eq!(r.level, Level::Red);
    }

    #[test]
    fn composite_messages_depend_on_the_side() {
        let mut disk = DeviceInfo::new("E:\\");
        disk.sibling_letters = vec!["D:\\".into()];
        disk.cd_letters = vec!["D:\\".into()];
        let on_disk = composite_messages(&disk);
        assert_eq!(on_disk.len(), 1);
        assert!(on_disk[0].render().contains("(D:)"));
        assert!(on_disk[0].render().contains("lecteur CD virtuel"));
        let mut cd = DeviceInfo::new("D:\\");
        cd.optical = true;
        cd.sibling_letters = vec!["E:\\".into()];
        let on_cd = composite_messages(&cd);
        assert_eq!(on_cd.len(), 1);
        assert!(on_cd[0].render().contains("(E:)"));
        assert!(!on_cd[0].render().contains("expose aussi un lecteur CD"));
        let mut multi = DeviceInfo::new("E:\\");
        multi.sibling_letters = vec!["F:\\".into()];
        assert_eq!(composite_messages(&multi).len(), 1);
    }

    #[test]
    fn cancelling_returns_nothing() {
        let d = tempfile::tempdir().unwrap();
        assert!(audit_device(
            dev(d.path()),
            &quiet(),
            &ScanMode::Standard.limits(),
            &|_| {},
            &|_| {},
            &|| true
        )
        .is_none());
    }
}
