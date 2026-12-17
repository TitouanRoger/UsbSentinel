use crate::i18n;
use crate::tr;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn id(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Category {
    Autorun,
    DoubleExtension,
    SuspiciousShortcut,
    HiddenFile,
    DisguisedExecutable,
    HiddenExecutable,
    RootScript,
    OfficeMacros,
    NetworkShortcut,
    RiskyScript,
    AlternateStream,
    Space,
    Capacity,
    Scan,
    Signature,
    Antivirus,
    Composite,
    UsbPort,
    BadUsb,
    DiskHealth,
    CapacityTest,
    Reputation,
}

impl Category {
    pub fn id(self) -> &'static str {
        match self {
            Category::Autorun => "Autorun",
            Category::DoubleExtension => "Double extension",
            Category::SuspiciousShortcut => "Raccourci suspect",
            Category::HiddenFile => "Fichier caché",
            Category::DisguisedExecutable => "Exécutable déguisé",
            Category::HiddenExecutable => "Exécutable masqué",
            Category::RootScript => "Script à la racine",
            Category::OfficeMacros => "Macros Office",
            Category::NetworkShortcut => "Raccourci réseau",
            Category::RiskyScript => "Script à risque",
            Category::AlternateStream => "Flux alternatif",
            Category::Space => "Espace",
            Category::Capacity => "Capacité",
            Category::Scan => "Analyse",
            Category::Signature => "Signature",
            Category::Antivirus => "Antivirus",
            Category::Composite => "Composite",
            Category::UsbPort => "Port USB",
            Category::BadUsb => "BadUSB",
            Category::DiskHealth => "Santé du disque",
            Category::CapacityTest => "Capacité (test réel)",
            Category::Reputation => "Réputation",
        }
    }

    pub fn label(self) -> String {
        match self {
            Category::Autorun => tr!("cat_autorun"),
            Category::DoubleExtension => tr!("cat_double_extension"),
            Category::SuspiciousShortcut => tr!("cat_suspicious_shortcut"),
            Category::HiddenFile => tr!("cat_hidden_file"),
            Category::DisguisedExecutable => tr!("cat_disguised_executable"),
            Category::HiddenExecutable => tr!("cat_hidden_executable"),
            Category::RootScript => tr!("cat_root_script"),
            Category::OfficeMacros => tr!("cat_office_macros"),
            Category::NetworkShortcut => tr!("cat_network_shortcut"),
            Category::RiskyScript => tr!("cat_risky_script"),
            Category::AlternateStream => tr!("cat_alternate_stream"),
            Category::Space => tr!("cat_space"),
            Category::Capacity => tr!("cat_capacity"),
            Category::Scan => tr!("cat_scan"),
            Category::Signature => tr!("cat_signature"),
            Category::Antivirus => tr!("cat_antivirus"),
            Category::Composite => tr!("cat_composite"),
            Category::UsbPort => tr!("cat_usb_port"),
            Category::BadUsb => tr!("cat_badusb"),
            Category::DiskHealth => tr!("cat_disk_health"),
            Category::CapacityTest => tr!("cat_capacity_test"),
            Category::Reputation => tr!("cat_reputation"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Text {
    pub key: String,
    pub args: Vec<String>,
}

impl Text {
    pub fn new(key: &str, args: Vec<String>) -> Self {
        Text {
            key: key.into(),
            args,
        }
    }

    pub fn render(&self) -> String {
        i18n::fmt(&self.key, &self.args)
    }
}

#[macro_export]
macro_rules! msg {
    ($k:literal) => {
        $crate::models::Text::new($k, vec![])
    };
    ($k:literal, $($a:expr),+ $(,)?) => {
        $crate::models::Text::new($k, vec![$($a.to_string()),+])
    };
}

pub const PATH_DEVICE: &str = "(périphérique)";
pub const PATH_SEVERAL: &str = "(plusieurs)";
pub const PATH_ROOT: &str = "/";

pub fn shown_path(p: &str) -> String {
    match p {
        PATH_DEVICE => tr!("path_device"),
        PATH_SEVERAL => tr!("path_several"),
        other => other.to_string(),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    pub category: Category,
    pub path: String,
    pub message: Text,
}

impl Finding {
    pub fn new(
        severity: Severity,
        category: Category,
        path: impl Into<String>,
        message: Text,
    ) -> Self {
        Finding {
            severity,
            category,
            path: path.into(),
            message,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Smart {
    pub health: Option<String>,
    pub temperature: Option<i64>,
    pub wear: Option<i64>,
    pub power_on_hours: Option<i64>,
    pub read_errors: Option<i64>,
    pub write_errors: Option<i64>,
}

impl Smart {
    pub fn is_empty(&self) -> bool {
        self.health.is_none()
            && self.temperature.is_none()
            && self.wear.is_none()
            && self.power_on_hours.is_none()
            && self.read_errors.is_none()
            && self.write_errors.is_none()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Partition {
    pub number: i64,
    pub letter: String,
    pub size: u64,
    pub kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub mount: String,
    pub label: String,
    pub filesystem: String,
    pub total: u64,
    pub used: u64,
    pub free: u64,
    pub model: String,
    pub serial: String,
    pub vendor_id: String,
    pub product_id: String,
    pub interface: String,
    pub firmware: String,
    pub physical_size: u64,
    pub declared_bus: String,
    pub declared_mbps: f64,
    pub bus_capable: String,
    pub usb_note: String,
    pub is_usb: bool,
    pub kind: DeviceKind,
    pub media_type: String,
    pub partition_style: String,
    pub partitions: Vec<Partition>,
    pub sibling_letters: Vec<String>,
    pub hid_interfaces: Vec<String>,
    pub optical: bool,
    pub has_virtual_cd: bool,
    pub cd_letters: Vec<String>,
    pub cd_instance: String,
    pub disk_number: Option<i64>,
    pub read_only: bool,
    pub usb_instance: String,
    pub smart: Smart,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum DeviceKind {
    Flash,
    ExternalHdd,
    ExternalSsd,
    VirtualCd,
    Folder,
    Image,
    NotUsb,
}

impl DeviceKind {
    pub fn is_virtual_source(self) -> bool {
        matches!(self, DeviceKind::Folder | DeviceKind::Image)
    }

    pub fn label(self) -> String {
        match self {
            DeviceKind::Flash => tr!("kind_flash"),
            DeviceKind::ExternalHdd => tr!("kind_hdd"),
            DeviceKind::ExternalSsd => tr!("kind_ssd"),
            DeviceKind::VirtualCd => tr!("kind_virtual_cd"),
            DeviceKind::Folder => tr!("kind_folder"),
            DeviceKind::Image => tr!("kind_image"),
            DeviceKind::NotUsb => tr!("kind_not_usb"),
        }
    }
}

impl DeviceInfo {
    pub fn new(mount: impl Into<String>) -> Self {
        DeviceInfo {
            mount: mount.into(),
            label: String::new(),
            filesystem: String::new(),
            total: 0,
            used: 0,
            free: 0,
            model: String::new(),
            serial: String::new(),
            vendor_id: String::new(),
            product_id: String::new(),
            interface: String::new(),
            firmware: String::new(),
            physical_size: 0,
            declared_bus: String::new(),
            declared_mbps: 0.0,
            bus_capable: String::new(),
            usb_note: String::new(),
            is_usb: false,
            kind: DeviceKind::Flash,
            media_type: String::new(),
            partition_style: String::new(),
            partitions: Vec::new(),
            sibling_letters: Vec::new(),
            hid_interfaces: Vec::new(),
            optical: false,
            has_virtual_cd: false,
            cd_letters: Vec::new(),
            cd_instance: String::new(),
            disk_number: None,
            read_only: false,
            usb_instance: String::new(),
            smart: Smart::default(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScanResult {
    pub files_scanned: u64,
    pub dirs_scanned: u64,
    pub total_file_bytes: u64,
    pub hidden_count: u64,
    pub hidden_bytes: u64,
    pub unexplained_bytes: u64,
    pub truncated: bool,
    pub duration_s: f64,
    pub findings: Vec<Finding>,
    pub exec_paths: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BenchResult {
    pub size_mb: u64,
    pub write_mbps: f64,
    pub read_mbps: f64,
    pub ratio: Option<f64>,
    pub verdict: Option<Text>,
    pub error: Option<Text>,
    pub write_curve: Vec<f64>,
    pub read_curve: Vec<f64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CapacityResult {
    pub requested_bytes: u64,
    pub tested_bytes: u64,
    pub bad_blocks: u64,
    pub first_bad_offset: Option<u64>,
    pub estimated_real_bytes: u64,
    pub write_mbps: f64,
    pub read_mbps: f64,
    pub partial: bool,
    pub cancelled: bool,
    pub error: Option<Text>,
    pub verdict: Option<Text>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Green,
    Orange,
    Red,
}

impl Level {
    pub fn id(self) -> &'static str {
        match self {
            Level::Green => "green",
            Level::Orange => "orange",
            Level::Red => "red",
        }
    }

    pub fn from_id(s: &str) -> Level {
        match s {
            "red" => Level::Red,
            "orange" => Level::Orange,
            _ => Level::Green,
        }
    }

    pub fn label(self) -> String {
        match self {
            Level::Green => tr!("level_green"),
            Level::Orange => tr!("level_orange"),
            Level::Red => tr!("level_red"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Comparison {
    pub previous_at: String,
    pub previous_score: i64,
    pub score_delta: i64,
    pub read_delta_pct: Option<f64>,
    pub write_delta_pct: Option<f64>,
    pub hidden_delta: i64,
    pub files_delta: i64,
    pub new_findings: Vec<String>,
    pub resolved: usize,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SpeedGrade {
    Good,
    Slow,
    VerySlow,
}

impl SpeedGrade {
    pub fn id(self) -> &'static str {
        match self {
            SpeedGrade::Good => "good",
            SpeedGrade::Slow => "slow",
            SpeedGrade::VerySlow => "very_slow",
        }
    }

    pub fn label(self) -> String {
        match self {
            SpeedGrade::Good => tr!("speed_good"),
            SpeedGrade::Slow => tr!("speed_slow"),
            SpeedGrade::VerySlow => tr!("speed_very_slow"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Deduction {
    pub points: i64,
    pub reason: Text,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditReport {
    pub device: DeviceInfo,
    pub scan: ScanResult,
    pub bench: BenchResult,
    pub score: i64,
    #[serde(default)]
    pub deductions: Vec<Deduction>,
    pub level: Level,
    pub summary: String,
    pub generated_at: String,
    pub comparison: Option<Comparison>,
    pub capacity: Option<CapacityResult>,
}

impl AuditReport {
    pub fn new(device: DeviceInfo) -> Self {
        AuditReport {
            device,
            scan: ScanResult::default(),
            bench: BenchResult::default(),
            score: 100,
            deductions: Vec::new(),
            level: Level::Green,
            summary: String::new(),
            generated_at: chrono::Local::now().format("%Y-%m-%dT%H:%M:%S").to_string(),
            comparison: None,
            capacity: None,
        }
    }

    pub fn speed_grade(&self) -> Option<SpeedGrade> {
        let b = &self.bench;
        if b.error.is_some() || b.size_mb == 0 {
            return None;
        }
        let ratio = b.ratio.unwrap_or(1.0);
        Some(if b.write_mbps < 3.0 || b.read_mbps < 5.0 || ratio < 0.35 {
            SpeedGrade::VerySlow
        } else if ratio < 0.6 {
            SpeedGrade::Slow
        } else {
            SpeedGrade::Good
        })
    }

    pub fn score_breakdown(&self) -> Vec<String> {
        if self.deductions.is_empty() {
            return vec![tr!("score_none")];
        }
        self.deductions
            .iter()
            .map(|d| format!("{} : {}", d.points, d.reason.render()))
            .collect()
    }
}
