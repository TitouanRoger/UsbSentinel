use crate::util::app_dir;
use serde::{Deserialize, Serialize};

fn yes() -> bool {
    true
}
fn bench_mb() -> u64 {
    50
}
fn defender_timeout() -> u64 {
    10
}
fn always() -> String {
    "always".into()
}
fn standard() -> String {
    "standard".into()
}
fn dark() -> String {
    "dark".into()
}

fn lang() -> String {
    crate::i18n::default_lang()
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Restore {
    Device { instance: String },
    Letter { letter: String, volume: String },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Disabled {
    pub label: String,
    pub restore: Restore,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Settings {
    #[serde(default = "yes")]
    pub auto_audit: bool,
    #[serde(default = "yes")]
    pub notifications: bool,
    #[serde(default = "always")]
    pub notify_mode: String,
    #[serde(default = "yes")]
    pub tray_on_close: bool,
    #[serde(default = "bench_mb")]
    pub bench_mb: u64,
    #[serde(default = "yes")]
    pub signatures: bool,
    #[serde(default)]
    pub defender_scan: bool,
    #[serde(default = "defender_timeout")]
    pub defender_timeout: u64,
    #[serde(default = "standard")]
    pub scan_mode: String,
    #[serde(default = "yes")]
    pub check_updates: bool,
    #[serde(default = "yes")]
    pub virustotal: bool,
    #[serde(default)]
    pub vt_key: String,
    #[serde(default)]
    pub disabled: Vec<Disabled>,
    #[serde(default = "dark")]
    pub theme: String,
    #[serde(default = "lang")]
    pub lang: String,
    #[serde(default)]
    pub window: Option<[f32; 4]>,
}

impl Default for Settings {
    fn default() -> Self {
        serde_json::from_str("{}").unwrap()
    }
}

pub fn load() -> Settings {
    std::fs::read_to_string(app_dir().join("settings.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Settings>(t.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_default()
}

pub fn save(s: &Settings) {
    if let Ok(t) = serde_json::to_string_pretty(s) {
        let _ = std::fs::write(app_dir().join("settings.json"), t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_items_survive_a_round_trip() {
        let mut s = Settings::default();
        s.disabled.push(Disabled {
            label: "D:".into(),
            restore: Restore::Letter {
                letter: "D".into(),
                volume: "\\\\?\\Volume{1}\\".into(),
            },
        });
        let back: Settings = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn the_theme_defaults_to_dark() {
        assert_eq!(Settings::default().theme, "dark");
        let s: Settings = serde_json::from_str(r#"{"theme":"light"}"#).unwrap();
        assert_eq!(s.theme, "light");
    }

    #[test]
    fn defaults_fill_missing_fields() {
        let s: Settings = serde_json::from_str(r#"{"bench_mb":256}"#).unwrap();
        assert_eq!(s.bench_mb, 256);
        assert!(s.auto_audit && s.notifications && s.tray_on_close && s.signatures);
        assert!(!s.defender_scan);
        assert!(s.virustotal && s.vt_key.is_empty() && s.disabled.is_empty());
        assert_eq!(
            (
                s.scan_mode.as_str(),
                s.notify_mode.as_str(),
                s.defender_timeout
            ),
            ("standard", "always", 10)
        );
    }
}
