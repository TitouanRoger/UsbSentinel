use crate::device_info::query_device;
use crate::models::Level;
use crate::pipeline::{audit_device, AuditOptions, ScanMode};
use crate::{console, i18n, report, seal, settings, tr};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Text,
    Json,
    Html,
}

#[derive(Debug, PartialEq)]
pub struct Args {
    pub path: String,
    pub format: Format,
    pub out: Option<String>,
    pub mode: Option<ScanMode>,
    pub bench: bool,
}

#[derive(Debug, PartialEq)]
pub enum Parsed {
    Run(Args),
    Verify(String),
    Help,
    Invalid(String),
}

pub fn wanted(args: &[String]) -> bool {
    args.iter()
        .any(|a| matches!(a.as_str(), "--audit" | "--verify" | "--help" | "-h"))
}

pub fn parse(args: &[String]) -> Parsed {
    let mut path = None;
    let mut format = Format::Text;
    let mut out = None;
    let mut mode = None;
    let mut bench = true;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let flag = arg.as_str();
        match flag {
            "--help" | "-h" => return Parsed::Help,
            "--no-bench" => bench = false,
            "--audit" | "--verify" | "--out" | "--format" | "--mode" => {
                let Some(value) = it.next() else {
                    return Parsed::Invalid(tr!("cli_missing_value", flag));
                };
                match (flag, value.as_str()) {
                    ("--audit", _) => path = Some(value.clone()),
                    ("--verify", _) => return Parsed::Verify(value.clone()),
                    ("--out", _) => out = Some(value.clone()),
                    ("--format", "text") => format = Format::Text,
                    ("--format", "json") => format = Format::Json,
                    ("--format", "html") => format = Format::Html,
                    ("--mode", "quick" | "standard" | "full") => {
                        mode = Some(ScanMode::from_id(value))
                    }
                    _ => return Parsed::Invalid(tr!("cli_bad_value", flag, value)),
                }
            }
            other => return Parsed::Invalid(tr!("cli_unknown", other)),
        }
    }
    match path {
        Some(path) => Parsed::Run(Args {
            path,
            format,
            out,
            mode,
            bench,
        }),
        None => Parsed::Invalid(tr!("cli_missing_value", "--audit")),
    }
}

pub fn exit_code(level: Level) -> i32 {
    match level {
        Level::Green => 0,
        Level::Orange => 1,
        Level::Red => 2,
    }
}

fn normalize(path: &str) -> String {
    let trimmed = path.trim_end_matches(['\\', '/']);
    let bare = trimmed.len() == 2 && trimmed.as_bytes()[1] == b':';
    if bare || trimmed.is_empty() {
        format!("{}\\", trimmed)
    } else {
        trimmed.to_string()
    }
}

pub fn run(args: &[String]) -> i32 {
    console::attach();
    let st = settings::load();
    i18n::set(&st.lang);
    match parse(args) {
        Parsed::Help => {
            println!("{}", tr!("cli_usage"));
            0
        }
        Parsed::Invalid(e) => {
            eprintln!("{}\n\n{}", e, tr!("cli_usage"));
            3
        }
        Parsed::Run(a) => execute(&a, &st),
        Parsed::Verify(file) => verify(&file),
    }
}

fn verify(file: &str) -> i32 {
    let path = Path::new(file);
    match seal::verify(path) {
        Ok(check) => {
            println!("{}", seal::describe(path, &check));
            match check {
                seal::Check::Intact => 0,
                seal::Check::Modified => 1,
                seal::Check::NoSeal => 3,
            }
        }
        Err(e) => {
            eprintln!("{}", tr!("cli_error_write", file, e));
            3
        }
    }
}

fn execute(a: &Args, st: &settings::Settings) -> i32 {
    let mount = normalize(&a.path);
    if !Path::new(&mount).is_dir() {
        eprintln!("{}", tr!("cli_error_path", a.path));
        return 3;
    }
    let mode = a.mode.unwrap_or_else(|| ScanMode::from_id(&st.scan_mode));
    let opts = AuditOptions {
        bench_mb: st.bench_mb,
        run_bench: a.bench,
        scan_mode: mode,
        signatures: st.signatures,
        defender: st.defender_scan,
        defender_timeout_s: st.defender_timeout * 60,
        virustotal: st.virustotal,
        vt_key: st.vt_key.trim().to_string(),
    };
    let Some(r) = audit_device(
        query_device(&mount),
        &opts,
        &mode.limits(),
        &|_| {},
        &|_| {},
        &|| false,
    ) else {
        return 3;
    };
    let text = match a.format {
        Format::Text => report::summary_text(&r),
        Format::Json => serde_json::to_string_pretty(&report::report_json(&r)).unwrap_or_default(),
        Format::Html => report::html(&r),
    };
    match &a.out {
        Some(file) => {
            if let Err(e) = std::fs::write(file, text) {
                eprintln!("{}", tr!("cli_error_write", file, e));
                return 3;
            }
            match seal::seal(Path::new(file)) {
                Ok(hash) => eprintln!("{}", tr!("cli_sealed", hash)),
                Err(e) => {
                    eprintln!("{}", tr!("cli_error_write", file, e));
                    return 3;
                }
            }
        }
        None => println!("{}", text),
    }
    exit_code(r.level)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_full_command_line_is_understood() {
        let p = parse(&args(&[
            "--audit",
            "E:",
            "--format",
            "json",
            "--out",
            "r.json",
            "--mode",
            "quick",
            "--no-bench",
        ]));
        assert_eq!(
            p,
            Parsed::Run(Args {
                path: "E:".into(),
                format: Format::Json,
                out: Some("r.json".into()),
                mode: Some(ScanMode::Quick),
                bench: false,
            })
        );
    }

    #[test]
    fn mistakes_are_reported() {
        assert!(matches!(parse(&args(&["--audit"])), Parsed::Invalid(_)));
        assert!(matches!(
            parse(&args(&["--audit", "E:", "--format", "pdf"])),
            Parsed::Invalid(_)
        ));
        assert!(matches!(
            parse(&args(&["--audit", "E:", "--wat"])),
            Parsed::Invalid(_)
        ));
        assert!(matches!(
            parse(&args(&["--format", "json"])),
            Parsed::Invalid(_)
        ));
        assert_eq!(parse(&args(&["--help"])), Parsed::Help);
    }

    #[test]
    fn only_cli_flags_switch_to_the_command_line() {
        assert!(wanted(&args(&["--audit", "E:"])));
        assert!(wanted(&args(&["-h"])));
        assert!(!wanted(&args(&["E:\\", "--background"])));
    }

    #[test]
    fn exit_codes_follow_the_level() {
        assert_eq!(
            [Level::Green, Level::Orange, Level::Red].map(exit_code),
            [0, 1, 2]
        );
        assert_eq!(normalize("E:"), "E:\\");
        assert_eq!(normalize("C:\\dir\\"), "C:\\dir");
    }

    #[test]
    fn a_folder_is_audited_end_to_end() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.txt"), "x").unwrap();
        let out = d.path().join("out.json");
        let a = Args {
            path: d.path().to_string_lossy().into_owned(),
            format: Format::Json,
            out: Some(out.to_string_lossy().into_owned()),
            mode: Some(ScanMode::Quick),
            bench: false,
        };
        let st = settings::Settings {
            signatures: false,
            virustotal: false,
            ..settings::Settings::default()
        };
        assert_eq!(execute(&a, &st), 0);
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(out).unwrap()).unwrap();
        assert_eq!(v["score"], 100);
    }
}
