use crate::models::{Category, Finding, Severity, PATH_ROOT};
use crate::msg;
use crate::ps::{run_command, Failure};
use regex::Regex;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

pub fn find_mpcmdrun() -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let program_data = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let platform = PathBuf::from(program_data)
        .join("Microsoft")
        .join("Windows Defender")
        .join("Platform");
    let mut versions: Vec<PathBuf> = std::fs::read_dir(platform)
        .ok()?
        .flatten()
        .map(|e| e.path().join("MpCmdRun.exe"))
        .collect();
    versions.sort();
    let program_files =
        std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    versions.push(
        PathBuf::from(program_files)
            .join("Windows Defender")
            .join("MpCmdRun.exe"),
    );
    versions.into_iter().rev().find(|p| p.exists())
}

pub fn parse_output(text: &str, code: i32) -> (Option<u32>, Vec<String>) {
    let useful_re = Regex::new(r"(?i)threat|menace|found|trouv").unwrap();
    let useful: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && useful_re.is_match(l))
        .map(String::from)
        .collect();
    let found = Regex::new(r"(?i)found\s+(\d+)\s+threats?").unwrap();
    let found_fr = Regex::new(r"(?i)(\d+)\s+menace").unwrap();
    if let Some(m) = found.captures(text).or_else(|| found_fr.captures(text)) {
        return (m[1].parse().ok(), useful);
    }
    if Regex::new(r"(?i)found no threats|aucune menace")
        .unwrap()
        .is_match(text)
    {
        return (Some(0), useful);
    }
    (if code == 0 { Some(0) } else { None }, useful)
}

pub fn defender_scan(mount: &str, timeout_s: u64, cancelled: &dyn Fn() -> bool) -> Vec<Finding> {
    let info = |text| {
        vec![Finding::new(
            Severity::Info,
            Category::Antivirus,
            PATH_ROOT,
            text,
        )]
    };
    let Some(exe) = find_mpcmdrun() else {
        return info(msg!("av_not_found"));
    };
    let mut cmd = Command::new(exe);
    cmd.args(["-Scan", "-ScanType", "3", "-File", mount]);
    match run_command(cmd, None, Duration::from_secs(timeout_s), cancelled) {
        Err(Failure::Cancelled) => Vec::new(),
        Err(Failure::Timeout) => info(msg!("av_timeout", timeout_s / 60)),
        Err(Failure::Spawn) => info(msg!("av_unavailable", "-")),
        Ok(out) => match parse_output(&out.stdout, out.code) {
            (Some(n), lines) if n > 0 => {
                let detail = lines
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" | ");
                vec![Finding::new(
                    Severity::Critical,
                    Category::Antivirus,
                    PATH_ROOT,
                    msg!("av_threats", n, detail),
                )]
            }
            (None, _) => info(msg!("av_unavailable", out.code)),
            _ => Vec::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_parsing() {
        assert_eq!(
            parse_output("Scanning D:\\ found no threats.", 0).0,
            Some(0)
        );
        assert_eq!(parse_output("Scanning D:\\ found 2 threats.", 2).0, Some(2));
        assert_eq!(parse_output("erreur inconnue", 5).0, None);
    }
}
