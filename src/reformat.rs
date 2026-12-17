use crate::ps;
use crate::tr;
use crate::volumes::is_system_volume;
use regex::Regex;
use std::time::Duration;

pub const ALLOWED_FS: [&str; 3] = ["exFAT", "NTFS", "FAT32"];
pub const FAT32_MAX: u64 = 32 * (1 << 30);

pub fn sanitize_label(label: &str, fs: &str) -> String {
    let clean: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '-'))
        .collect();
    let limit = if fs == "NTFS" { 32 } else { 11 };
    let clean: String = clean.trim().chars().take(limit).collect();
    if fs == "FAT32" {
        clean.to_uppercase()
    } else {
        clean
    }
}

pub fn validate(mount: &str, is_usb: bool, fs: &str, size: u64, system: bool) -> Option<String> {
    let drive = mount.trim_end_matches(['\\', '/']);
    if system {
        return Some(tr!("fmt_err_system"));
    }
    if !is_usb {
        return Some(tr!("fmt_err_not_usb"));
    }
    if !Regex::new(r"^[A-Za-z]:$").unwrap().is_match(drive) {
        return Some(tr!("fmt_err_letter"));
    }
    if !ALLOWED_FS.contains(&fs) {
        return Some(tr!("fmt_err_fs"));
    }
    if fs == "FAT32" && size > FAT32_MAX {
        return Some(tr!("fmt_err_fat32"));
    }
    None
}

pub fn build_script(letter: char, fs: &str, label: &str) -> String {
    format!(
        "$ErrorActionPreference='Stop'\ntry {{ Format-Volume -DriveLetter {} -FileSystem {} -NewFileSystemLabel '{}' -Confirm:$false -Force | Out-Null; exit 0 }} catch {{ exit 1 }}",
        letter.to_ascii_uppercase(),
        fs,
        sanitize_label(label, fs)
    )
}

pub fn reformat_volume(
    mount: &str,
    fs: &str,
    label: &str,
    is_usb: bool,
    size: u64,
) -> (bool, String) {
    if let Some(err) = validate(mount, is_usb, fs, size, is_system_volume(mount)) {
        return (false, err);
    }
    if !cfg!(windows) {
        return (false, tr!("fmt_err_windows_only"));
    }
    let letter = mount.chars().next().unwrap_or('?');
    let inner = ps::encode(&build_script(letter, fs, label));
    let outer = format!(
        "try {{ $p = Start-Process -FilePath powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-EncodedCommand','{}' }} catch {{ exit 2 }}; exit $p.ExitCode",
        inner
    );
    match ps::run(&outer, None, Duration::from_secs(3600), &|| false) {
        Err(_) => (false, tr!("fmt_timeout")),
        Ok(out) => match out.code {
            0 => (true, tr!("fmt_done", letter.to_ascii_uppercase(), fs)),
            2 => (false, tr!("fmt_refused")),
            _ => (false, tr!("fmt_failed")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_and_script() {
        assert!(validate("E:\\", true, "exFAT", 64 << 30, false).is_none());
        assert!(validate("E:\\", false, "exFAT", 10, false)
            .unwrap()
            .contains("USB"));
        assert!(validate("E:\\", true, "FAT32", 64 << 30, false)
            .unwrap()
            .contains("32 Go"));
        assert!(validate("E:\\", true, "ext4", 10, false)
            .unwrap()
            .contains("non pris"));
        assert!(validate("E\\evil", true, "exFAT", 10, false)
            .unwrap()
            .contains("invalide"));
        let lab = sanitize_label("A'; rm -rf / #\"X", "exFAT");
        assert!(lab
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " _-".contains(c)));
        assert_eq!(
            sanitize_label("clé usb très longue", "FAT32"),
            "CL USB TRS "
        );
        let script = build_script('e', "exFAT", "MaCle");
        assert!(script.contains("-DriveLetter E") && script.contains("'MaCle'"));
    }

    #[test]
    fn the_system_volume_is_never_reformatted() {
        assert!(validate("C:\\", true, "exFAT", 10, true)
            .unwrap()
            .contains("système"));
    }
}
