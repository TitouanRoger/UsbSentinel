use crate::ps;
use crate::tr;
use std::path::Path;
use std::time::Duration;

const EXTENSIONS: &[&str] = &["iso", "vhd", "vhdx"];

pub fn supported(path: &Path) -> bool {
    path.extension()
        .map(|e| EXTENSIONS.iter().any(|x| e.eq_ignore_ascii_case(x)))
        .unwrap_or(false)
}

pub fn extensions() -> &'static [&'static str] {
    EXTENSIONS
}

fn quoted(path: &str) -> Option<String> {
    (!path.is_empty() && !path.chars().any(char::is_control))
        .then(|| format!("'{}'", path.replace('\'', "''")))
}

pub fn mount_script(path: &str) -> Option<String> {
    let p = quoted(path)?;
    Some(format!(
        "$ErrorActionPreference='Stop'\n$p = {}\ntry {{\n  $img = Mount-DiskImage -ImagePath $p -Access ReadOnly -PassThru\n  Start-Sleep -Milliseconds 700\n  $l = @()\n  $disk = $img | Get-Disk -ErrorAction SilentlyContinue\n  if ($disk) {{ $l = @($disk | Get-Partition | Where-Object DriveLetter | ForEach-Object {{ \"$($_.DriveLetter)\" }}) }}\n  if (-not $l) {{ $l = @($img | Get-Volume | Where-Object DriveLetter | ForEach-Object {{ \"$($_.DriveLetter)\" }}) }}\n  if ($l) {{ $l[0] }} else {{ Dismount-DiskImage -ImagePath $p | Out-Null; exit 3 }}\n}} catch {{ Write-Output $_.Exception.Message; exit 1 }}",
        p
    ))
}

pub fn dismount_script(path: &str) -> Option<String> {
    quoted(path).map(|p| format!("Dismount-DiskImage -ImagePath {} | Out-Null", p))
}

pub fn parse_mount(code: i32, stdout: &str) -> Result<String, String> {
    let first = stdout.lines().map(str::trim).find(|l| !l.is_empty());
    match (code, first) {
        (0, Some(l)) if l.len() == 1 && l.as_bytes()[0].is_ascii_alphabetic() => {
            Ok(l.to_uppercase())
        }
        (3, _) => Err(tr!("image_no_volume")),
        (_, Some(m)) => Err(tr!("image_mount_failed", m)),
        _ => Err(tr!("image_mount_failed", "-")),
    }
}

pub fn mount(path: &str) -> Result<String, String> {
    if !cfg!(windows) {
        return Err(tr!("fmt_err_windows_only"));
    }
    let script = mount_script(path).ok_or_else(|| tr!("image_mount_failed", "-"))?;
    match ps::run(&script, None, Duration::from_secs(60), &|| false) {
        Ok(o) => parse_mount(o.code, &o.stdout),
        Err(_) => Err(tr!("fmt_timeout")),
    }
}

pub fn dismount(path: &str) {
    if let Some(script) = dismount_script(path) {
        let _ = ps::run(&script, None, Duration::from_secs(30), &|| false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_image_types_are_accepted() {
        assert!(supported(Path::new("C:/x/Win.ISO")));
        assert!(supported(Path::new("a.vhdx")));
        assert!(!supported(Path::new("a.zip")));
        assert!(!supported(Path::new("noext")));
    }

    #[test]
    fn paths_are_quoted_safely() {
        let s = mount_script("C:\\it's\\a.iso").unwrap();
        assert!(s.contains("$p = 'C:\\it''s\\a.iso'"));
        assert!(s.contains("-Access ReadOnly"));
        assert!(mount_script("a\nb").is_none());
        assert!(mount_script("").is_none());
        assert!(dismount_script("C:\\a.iso")
            .unwrap()
            .contains("Dismount-DiskImage -ImagePath 'C:\\a.iso'"));
    }

    #[test]
    fn mount_output_gives_a_letter_or_an_error() {
        assert_eq!(parse_mount(0, "\r\ne\r\n"), Ok("E".to_string()));
        assert!(parse_mount(3, "").is_err());
        assert!(parse_mount(1, "accès refusé")
            .unwrap_err()
            .contains("accès refusé"));
        assert!(parse_mount(0, "EE").is_err());
    }
}
