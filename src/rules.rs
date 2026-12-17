use crate::models::{Category, Severity, Text};
use crate::msg;
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

pub const MACRO_EXT: &[&str] = &[
    ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xlam", ".ppam",
];
pub const NET_SHORTCUT_EXT: &[&str] = &[".scf", ".url", ".library-ms", ".searchconnector-ms"];

const LOLBINS: &[&str] = &[
    "cmd.exe",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "msiexec",
    "bitsadmin",
    "certutil",
    "forfiles",
    "wmic",
    "schtasks",
];
const TOKENS: &[&str] = &[
    "cmd.exe",
    "powershell",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    ".vbs",
    ".bat",
    "-enc",
];

fn suspicious_args() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"(?i)-e(nc|ncodedcommand)\b|-w(indowstyle)?\s+hidden|downloadstring|frombase64string|invoke-expression|\biex\b|\.(vbs|vbe|js|jse|bat|cmd|ps1|hta|scr)\b|\\\\[A-Za-z0-9_.\-]+\\",
        )
        .unwrap()
    })
}

fn unc() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)\\\\[A-Za-z0-9_.\-]+\\|file://").unwrap())
}

#[derive(Debug, Default, PartialEq)]
pub struct LnkInfo {
    pub target: String,
    pub relpath: Option<String>,
    pub args: Option<String>,
}

fn u32_at(d: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(p..p + 4)?.try_into().ok()?))
}

fn u16_at(d: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(p..p + 2)?.try_into().ok()?))
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| c as char).collect()
}

pub fn parse_lnk(data: &[u8]) -> Option<LnkInfo> {
    if data.len() < 76 || u32_at(data, 0)? != 0x4C {
        return None;
    }
    let flags = u32_at(data, 20)?;
    let mut pos = 76usize;
    if flags & 0x01 != 0 {
        pos += 2 + u16_at(data, pos)? as usize;
    }
    let mut info = LnkInfo::default();
    if flags & 0x02 != 0 {
        let size = u32_at(data, pos)? as usize;
        let block = data.get(pos..(pos + size).min(data.len()))?;
        if u32_at(block, 8)? & 1 != 0 {
            let off = u32_at(block, 16)? as usize;
            let tail = block.get(off..)?;
            let end = tail.iter().position(|&c| c == 0)?;
            info.target = latin1(&tail[..end]);
        }
        pos += size;
    }
    let unicode = flags & 0x80 != 0;
    for bit in [0x04u32, 0x08, 0x10, 0x20, 0x40] {
        if flags & bit == 0 {
            continue;
        }
        let n = u16_at(data, pos)? as usize;
        pos += 2;
        let len = if unicode { n * 2 } else { n };
        let end = (pos + len).min(data.len());
        let raw = data.get(pos..end).unwrap_or(&[]);
        pos += raw.len();
        let text = if unicode {
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            latin1(raw)
        };
        match bit {
            0x08 => info.relpath = Some(text),
            0x20 => info.args = Some(text),
            _ => {}
        }
    }
    Some(info)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

pub fn analyze_lnk(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut data = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(65536)
        .read_to_end(&mut data)
        .ok()?;
    if let Some(info) = parse_lnk(&data) {
        let target = if info.target.is_empty() {
            info.relpath.clone().unwrap_or_default()
        } else {
            info.target.clone()
        };
        let base = target
            .replace('/', "\\")
            .rsplit('\\')
            .next()
            .unwrap_or("")
            .to_lowercase();
        let args = info.args.unwrap_or_default();
        let args = args.trim();
        if !args.is_empty()
            && (LOLBINS.iter().any(|l| base.starts_with(l)) || suspicious_args().is_match(args))
        {
            let name = if base.is_empty() { "?" } else { &base };
            return Some(format!("{} {}", name, args).chars().take(140).collect());
        }
        return None;
    }
    let lower = data.to_ascii_lowercase();
    for tok in TOKENS {
        let wide: Vec<u8> = tok.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        if contains(&lower, tok.as_bytes()) || contains(&lower, &wide) {
            return Some((*tok).to_string());
        }
    }
    None
}

pub fn inspect_network_file(path: &Path, ext: &str) -> Option<(Severity, Category, Text)> {
    use std::io::Read;
    let mut data = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(8192)
        .read_to_end(&mut data)
        .ok()?;
    let text = String::from_utf8_lossy(&data);
    if unc().is_match(&text) {
        return Some((
            Severity::Critical,
            Category::NetworkShortcut,
            msg!("net_unc", ext),
        ));
    }
    if ext == ".scf" {
        return Some((
            Severity::Warning,
            Category::NetworkShortcut,
            msg!("net_scf"),
        ));
    }
    if ext == ".url" {
        static URL: OnceLock<Regex> = OnceLock::new();
        static EXE: OnceLock<Regex> = OnceLock::new();
        let url = URL.get_or_init(|| Regex::new(r"(?mi)^URL=(.+)$").unwrap());
        let exe =
            EXE.get_or_init(|| Regex::new(r"(?i)\.(exe|bat|cmd|vbs|js|ps1|scr|hta)\s*$").unwrap());
        if let Some(m) = url.captures(&text) {
            if exe.is_match(m[1].trim()) {
                return Some((
                    Severity::Critical,
                    Category::NetworkShortcut,
                    msg!("net_url_exe"),
                ));
            }
        }
    }
    None
}

#[cfg(test)]
pub fn make_lnk(target: &str, args: &str) -> Vec<u8> {
    let base = [target.as_bytes(), &[0]].concat();
    let mut vol = Vec::new();
    for v in [17u32, 3, 0, 0x10] {
        vol.extend(v.to_le_bytes());
    }
    vol.push(0);
    let vol_off = 0x1Cu32;
    let base_off = vol_off + vol.len() as u32;
    let suffix_off = base_off + base.len() as u32;
    let mut info = Vec::new();
    for v in [suffix_off + 1, 0x1C, 1, vol_off, base_off, 0, suffix_off] {
        info.extend(v.to_le_bytes());
    }
    info.extend(&vol);
    info.extend(&base);
    info.push(0);
    let flags = 0x02u32 | 0x20 | 0x80;
    let mut out = Vec::new();
    out.extend(0x4Cu32.to_le_bytes());
    out.extend([0x01, 0x14, 0x02]);
    out.extend([0u8; 13]);
    out.extend(flags.to_le_bytes());
    out.extend([0u8; 52]);
    out.extend(&info);
    out.extend((args.chars().count() as u16).to_le_bytes());
    out.extend(args.encode_utf16().flat_map(|u| u.to_le_bytes()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(dir: &Path, target: &str, args: &str) -> Option<String> {
        let p = dir.join("x.lnk");
        std::fs::write(&p, make_lnk(target, args)).unwrap();
        analyze_lnk(&p)
    }

    #[test]
    fn lnk_parsing_and_verdicts() {
        let info = parse_lnk(&make_lnk(
            r"C:\Windows\System32\cmd.exe",
            "/c start evil.exe",
        ))
        .unwrap();
        assert_eq!(info.target, r"C:\Windows\System32\cmd.exe");
        assert_eq!(info.args.as_deref(), Some("/c start evil.exe"));
        let d = tempfile::tempdir().unwrap();
        assert!(verdict(
            d.path(),
            r"C:\Windows\System32\cmd.exe",
            "/c start evil.exe"
        )
        .unwrap()
        .contains("cmd.exe"));
        assert!(verdict(
            d.path(),
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "-enc AAAA"
        )
        .unwrap()
        .contains("powershell"));
        assert!(verdict(d.path(), r"C:\Tools\app.exe", "-windowstyle hidden run.vbs").is_some());
        assert!(verdict(d.path(), r"C:\Program Files\App\app.exe", "--profile work").is_none());
        assert!(verdict(
            d.path(),
            r"C:\Program Files\Chrome\chrome.exe",
            "https://exemple.fr"
        )
        .is_none());
        assert!(verdict(d.path(), r"C:\Windows\System32\cmd.exe", "").is_none());
    }

    #[test]
    fn unreadable_lnk_falls_back_to_keywords() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("raccourci.lnk");
        let mut data = b"L\0\0\0".to_vec();
        data.extend(
            "cmd.exe /c evil.bat"
                .encode_utf16()
                .flat_map(|u| u.to_le_bytes()),
        );
        std::fs::write(&p, data).unwrap();
        assert_eq!(analyze_lnk(&p).as_deref(), Some("cmd.exe"));
    }

    #[test]
    fn network_shortcuts() {
        let d = tempfile::tempdir().unwrap();
        let write = |n: &str, t: &str| {
            let p = d.path().join(n);
            std::fs::write(&p, t).unwrap();
            p
        };
        let p = write("a.scf", "[Shell]\nIconFile=\\\\10.0.0.5\\share\\x.ico\n");
        assert_eq!(
            inspect_network_file(&p, ".scf").unwrap().0,
            Severity::Critical
        );
        let p = write("b.url", "[InternetShortcut]\nURL=file:///C:/x/evil.exe\n");
        assert_eq!(
            inspect_network_file(&p, ".url").unwrap().0,
            Severity::Critical
        );
        let p = write("c.url", "[InternetShortcut]\r\nURL=https://exemple.fr\r\n");
        assert!(inspect_network_file(&p, ".url").is_none());
        let p = write(
            "d.url",
            "[InternetShortcut]\r\nURL=https://exemple.fr/setup.exe\r\n",
        );
        assert_eq!(
            inspect_network_file(&p, ".url").unwrap().0,
            Severity::Critical
        );
        let p = write("e.scf", "[Shell]\nCommand=2\n");
        assert_eq!(
            inspect_network_file(&p, ".scf").unwrap().0,
            Severity::Warning
        );
    }
}
