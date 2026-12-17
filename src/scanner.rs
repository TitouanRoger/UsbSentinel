use crate::models::{Category, DeviceInfo, Finding, ScanResult, Severity, Text, PATH_ROOT};
use crate::rules::{analyze_lnk, inspect_network_file, MACRO_EXT, NET_SHORTCUT_EXT};
use crate::streams::alternate_streams;
use crate::{msg, tr};
use regex::Regex;
use std::fs::Metadata;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const EXEC_EXT: &[&str] = &[
    ".exe", ".scr", ".com", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".ps1", ".msi",
    ".jar", ".hta", ".pif", ".cpl", ".dll",
];
const SCRIPT_EXT: &[&str] = &[
    ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".ps1", ".hta", ".pif",
];
const DATA_EXT: &[&str] = &[
    ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".mp3", ".mp4", ".zip", ".rar", ".avi", ".mkv",
];
const SIGN_EXT: &[&str] = &[".exe", ".msi", ".scr", ".sys", ".cpl"];
const SKIP_DIRS: &[&str] = &[
    "system volume information",
    "$recycle.bin",
    "recycler",
    ".trashes",
    ".spotlight-v100",
    ".fseventsd",
];

const ATTR_HIDDEN: u32 = 0x2;
const ATTR_SYSTEM: u32 = 0x4;
const MAX_HIDDEN_FINDINGS: usize = 40;
const MAX_MAGIC_CHECKS: usize = 1500;
const MAX_MACRO_FINDINGS: usize = 15;
const MAX_ADS_FINDINGS: usize = 15;

pub struct ScanLimits {
    pub max_entries: usize,
    pub time_budget: Duration,
}

impl ScanLimits {
    pub fn standard() -> Self {
        ScanLimits {
            max_entries: 300_000,
            time_budget: Duration::from_secs(90),
        }
    }
}

#[cfg(windows)]
fn attrs(md: &Metadata) -> u32 {
    use std::os::windows::fs::MetadataExt;
    md.file_attributes()
}

#[cfg(not(windows))]
fn attrs(_md: &Metadata) -> u32 {
    0
}

fn ext_of(name_lower: &str) -> String {
    Path::new(name_lower)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default()
}

fn parse_autorun(path: &Path) -> Vec<String> {
    let mut data = Vec::new();
    if std::fs::File::open(path)
        .and_then(|f| f.take(16384).read_to_end(&mut data))
        .is_err()
    {
        return Vec::new();
    }
    let re =
        Regex::new(r"(?i)^\s*(open|shellexecute|shell\\\w+\\command|action|icon)\s*=").unwrap();
    String::from_utf8_lossy(&data)
        .lines()
        .map(str::trim)
        .filter(|l| re.is_match(l))
        .map(String::from)
        .collect()
}

fn is_mz(path: &Path) -> bool {
    let mut head = [0u8; 2];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && &head == b"MZ"
}

fn add(res: &mut ScanResult, root: &Path, sev: Severity, cat: Category, path: &Path, text: Text) {
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned();
    res.findings.push(Finding::new(sev, cat, rel, text));
}

pub fn scan_volume(
    dev: &DeviceInfo,
    limits: &ScanLimits,
    progress: &dyn Fn(f32, &str),
    cancelled: &dyn Fn() -> bool,
) -> ScanResult {
    let double_ext = Regex::new(
        r"(?i)\.(jpe?g|png|gif|pdf|docx?|xlsx?|pptx?|txt|mp3|mp4|zip|rar)\.(exe|scr|com|bat|cmd|vbs|js|ps1|lnk|pif)$",
    )
    .unwrap();
    let autorun_exec = Regex::new(r"(?i)^\s*(open|shellexecute|shell\\)").unwrap();

    let mut res = ScanResult::default();
    let t0 = Instant::now();
    let root = PathBuf::from(&dev.mount);
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
    let (mut hidden_reported, mut magic_checks, mut seen) = (0usize, 0usize, 0usize);
    let (mut macro_reported, mut ads_reported, mut ads_checked) = (0usize, 0usize, 0usize);
    let ads_limit = 50_000.min(limits.max_entries / 6);
    let ads_enabled = cfg!(windows) && dev.filesystem.eq_ignore_ascii_case("NTFS");
    let mut cands: Vec<(usize, String)> = Vec::new();
    let mut last_progress = Instant::now();

    while let Some((current, depth)) = stack.pop() {
        if cancelled() {
            break;
        }
        if seen >= limits.max_entries || t0.elapsed() > limits.time_budget {
            res.truncated = true;
            break;
        }
        let Ok(rd) = std::fs::read_dir(&current) else {
            continue;
        };
        let entries: Vec<_> = rd.flatten().collect();
        res.dirs_scanned += 1;
        let hidden_dirs: Vec<String> = entries
            .iter()
            .filter_map(|e| {
                let md = e.metadata().ok()?;
                (md.is_dir() && attrs(&md) & ATTR_HIDDEN != 0)
                    .then(|| e.file_name().to_string_lossy().to_lowercase())
            })
            .collect();

        for e in &entries {
            seen += 1;
            if seen > limits.max_entries || (seen & 255 == 0 && t0.elapsed() > limits.time_budget) {
                res.truncated = true;
                break;
            }
            let Ok(md) = e.metadata() else {
                continue;
            };
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let name_l = name.to_lowercase();
            let a = attrs(&md);
            let hidden = a & ATTR_HIDDEN != 0 || (!cfg!(windows) && name.starts_with('.'));
            let system = a & ATTR_SYSTEM != 0;
            let ext = ext_of(&name_l);
            let size = md.len();

            if md.is_dir() {
                if SKIP_DIRS.contains(&name_l.as_str()) {
                    continue;
                }
                if hidden {
                    res.hidden_count += 1;
                    if hidden_reported < MAX_HIDDEN_FINDINGS {
                        hidden_reported += 1;
                        let text = if system {
                            msg!("hidden_dir_system")
                        } else {
                            msg!("hidden_dir")
                        };
                        add(
                            &mut res,
                            &root,
                            Severity::Warning,
                            Category::HiddenFile,
                            &path,
                            text,
                        );
                    }
                }
                stack.push((path, depth + 1));
                continue;
            }

            res.files_scanned += 1;
            res.total_file_bytes += size;
            if hidden {
                res.hidden_count += 1;
                res.hidden_bytes += size;
            }

            if depth == 0 && name_l == "autorun.inf" {
                let lines = parse_autorun(&path);
                if lines.iter().any(|l| autorun_exec.is_match(l)) {
                    let shown = lines
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" | ");
                    add(
                        &mut res,
                        &root,
                        Severity::Critical,
                        Category::Autorun,
                        &path,
                        msg!("autorun_runs", shown),
                    );
                } else {
                    add(
                        &mut res,
                        &root,
                        Severity::Warning,
                        Category::Autorun,
                        &path,
                        msg!("autorun_present"),
                    );
                }
            }
            if double_ext.is_match(&name_l) {
                add(
                    &mut res,
                    &root,
                    Severity::Critical,
                    Category::DoubleExtension,
                    &path,
                    msg!("double_extension"),
                );
            }
            if ext == ".lnk" {
                let stem = Path::new(&name_l)
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if hidden_dirs.contains(&stem) {
                    add(
                        &mut res,
                        &root,
                        Severity::Critical,
                        Category::SuspiciousShortcut,
                        &path,
                        msg!("lnk_replaces_dir"),
                    );
                } else if let Some(why) = analyze_lnk(&path) {
                    add(
                        &mut res,
                        &root,
                        Severity::Critical,
                        Category::SuspiciousShortcut,
                        &path,
                        msg!("lnk_runs", why),
                    );
                }
            }
            if MACRO_EXT.contains(&ext.as_str()) && macro_reported < MAX_MACRO_FINDINGS {
                macro_reported += 1;
                add(
                    &mut res,
                    &root,
                    Severity::Warning,
                    Category::OfficeMacros,
                    &path,
                    msg!("office_macros"),
                );
            }
            if NET_SHORTCUT_EXT.contains(&ext.as_str()) {
                if let Some((sev, cat, text)) = inspect_network_file(&path, &ext) {
                    add(&mut res, &root, sev, cat, &path, text);
                }
            }
            if ext == ".hta" && depth > 0 && !hidden {
                add(
                    &mut res,
                    &root,
                    Severity::Warning,
                    Category::RiskyScript,
                    &path,
                    msg!("hta_risk"),
                );
            }
            if ads_enabled && ads_checked < ads_limit {
                ads_checked += 1;
                for (stream, ssize) in alternate_streams(&path) {
                    if ads_reported >= MAX_ADS_FINDINGS {
                        break;
                    }
                    let is_pe = is_mz(Path::new(&format!("{}:{}", path.display(), stream)));
                    if is_pe {
                        ads_reported += 1;
                        add(
                            &mut res,
                            &root,
                            Severity::Critical,
                            Category::AlternateStream,
                            &path,
                            msg!("ads_exec", stream),
                        );
                    } else if ssize >= 1024 {
                        ads_reported += 1;
                        add(
                            &mut res,
                            &root,
                            Severity::Warning,
                            Category::AlternateStream,
                            &path,
                            msg!("ads_stream", stream, ssize),
                        );
                    }
                }
            }
            if SIGN_EXT.contains(&ext.as_str()) && cands.len() < 2000 {
                cands.push((depth, path.to_string_lossy().into_owned()));
            }
            if EXEC_EXT.contains(&ext.as_str()) {
                if hidden {
                    add(
                        &mut res,
                        &root,
                        Severity::Critical,
                        Category::HiddenExecutable,
                        &path,
                        msg!("hidden_executable"),
                    );
                } else if depth == 0 && SCRIPT_EXT.contains(&ext.as_str()) {
                    add(
                        &mut res,
                        &root,
                        Severity::Warning,
                        Category::RootScript,
                        &path,
                        msg!("root_script"),
                    );
                }
            } else if DATA_EXT.contains(&ext.as_str())
                && depth <= 3
                && size > 1024
                && size < 50_000_000
                && magic_checks < MAX_MAGIC_CHECKS
            {
                magic_checks += 1;
                if is_mz(&path) {
                    add(
                        &mut res,
                        &root,
                        Severity::Critical,
                        Category::DisguisedExecutable,
                        &path,
                        msg!("disguised_pe", ext),
                    );
                }
            }
            if hidden
                && !system
                && !EXEC_EXT.contains(&ext.as_str())
                && hidden_reported < MAX_HIDDEN_FINDINGS
            {
                hidden_reported += 1;
                add(
                    &mut res,
                    &root,
                    Severity::Info,
                    Category::HiddenFile,
                    &path,
                    msg!("hidden_file", size),
                );
            }
        }

        if res.truncated {
            break;
        }
        if last_progress.elapsed() > Duration::from_millis(120) {
            last_progress = Instant::now();
            progress(
                (seen as f32 / (seen as f32 + 20000.0)).min(0.95),
                &tr!("scan_progress", res.files_scanned),
            );
        }
    }

    cands.sort();
    res.exec_paths = cands.into_iter().take(150).map(|(_, p)| p).collect();

    res.unexplained_bytes = dev.used.saturating_sub(res.total_file_bytes);
    if !res.truncated
        && !dev.optical
        && dev.used > 0
        && res.unexplained_bytes as f64 > (512.0 * 1048576.0_f64).max(0.15 * dev.used as f64)
    {
        res.findings.push(Finding::new(
            Severity::Warning,
            Category::Space,
            PATH_ROOT,
            msg!(
                "unexplained_space",
                format!("{:.0}", res.unexplained_bytes as f64 / 1048576.0)
            ),
        ));
    }
    if dev.physical_size > 0 && dev.total as f64 > dev.physical_size as f64 * 1.01 {
        res.findings.push(Finding::new(
            Severity::Warning,
            Category::Capacity,
            PATH_ROOT,
            msg!("volume_larger_than_disk"),
        ));
    }

    res.duration_s = t0.elapsed().as_secs_f64();
    progress(1.0, &tr!("scan_done"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::make_lnk;

    fn device(root: &Path) -> DeviceInfo {
        let mut d = DeviceInfo::new(format!("{}/", root.display()));
        d.total = 1_000_000_000;
        d.used = 1_000_000;
        d
    }

    fn scan(root: &Path) -> ScanResult {
        scan_volume(&device(root), &ScanLimits::standard(), &|_, _| {}, &|| {
            false
        })
    }

    fn write(root: &Path, name: &str, data: &[u8]) {
        std::fs::write(root.join(name), data).unwrap();
    }

    #[cfg(windows)]
    fn hide(path: &Path) {
        let status = std::process::Command::new("attrib")
            .arg("+H")
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[cfg(not(windows))]
    fn hide(_: &Path) {}

    #[test]
    fn detects_threats_and_ignores_clean_files() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "autorun.inf", b"[autorun]\nopen=evil.exe\n");
        write(
            r,
            "photo.jpg.exe",
            &[b"MZ".as_slice(), &[b'0'; 2000]].concat(),
        );
        write(
            r,
            "vacances.jpg",
            &[b"MZ".as_slice(), &[b'0'; 2000]].concat(),
        );
        let mut lnk = b"L\0\0\0".to_vec();
        lnk.extend(
            "cmd.exe /c evil.bat"
                .encode_utf16()
                .flat_map(|u| u.to_le_bytes()),
        );
        write(r, "raccourci.lnk", &lnk);
        write(r, ".cache.exe", b"x");
        hide(&r.join(".cache.exe"));
        write(r, "ok.txt", b"hello");
        let res = scan(r);
        let cats: Vec<Category> = res
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .map(|f| f.category)
            .collect();
        for c in [
            Category::Autorun,
            Category::DoubleExtension,
            Category::DisguisedExecutable,
            Category::SuspiciousShortcut,
            Category::HiddenExecutable,
        ] {
            assert!(cats.contains(&c), "{:?} manquant", c);
        }
        assert!(!res.findings.iter().any(|f| f.path.contains("ok.txt")));
        assert!(res.exec_paths.iter().any(|p| p.ends_with("photo.jpg.exe")));
    }

    #[test]
    fn new_rules() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "budget.xlsm", b"PK");
        write(r, "piege.scf", b"IconFile=\\\\10.0.0.5\\s\\i.ico");
        write(
            r,
            "bon.lnk",
            &make_lnk(r"C:\Program Files\App\app.exe", "--x"),
        );
        write(
            r,
            "mauvais.lnk",
            &make_lnk(r"C:\Windows\System32\cmd.exe", "/c evil.bat"),
        );
        std::fs::create_dir(r.join("sub")).unwrap();
        write(&r.join("sub"), "page.hta", b"x");
        let found: Vec<(Category, String)> = scan(r)
            .findings
            .into_iter()
            .map(|f| (f.category, f.path))
            .collect();
        for c in [
            Category::OfficeMacros,
            Category::NetworkShortcut,
            Category::SuspiciousShortcut,
            Category::RiskyScript,
        ] {
            assert!(found.iter().any(|(k, _)| *k == c), "{:?} manquant", c);
        }
        assert!(found.contains(&(Category::SuspiciousShortcut, "mauvais.lnk".to_string())));
        assert!(!found.contains(&(Category::SuspiciousShortcut, "bon.lnk".to_string())));
    }

    #[test]
    fn limits_truncate() {
        let d = tempfile::tempdir().unwrap();
        for i in 0..60 {
            write(d.path(), &format!("f{}.txt", i), b"x");
        }
        let limits = ScanLimits {
            max_entries: 20,
            time_budget: Duration::from_secs(5),
        };
        let res = scan_volume(&device(d.path()), &limits, &|_, _| {}, &|| false);
        assert!(res.truncated);
        let full = scan(d.path());
        assert!(!full.truncated);
        assert_eq!(full.files_scanned, 60);
    }

    #[test]
    fn cancel_stops_early() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "a.txt", b"x");
        let res = scan_volume(
            &device(d.path()),
            &ScanLimits::standard(),
            &|_, _| {},
            &|| true,
        );
        assert_eq!(res.files_scanned, 0);
    }
}
