use crate::models::{Category, Finding, Severity, Text};
use crate::msg;
use std::path::{Path, PathBuf};

const CLEAN_CATEGORIES: &[Category] = &[
    Category::Autorun,
    Category::SuspiciousShortcut,
    Category::DoubleExtension,
    Category::HiddenExecutable,
    Category::DisguisedExecutable,
    Category::NetworkShortcut,
    Category::AlternateStream,
    Category::Reputation,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ActionKind {
    Delete,
    Unhide,
}

#[derive(Clone, Debug)]
pub struct Action {
    pub kind: ActionKind,
    pub path: PathBuf,
    pub label: Text,
}

pub fn safe_path(mount: &str, rel: &str) -> Option<PathBuf> {
    let root = std::fs::canonicalize(mount).ok()?;
    let full = std::fs::canonicalize(Path::new(mount).join(rel)).ok()?;
    (full.starts_with(&root) && full != root).then_some(full)
}

pub fn propose_actions(mount: &str, findings: &[Finding]) -> Vec<Action> {
    let mut actions: Vec<Action> = Vec::new();
    let mut add = |kind: ActionKind, path: PathBuf, label: Text| {
        if !actions.iter().any(|a| a.kind == kind && a.path == path) {
            actions.push(Action { kind, path, label });
        }
    };
    for f in findings {
        if f.severity != Severity::Critical || !CLEAN_CATEGORIES.contains(&f.category) {
            continue;
        }
        let Some(full) = safe_path(mount, &f.path).filter(|p| p.is_file()) else {
            continue;
        };
        add(
            ActionKind::Delete,
            full.clone(),
            msg!("clean_quarantine", f.path, f.category.label()),
        );
        let is_lnk = full
            .extension()
            .map(|e| e.eq_ignore_ascii_case("lnk"))
            .unwrap_or(false);
        if f.category == Category::SuspiciousShortcut && is_lnk {
            let stem = full
                .file_stem()
                .map(|s| s.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if let Some(dir) = full.parent().and_then(|p| std::fs::read_dir(p).ok()) {
                for e in dir.flatten() {
                    let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                    if is_dir && e.file_name().to_string_lossy().to_lowercase() == stem {
                        let shown = e
                            .path()
                            .strip_prefix(&full.parent().unwrap_or(Path::new("")))
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        add(ActionKind::Unhide, e.path(), msg!("clean_unhide", shown));
                    }
                }
            }
        }
    }
    actions
}

#[cfg(windows)]
fn unhide(path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_SYSTEM, INVALID_FILE_ATTRIBUTES,
    };
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(std::io::Error::last_os_error());
    }
    let mut new = attrs & !(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
    if new == 0 {
        new = FILE_ATTRIBUTE_NORMAL;
    }
    if unsafe { SetFileAttributesW(wide.as_ptr(), new) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn unhide(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

fn remove(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let mut perms = std::fs::metadata(path)?.permissions();
            perms.set_readonly(false);
            std::fs::set_permissions(path, perms)?;
            std::fs::remove_file(path)
        }
        other => other,
    }
}

fn quarantine(path: &Path, root: &Path) -> std::io::Result<()> {
    let dir = root.join(chrono::Local::now().format("%Y%m%d-%H%M%S").to_string());
    std::fs::create_dir_all(&dir)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let target = (0..)
        .map(|i| dir.join(format!("{}.{}.quarantine", name, i)))
        .find(|t| !t.exists())
        .unwrap_or_else(|| dir.join(&name));
    std::fs::copy(path, target).map(|_| ())
}

pub fn apply_actions(actions: &[Action]) -> Vec<String> {
    apply_with(actions, &crate::util::app_dir().join("quarantine"))
}

fn apply_with(actions: &[Action], quarantine_root: &Path) -> Vec<String> {
    actions
        .iter()
        .map(|a| {
            let shown = crate::util::display_path(&a.path);
            let result = match a.kind {
                ActionKind::Delete => quarantine(&a.path, quarantine_root)
                    .and_then(|_| remove(&a.path))
                    .map(|_| crate::tr!("clean_done_quarantined", shown)),
                ActionKind::Unhide => {
                    unhide(&a.path).map(|_| crate::tr!("clean_done_unhidden", shown))
                }
            };
            result.unwrap_or_else(|e| crate::tr!("clean_failed", e, shown))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::DeviceInfo;
    use crate::scanner::{scan_volume, ScanLimits};

    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
        out
    }

    fn scan(root: &Path) -> Vec<Finding> {
        let mut dev = DeviceInfo::new(format!("{}/", root.display()));
        dev.total = 1_000_000_000;
        dev.used = 1_000_000;
        scan_volume(&dev, &ScanLimits::standard(), &|_, _| {}, &|| false).findings
    }

    #[test]
    fn delete_removes_threats_only() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("autorun.inf"), "[autorun]\nopen=evil.exe\n").unwrap();
        std::fs::write(root.join("ok.txt"), "hello").unwrap();
        std::fs::create_dir(root.join("Docs")).unwrap();
        std::fs::write(root.join("Docs.lnk"), b"cmd.exe").unwrap();
        let findings = scan(root);
        let mount = root.to_string_lossy().to_string();
        let acts = propose_actions(&mount, &findings);
        assert!(acts.iter().any(|a| a.kind == ActionKind::Delete));
        assert!(acts
            .iter()
            .any(|a| a.kind == ActionKind::Unhide && a.path.ends_with("Docs")));
        let deletions: Vec<Action> = acts
            .into_iter()
            .filter(|a| a.kind == ActionKind::Delete)
            .collect();
        let vault = tempfile::tempdir().unwrap();
        let log = apply_with(&deletions, vault.path());
        assert!(log.iter().all(|l| l.starts_with('✔')), "{:?}", log);
        assert!(!root.join("autorun.inf").exists());
        let kept = walk(vault.path());
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().any(|p| {
            std::fs::read_to_string(p).is_ok_and(|t| t == "[autorun]\nopen=evil.exe\n")
        }));
        assert!(root.join("ok.txt").exists());
    }

    #[test]
    fn path_traversal_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let bad = Finding::new(
            Severity::Critical,
            Category::Autorun,
            "../../etc/passwd",
            msg!("raw", "x"),
        );
        assert!(propose_actions(&d.path().to_string_lossy(), &[bad]).is_empty());
        assert!(safe_path(&d.path().to_string_lossy(), "../..").is_none());
    }
}
