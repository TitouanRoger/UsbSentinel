use crate::tr;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::time::Duration;

const API: &str = "https://api.github.com/repos/TitouanRoger/UsbSentinel/releases/latest";
const ASSET: &str = "UsbSentinel.exe";
const MAX_BYTES: u64 = 200 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Info {
    pub tag: String,
    pub page: String,
    pub asset: Option<String>,
    pub sha: Option<String>,
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(60))
        .user_agent("UsbSentinel")
        .build()
}

fn version_key(v: &str) -> Vec<u64> {
    v.trim_start_matches(['v', 'V'])
        .split('.')
        .map(|p| {
            p.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()
                .unwrap_or(0)
        })
        .collect()
}

fn is_newer(tag: &str, current: &str) -> bool {
    let (mut a, mut b) = (version_key(tag), version_key(current));
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    a > b
}

pub fn newer_release() -> Option<Info> {
    let body = agent()
        .get(API)
        .set("Accept", "application/vnd.github+json")
        .call()
        .ok()?
        .into_string()
        .ok()?;
    let v: serde_json::Value = serde_json::from_str(&body).ok()?;
    let tag = v.get("tag_name")?.as_str()?.to_string();
    if !is_newer(&tag, env!("CARGO_PKG_VERSION")) {
        return None;
    }
    let page = v.get("html_url")?.as_str()?.to_string();
    let url_of = |name: &str| {
        v.get("assets")?
            .as_array()?
            .iter()
            .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(name))
            .and_then(|a| a.get("browser_download_url")?.as_str().map(String::from))
    };
    Some(Info {
        tag,
        page,
        asset: url_of(ASSET),
        sha: url_of(&format!("{ASSET}.sha256")),
    })
}

fn download(url: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    agent()
        .get(url)
        .call()
        .map_err(|e| e.to_string())?
        .into_reader()
        .take(MAX_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    Ok(bytes)
}

pub fn download_and_replace(info: &Info) -> Result<(), String> {
    let asset = info
        .asset
        .as_deref()
        .ok_or_else(|| tr!("update_no_asset", ASSET))?;
    let bytes = download(asset)?;
    if bytes.len() < 1_000_000 || !bytes.starts_with(b"MZ") {
        return Err(tr!("update_bad_file"));
    }
    if let Some(sha_url) = &info.sha {
        let text = String::from_utf8_lossy(&download(sha_url)?).to_string();
        let expected = text.split_whitespace().next().unwrap_or("").to_lowercase();
        if expected != format!("{:x}", Sha256::digest(&bytes)) {
            return Err(tr!("update_bad_hash"));
        }
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let (new, old) = (exe.with_extension("new"), exe.with_extension("old"));
    std::fs::write(&new, &bytes).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&old);
    if let Err(e) = std::fs::rename(&exe, &old) {
        let _ = std::fs::remove_file(&new);
        return Err(e.to_string());
    }
    if let Err(e) = std::fs::rename(&new, &exe) {
        let _ = std::fs::rename(&old, &exe);
        return Err(e.to_string());
    }
    Ok(())
}

pub fn cleanup_old() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(exe.with_extension("old"));
    }
}

#[cfg(windows)]
pub fn restart() {
    use std::os::windows::process::CommandExt;
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new("cmd")
            .raw_arg(format!(
                "/C ping 127.0.0.1 -n 3 >nul & start \"\" \"{}\"",
                exe.display()
            ))
            .creation_flags(0x0800_0000)
            .spawn();
    }
}

#[cfg(windows)]
pub fn open_page(url: &str) {
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .creation_flags(0x0800_0000)
        .spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions() {
        assert!(is_newer("V1.0.1", "1.0.0"));
        assert!(is_newer("v1.1", "1.0.9"));
        assert!(is_newer("v2.0.0", "1.9.9"));
        assert!(!is_newer("v1.0.0", "1.0.0"));
        assert!(!is_newer("v1.0", "1.0.0"));
        assert!(!is_newer("v0.9.9", "1.0.0"));
    }
}
