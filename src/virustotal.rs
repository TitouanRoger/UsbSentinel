use crate::models::{Category, Finding, Severity};
use crate::msg;
use crate::signatures::rel;
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

const MAX_LOOKUPS: usize = 4;
const MAX_FILE_BYTES: u64 = 200 * 1024 * 1024;

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Unknown,
    Seen {
        malicious: u64,
        suspicious: u64,
        total: u64,
    },
    KeyRejected,
    Unavailable,
}

pub fn sha256_of(path: &Path) -> Option<String> {
    if std::fs::metadata(path).ok()?.len() > MAX_FILE_BYTES {
        return None;
    }
    crate::seal::hash_file(path).ok()
}

pub fn parse(body: &str) -> Option<Verdict> {
    let v: Value = serde_json::from_str(body).ok()?;
    let stats = v
        .pointer("/data/attributes/last_analysis_stats")?
        .as_object()?;
    let count = |k: &str| stats.get(k).and_then(Value::as_u64).unwrap_or(0);
    let (malicious, suspicious) = (count("malicious"), count("suspicious"));
    let total = malicious + suspicious + count("harmless") + count("undetected");
    Some(Verdict::Seen {
        malicious,
        suspicious,
        total,
    })
}

fn lookup(hash: &str, key: &str) -> Verdict {
    let answer = ureq::get(&format!("https://www.virustotal.com/api/v3/files/{}", hash))
        .set("x-apikey", key)
        .timeout(Duration::from_secs(15))
        .call();
    match answer {
        Ok(r) => r
            .into_string()
            .ok()
            .and_then(|b| parse(&b))
            .unwrap_or(Verdict::Unavailable),
        Err(ureq::Error::Status(404, _)) => Verdict::Unknown,
        Err(ureq::Error::Status(401 | 403, _)) => Verdict::KeyRejected,
        Err(_) => Verdict::Unavailable,
    }
}

pub fn interpret(path: &str, verdict: &Verdict) -> Option<Finding> {
    match verdict {
        Verdict::Seen {
            malicious, total, ..
        } if *malicious > 0 => Some(Finding::new(
            Severity::Critical,
            Category::Reputation,
            path,
            msg!("vt_detected", malicious, total),
        )),
        Verdict::Seen {
            suspicious, total, ..
        } if *suspicious > 0 => Some(Finding::new(
            Severity::Warning,
            Category::Reputation,
            path,
            msg!("vt_suspicious", suspicious, total),
        )),
        _ => None,
    }
}

pub fn check(
    paths: &[String],
    root: &str,
    key: &str,
    cancelled: &dyn Fn() -> bool,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for path in paths.iter().take(MAX_LOOKUPS) {
        if cancelled() {
            break;
        }
        let Some(hash) = sha256_of(Path::new(path)) else {
            continue;
        };
        match lookup(&hash, key) {
            Verdict::KeyRejected => {
                out.push(Finding::new(
                    Severity::Info,
                    Category::Reputation,
                    crate::models::PATH_SEVERAL,
                    msg!("vt_key_rejected"),
                ));
                break;
            }
            Verdict::Unavailable => break,
            verdict => out.extend(interpret(&rel(path, root), &verdict)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_a_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.bin");
        std::fs::write(&p, b"abc").unwrap();
        assert_eq!(
            sha256_of(&p).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(sha256_of(&d.path().join("missing")).is_none());
    }

    #[test]
    fn reads_the_detection_counts() {
        let body = r#"{"data":{"attributes":{"last_analysis_stats":
            {"malicious":5,"suspicious":2,"harmless":10,"undetected":53,"timeout":0}}}}"#;
        assert_eq!(
            parse(body),
            Some(Verdict::Seen {
                malicious: 5,
                suspicious: 2,
                total: 70
            })
        );
        assert_eq!(parse("{}"), None);
        assert_eq!(parse("pas du json"), None);
    }

    #[test]
    fn only_detections_become_findings() {
        let seen = |m, s| Verdict::Seen {
            malicious: m,
            suspicious: s,
            total: 70,
        };
        let f = interpret("a.exe", &seen(3, 0)).unwrap();
        assert_eq!(f.severity, Severity::Critical);
        assert!(f.message.render().contains("3"));
        assert_eq!(
            interpret("a.exe", &seen(0, 2)).unwrap().severity,
            Severity::Warning
        );
        assert!(interpret("a.exe", &seen(0, 0)).is_none());
        assert!(interpret("a.exe", &Verdict::Unknown).is_none());
    }
}
