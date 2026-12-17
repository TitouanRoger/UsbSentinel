use crate::models::{Category, Finding, Severity, PATH_SEVERAL};
use crate::{msg, ps};
use serde::Deserialize;
use std::path::Path;
use std::time::Duration;

const SCRIPT: &str = r#"
$ErrorActionPreference='SilentlyContinue'
[Console]::InputEncoding=[Text.Encoding]::UTF8
$paths = @([Console]::In.ReadToEnd() -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$paths | ForEach-Object {
  $s = Get-AuthenticodeSignature -LiteralPath $_
  [pscustomobject]@{ p=$_; s="$($s.Status)"; who="$($s.SignerCertificate.Subject)" }
} | ConvertTo-Json -Compress
"#;

#[derive(Deserialize, Default, Debug)]
pub struct SigResult {
    #[serde(default)]
    pub p: String,
    #[serde(default)]
    pub s: String,
    #[serde(default)]
    pub who: Option<String>,
}

pub fn rel(path: &str, root: &str) -> String {
    Path::new(path)
        .strip_prefix(root)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string())
}

pub fn interpret(results: &[SigResult], root: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut unsigned: Vec<String> = Vec::new();
    for r in results {
        match r.s.as_str() {
            "HashMismatch" => out.push(Finding::new(
                Severity::Critical,
                Category::Signature,
                rel(&r.p, root),
                msg!("sig_hash_mismatch"),
            )),
            "NotTrusted" | "UnknownError" | "Incompatible" | "NotSupportedFileFormat" => {
                let who = r
                    .who
                    .as_deref()
                    .unwrap_or("")
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let text = if who.is_empty() {
                    msg!("sig_untrusted")
                } else {
                    msg!("sig_untrusted_who", who)
                };
                out.push(Finding::new(
                    Severity::Warning,
                    Category::Signature,
                    rel(&r.p, root),
                    text,
                ));
            }
            "NotSigned" => unsigned.push(
                Path::new(&r.p)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            ),
            _ => {}
        }
    }
    if !unsigned.is_empty() {
        let mut sample = unsigned
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if unsigned.len() > 4 {
            sample.push('…');
        }
        out.push(Finding::new(
            Severity::Info,
            Category::Signature,
            PATH_SEVERAL,
            msg!("sig_unsigned", unsigned.len(), sample),
        ));
    }
    out
}

pub fn check_signatures(
    paths: &[String],
    root: &str,
    cancelled: &dyn Fn() -> bool,
) -> Vec<Finding> {
    if !cfg!(windows) || paths.is_empty() {
        return Vec::new();
    }
    let Ok(out) = ps::run(
        SCRIPT,
        Some(paths.join("\n")),
        Duration::from_secs(90),
        cancelled,
    ) else {
        return Vec::new();
    };
    let text = out.stdout.trim();
    if text.is_empty() {
        return Vec::new();
    }
    let results: Vec<SigResult> = match serde_json::from_str::<serde_json::Value>(text) {
        Ok(serde_json::Value::Array(a)) => a
            .into_iter()
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect(),
        Ok(v @ serde_json::Value::Object(_)) => {
            serde_json::from_value(v).ok().into_iter().collect()
        }
        _ => return Vec::new(),
    };
    interpret(&results, root)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn res(p: &str, s: &str, who: Option<&str>) -> SigResult {
        SigResult {
            p: p.into(),
            s: s.into(),
            who: who.map(String::from),
        }
    }

    #[test]
    fn signature_interpretation() {
        let r = vec![
            res("/m/a.exe", "HashMismatch", None),
            res("/m/b.exe", "NotSigned", None),
            res("/m/c.exe", "NotSigned", None),
            res("/m/d.exe", "Valid", None),
            res("/m/e.exe", "NotTrusted", Some("CN=Foo, O=Bar")),
        ];
        let f = interpret(&r, "/m");
        let sev: Vec<Severity> = f.iter().map(|x| x.severity).collect();
        assert_eq!(
            sev,
            vec![Severity::Critical, Severity::Warning, Severity::Info]
        );
        assert_eq!(f[0].path, "a.exe");
        assert!(f[2]
            .message
            .render()
            .contains("2 exécutable(s) non signé(s)"));
        assert!(f[1].message.render().contains("CN=Foo"));
    }
}
