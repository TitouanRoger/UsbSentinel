use crate::{i18n, ps, tr};
use std::time::Duration;

pub fn guard(body: &str) -> String {
    format!(
        "$ErrorActionPreference='Stop'\ntry {{ {}; exit 0 }} catch {{ exit 1 }}",
        body
    )
}

pub fn run(script: &str, failure_key: &str) -> Result<(), String> {
    if !cfg!(windows) {
        return Err(tr!("fmt_err_windows_only"));
    }
    let outer = format!(
        "try {{ $p = Start-Process -FilePath powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-EncodedCommand','{}' }} catch {{ exit 2 }}; exit $p.ExitCode",
        ps::encode(script)
    );
    match ps::run(&outer, None, Duration::from_secs(120), &|| false) {
        Err(_) => Err(tr!("fmt_timeout")),
        Ok(out) => match out.code {
            0 => Ok(()),
            2 => Err(tr!("fmt_refused")),
            _ => Err(i18n::trn(failure_key)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_turns_errors_into_an_exit_code() {
        let s = guard("Do-Thing");
        assert!(s.contains("try { Do-Thing; exit 0 } catch { exit 1 }"));
        assert!(s.starts_with("$ErrorActionPreference='Stop'"));
    }
}
