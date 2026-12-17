use base64::Engine;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct Output {
    pub stdout: String,
    pub code: i32,
}

pub enum Failure {
    Spawn,
    Timeout,
    Cancelled,
}

pub fn run_command(
    mut cmd: Command,
    input: Option<String>,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<Output, Failure> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|_| Failure::Spawn)?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        std::thread::spawn(move || {
            let _ = stdin.write_all(text.as_bytes());
        });
    }
    let mut stdout = child.stdout.take().ok_or(Failure::Spawn)?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(_) => return Err(Failure::Spawn),
        }
        if cancelled() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Failure::Cancelled);
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Failure::Timeout);
        }
        std::thread::sleep(Duration::from_millis(40));
    };
    let buf = reader.join().unwrap_or_default();
    Ok(Output {
        stdout: String::from_utf8_lossy(&buf).into_owned(),
        code: status.code().unwrap_or(-1),
    })
}

pub fn encode(script: &str) -> String {
    let utf16: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    base64::engine::general_purpose::STANDARD.encode(utf16)
}

pub fn run(
    script: &str,
    input: Option<String>,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<Output, Failure> {
    let full = format!(
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8\n{}",
        script
    );
    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        &encode(&full),
    ]);
    run_command(cmd, input, timeout, cancelled)
}

pub fn run_simple(script: &str, timeout: Duration) -> Option<String> {
    run(script, None, timeout, &|| false).ok().map(|o| o.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_is_utf16_base64() {
        assert_eq!(encode("a"), "YQA=");
    }

    #[cfg(unix)]
    #[test]
    fn command_output_and_timeout() {
        let mut c = Command::new("sh");
        c.args(["-c", "cat"]);
        let out = run_command(c, Some("bonjour".into()), Duration::from_secs(5), &|| false)
            .ok()
            .unwrap();
        assert_eq!((out.stdout.as_str(), out.code), ("bonjour", 0));
        let mut c = Command::new("sleep");
        c.arg("5");
        assert!(matches!(
            run_command(c, None, Duration::from_millis(100), &|| false),
            Err(Failure::Timeout)
        ));
        let mut c = Command::new("sleep");
        c.arg("5");
        assert!(matches!(
            run_command(c, None, Duration::from_secs(5), &|| true),
            Err(Failure::Cancelled)
        ));
    }
}
