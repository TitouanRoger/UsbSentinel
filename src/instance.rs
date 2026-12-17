use crate::engine::Msg;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::Sender;
use std::time::Duration;

const ADDR: &str = "127.0.0.1:47213";
const GREETING: &str = "UsbSentinel\n";

pub fn acquire(target: Option<&str>) -> Result<Option<TcpListener>, ()> {
    match TcpListener::bind(ADDR) {
        Ok(l) => Ok(Some(l)),
        Err(_) => {
            let Ok(mut s) = TcpStream::connect(ADDR) else {
                return Ok(None);
            };
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let mut greeting = vec![0u8; GREETING.len()];
            if s.read_exact(&mut greeting).is_err() || greeting != GREETING.as_bytes() {
                return Ok(None);
            }
            let line = match target {
                Some(t) => format!("audit:{}\n", t),
                None => "show\n".to_string(),
            };
            let _ = s.write_all(line.as_bytes());
            let _ = s.flush();
            Err(())
        }
    }
}

pub fn parse(line: &str) -> Option<Msg> {
    let line = line.trim();
    if line == "show" {
        return Some(Msg::Show);
    }
    let drive = line.strip_prefix("audit:")?;
    let valid = drive.len() >= 2
        && drive.as_bytes()[0].is_ascii_alphabetic()
        && drive.as_bytes()[1] == b':';
    valid.then(|| Msg::Request {
        mount: drive.to_string(),
        force: true,
    })
}

pub fn serve(listener: TcpListener, tx: Sender<Msg>) {
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            if stream.write_all(GREETING.as_bytes()).is_err() {
                continue;
            }
            let mut line = String::new();
            let _ = BufReader::new(&stream).take(256).read_line(&mut line);
            let msg = parse(&line).unwrap_or(Msg::Show);
            let _ = tx.send(msg);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages() {
        assert!(matches!(parse("show\n"), Some(Msg::Show)));
        assert!(matches!(
            parse("audit:E:\n"),
            Some(Msg::Request { force: true, .. })
        ));
        assert!(parse("audit:../x").is_none());
        assert!(parse("n'importe quoi").is_none());
    }
}
