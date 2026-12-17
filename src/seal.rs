use crate::engine::Popup;
use crate::tr;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq)]
pub enum Check {
    Intact,
    Modified,
    NoSeal,
}

pub fn hash_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect())
}

pub fn seal_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".sha256");
    PathBuf::from(name)
}

pub fn seal(path: &Path) -> std::io::Result<String> {
    let hash = hash_file(path)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    std::fs::write(seal_path(path), format!("{} *{}\n", hash, name))?;
    Ok(hash)
}

pub fn verify(path: &Path) -> std::io::Result<Check> {
    let Ok(text) = std::fs::read_to_string(seal_path(path)) else {
        return Ok(Check::NoSeal);
    };
    let expected = text
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    Ok(if expected == hash_file(path)? {
        Check::Intact
    } else {
        Check::Modified
    })
}

pub fn describe(path: &Path, check: &Check) -> String {
    let name = path.display().to_string();
    match check {
        Check::Intact => tr!("verify_intact", name),
        Check::Modified => tr!("verify_modified", name),
        Check::NoSeal => tr!("verify_noseal", seal_path(path).display(), name),
    }
}

pub fn sealed_popup(path: &Path, exported: std::io::Result<()>) -> Popup {
    match exported.and_then(|_| seal(path)) {
        Ok(hash) => Popup {
            title: tr!("export_done_title"),
            body: tr!(
                "export_done_body",
                path.display(),
                hash,
                seal_path(path).display()
            ),
            warning: false,
        },
        Err(e) => Popup {
            title: tr!("export_done_title"),
            body: tr!("export_failed", e),
            warning: true,
        },
    }
}

pub fn verified_popup(path: &Path) -> Popup {
    let (body, warning) = match verify(path) {
        Ok(check) => (describe(path, &check), check != Check::Intact),
        Err(e) => (tr!("export_failed", e), true),
    };
    Popup {
        title: tr!("verify_title"),
        body,
        warning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_file_is_intact_until_it_changes() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("rapport.html");
        std::fs::write(&f, "contenu").unwrap();
        assert_eq!(verify(&f).unwrap(), Check::NoSeal);
        let hash = seal(&f).unwrap();
        assert_eq!(hash.len(), 64);
        let sidecar = std::fs::read_to_string(seal_path(&f)).unwrap();
        assert_eq!(sidecar, format!("{} *rapport.html\n", hash));
        assert_eq!(verify(&f).unwrap(), Check::Intact);
        std::fs::write(&f, "contenu modifie").unwrap();
        assert_eq!(verify(&f).unwrap(), Check::Modified);
    }

    #[test]
    fn known_digest() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a.txt");
        std::fs::write(&f, "abc").unwrap();
        assert_eq!(
            hash_file(&f).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
