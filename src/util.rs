use crate::tr;
use std::path::{Path, PathBuf};

pub fn fmt_size(n: u64) -> String {
    if n >= 1 << 30 {
        format!("{:.2} {}", n as f64 / (1u64 << 30) as f64, tr!("unit_gb"))
    } else {
        format!("{:.0} {}", n as f64 / (1u64 << 20) as f64, tr!("unit_mb"))
    }
}

pub fn fmt_gb(n: u64, decimals: usize) -> String {
    format!(
        "{:.*} {}",
        decimals,
        n as f64 / (1u64 << 30) as f64,
        tr!("unit_gb")
    )
}

pub fn fmt_mbps(v: f64) -> String {
    format!("{:.1} {}", v, tr!("unit_mbps"))
}

pub fn app_dir() -> PathBuf {
    let dir = dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("UsbSentinel");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

pub fn display_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

pub struct SplitMix(pub u64);

impl SplitMix {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

pub fn entropy_seed() -> u64 {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    t ^ (std::process::id() as u64).rotate_left(32) ^ (&t as *const u64 as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(fmt_size(512 << 20), "512 Mo");
        assert_eq!(fmt_size(3 << 30), "3.00 Go");
        assert_eq!(fmt_gb(3 << 29, 1), "1.5 Go");
    }

    #[test]
    fn generator_is_reproducible() {
        let (mut a, mut b) = ([0u8; 37], [0u8; 37]);
        SplitMix(7).fill(&mut a);
        SplitMix(7).fill(&mut b);
        assert_eq!(a, b);
        SplitMix(8).fill(&mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn verbatim_prefix_is_stripped() {
        assert_eq!(display_path(Path::new(r"\\?\E:\a")), r"E:\a");
    }
}
