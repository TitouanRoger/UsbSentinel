use crate::models::{BenchResult, DeviceInfo, Text};
use crate::msg;
use crate::rawio::RawFile;
use crate::util::{entropy_seed, SplitMix};
use std::path::Path;
use std::time::Instant;

pub const CHUNK: usize = 2 * 1024 * 1024;
const MIB: f64 = 1024.0 * 1024.0;

fn pass(
    path: &Path,
    n_chunks: usize,
    write: bool,
    cancelled: &dyn Fn() -> bool,
    progress: &dyn Fn(f32),
) -> std::io::Result<Vec<f64>> {
    let mut times = Vec::with_capacity(n_chunks);
    if write {
        let mut data = vec![0u8; CHUNK];
        SplitMix(entropy_seed()).fill(&mut data);
        let mut f = RawFile::create(path, CHUNK)?;
        for i in 0..n_chunks {
            if cancelled() {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let t0 = Instant::now();
            f.write_block(&data)?;
            times.push(t0.elapsed().as_secs_f64());
            progress((i + 1) as f32 / n_chunks as f32);
        }
        let t0 = Instant::now();
        f.close();
        if let Some(last) = times.last_mut() {
            *last += t0.elapsed().as_secs_f64();
        }
    } else {
        let mut f = RawFile::open(path, CHUNK)?;
        for i in 0..n_chunks {
            if cancelled() {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let t0 = Instant::now();
            f.read_block()?;
            times.push(t0.elapsed().as_secs_f64());
            progress((i + 1) as f32 / n_chunks as f32);
        }
    }
    Ok(times)
}

pub fn curve(times: &[f64]) -> Vec<f64> {
    if times.is_empty() {
        return Vec::new();
    }
    let group = times.len().div_ceil(120).max(1);
    let mb = CHUNK as f64 / MIB;
    times
        .chunks(group)
        .map(|c| (c.len() as f64 * mb / c.iter().sum::<f64>().max(1e-9) * 10.0).round() / 10.0)
        .collect()
}

pub fn evaluate(read_mbps: f64, expected: f64) -> (Option<f64>, Text) {
    if expected > 0.0 {
        let ratio = read_mbps / expected;
        let key = if ratio >= 0.6 {
            msg!("bench_ok")
        } else if ratio >= 0.35 {
            msg!("bench_below")
        } else {
            msg!("bench_far_below")
        };
        return (Some(ratio), key);
    }
    if read_mbps >= 60.0 {
        (None, msg!("bench_usb3"))
    } else if read_mbps >= 15.0 {
        (None, msg!("bench_usb2"))
    } else {
        (None, msg!("bench_very_slow"))
    }
}

pub fn run_benchmark(
    dev: &DeviceInfo,
    size_mb: u64,
    progress: &dyn Fn(f32, &str),
    cancelled: &dyn Fn() -> bool,
) -> BenchResult {
    let mut res = BenchResult::default();
    let n_chunks = ((size_mb * 1024 * 1024) as usize / CHUNK).max(1);
    res.size_mb = (n_chunks * CHUNK) as u64 / (1024 * 1024);
    if dev.free > 0 && dev.free < res.size_mb * 2 * 1024 * 1024 {
        res.error = Some(msg!("bench_no_space"));
        return res;
    }
    let name = format!(".usbsentinel_bench_{:016x}.tmp", entropy_seed());
    let path = Path::new(&dev.mount).join(name);
    let outcome = (|| -> std::io::Result<()> {
        let tw = pass(&path, n_chunks, true, cancelled, &|f| {
            progress(f * 0.5, &crate::tr!("bench_writing"))
        })?;
        let tr = pass(&path, n_chunks, false, cancelled, &|f| {
            progress(0.5 + f * 0.5, &crate::tr!("bench_reading"))
        })?;
        let (dt_w, dt_r): (f64, f64) = (tw.iter().sum(), tr.iter().sum());
        res.write_mbps = if dt_w > 0.0 {
            res.size_mb as f64 / dt_w
        } else {
            0.0
        };
        res.read_mbps = if dt_r > 0.0 {
            res.size_mb as f64 / dt_r
        } else {
            0.0
        };
        res.write_curve = curve(&tw);
        res.read_curve = curve(&tr);
        let (ratio, verdict) = evaluate(res.read_mbps, dev.declared_mbps);
        res.ratio = ratio;
        res.verdict = Some(verdict);
        Ok(())
    })();
    if let Err(e) = outcome {
        res.error = Some(if e.kind() == std::io::ErrorKind::Interrupted {
            msg!("bench_cancelled")
        } else {
            msg!("bench_write_failed", e)
        });
    }
    let _ = std::fs::remove_file(&path);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_and_cleans_up() {
        let d = tempfile::tempdir().unwrap();
        let mut dev = DeviceInfo::new(d.path().to_string_lossy());
        dev.free = 1_000_000_000;
        let b = run_benchmark(&dev, 10, &|_, _| {}, &|| false);
        assert!(b.error.is_none(), "{:?}", b.error);
        assert!(b.write_mbps > 0.0 && b.read_mbps > 0.0);
        assert!(!b.read_curve.is_empty());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }

    #[test]
    fn not_enough_space() {
        let d = tempfile::tempdir().unwrap();
        let mut dev = DeviceInfo::new(d.path().to_string_lossy());
        dev.free = 1024;
        assert!(run_benchmark(&dev, 50, &|_, _| {}, &|| false)
            .error
            .is_some());
    }

    #[test]
    fn cancel_removes_the_temp_file() {
        let d = tempfile::tempdir().unwrap();
        let mut dev = DeviceInfo::new(d.path().to_string_lossy());
        dev.free = 1_000_000_000;
        let b = run_benchmark(&dev, 10, &|_, _| {}, &|| true);
        assert!(b.error.is_some());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }

    #[test]
    fn verdicts() {
        assert_eq!(evaluate(100.0, 100.0).1.key, "bench_ok");
        assert_eq!(evaluate(40.0, 100.0).1.key, "bench_below");
        assert_eq!(evaluate(10.0, 100.0).1.key, "bench_far_below");
        assert_eq!(evaluate(80.0, 0.0).1.key, "bench_usb3");
        assert_eq!(evaluate(20.0, 0.0).1.key, "bench_usb2");
        assert_eq!(evaluate(5.0, 0.0).1.key, "bench_very_slow");
    }
}
