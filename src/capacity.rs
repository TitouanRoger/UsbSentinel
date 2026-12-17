use crate::models::CapacityResult;
use crate::msg;
use crate::rawio::RawFile;
use crate::util::{entropy_seed, SplitMix};
use crate::volumes::disk_usage;
use std::path::Path;
use std::time::Instant;

pub const BLOCK: usize = 4 * 1024 * 1024;
const PART_BLOCKS: usize = 128;
const RESERVE: u64 = 64 * 1024 * 1024;

fn fill_block(seed: u64, index: usize, buf: &mut [u8]) {
    SplitMix(seed.wrapping_mul(1_000_003).wrapping_add(index as u64)).fill(buf);
}

pub fn run_capacity_test(
    mount: &str,
    target_bytes: u64,
    progress: &dyn Fn(f32, &str),
    cancelled: &dyn Fn() -> bool,
) -> CapacityResult {
    run_with_block(mount, target_bytes, BLOCK, &|_, _| {}, progress, cancelled)
}

fn run_with_block(
    mount: &str,
    target_bytes: u64,
    block: usize,
    tamper: &dyn Fn(usize, &mut [u8]),
    progress: &dyn Fn(f32, &str),
    cancelled: &dyn Fn() -> bool,
) -> CapacityResult {
    let mut res = CapacityResult {
        requested_bytes: target_bytes,
        ..Default::default()
    };
    let Some((total_before, free)) = disk_usage(mount) else {
        res.error = Some(msg!("cap_no_space"));
        res.verdict = res.error.clone();
        return res;
    };
    let n_blocks = (target_bytes.min(free.saturating_sub(RESERVE)) / block as u64) as usize;
    if n_blocks < 4 {
        res.error = Some(msg!("cap_no_space"));
        res.verdict = res.error.clone();
        return res;
    }
    res.partial = (target_bytes as i128) < free as i128 - RESERVE as i128 - block as i128;
    let folder = Path::new(mount).join(format!(".usbsentinel_capacity_{:016x}", entropy_seed()));
    let seed = entropy_seed() & 0xFFFF_FFFF;
    let mut parts: Vec<(std::path::PathBuf, usize)> = Vec::new();
    let (mut t_write, mut t_read) = (0f64, 0f64);
    let mut written = 0usize;

    let outcome = (|| -> std::io::Result<()> {
        std::fs::create_dir(&folder)?;
        let mut data = vec![0u8; block];
        let mut stop = false;
        for part in 0..n_blocks.div_ceil(PART_BLOCKS) {
            let count = PART_BLOCKS.min(n_blocks - part * PART_BLOCKS);
            let path = folder.join(format!("p{:05}.bin", part));
            let mut f = RawFile::create(&path, block)?;
            let mut done = 0;
            let result = (|| -> std::io::Result<()> {
                for j in 0..count {
                    if cancelled() {
                        res.cancelled = true;
                        return Err(std::io::ErrorKind::Interrupted.into());
                    }
                    fill_block(seed, part * PART_BLOCKS + j, &mut data);
                    let t0 = Instant::now();
                    if f.write_block(&data).is_err() {
                        stop = true;
                        break;
                    }
                    t_write += t0.elapsed().as_secs_f64();
                    written += 1;
                    done += 1;
                    progress(
                        written as f32 / n_blocks as f32 * 0.5,
                        &crate::tr!("cap_writing"),
                    );
                }
                Ok(())
            })();
            f.close();
            parts.push((path, done));
            result?;
            if stop {
                break;
            }
        }
        if written == 0 {
            res.error = Some(msg!("cap_none_written"));
            return Ok(());
        }

        let mut checked = 0usize;
        let mut expected = vec![0u8; block];
        for (part, (path, count)) in parts.iter().enumerate() {
            if *count == 0 {
                continue;
            }
            let mut f = RawFile::open(path, block)?;
            for j in 0..*count {
                if cancelled() {
                    res.cancelled = true;
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let t0 = Instant::now();
                let mut got = f.read_block()?.to_vec();
                t_read += t0.elapsed().as_secs_f64();
                let gi = part * PART_BLOCKS + j;
                tamper(checked, &mut got);
                fill_block(seed, gi, &mut expected);
                if got != expected {
                    res.bad_blocks += 1;
                    res.first_bad_offset.get_or_insert((gi * block) as u64);
                }
                checked += 1;
                progress(
                    0.5 + checked as f32 / written as f32 * 0.5,
                    &crate::tr!("cap_reading"),
                );
            }
            f.close();
        }
        Ok(())
    })();

    if let Err(e) = outcome {
        if e.kind() != std::io::ErrorKind::Interrupted {
            res.error = Some(msg!("cap_io_error", e));
        }
    }
    let _ = std::fs::remove_dir_all(&folder);

    res.tested_bytes = (written * block) as u64;
    let mb = res.tested_bytes as f64 / (1024.0 * 1024.0);
    res.write_mbps = if t_write > 0.0 { mb / t_write } else { 0.0 };
    res.read_mbps = if t_read > 0.0 { mb / t_read } else { 0.0 };
    let gib = |n: u64| n as f64 / (1u64 << 30) as f64;
    res.verdict = Some(if res.cancelled {
        msg!("cap_cancelled")
    } else if let Some(e) = &res.error {
        e.clone()
    } else if res.bad_blocks > 0 {
        let first = res.first_bad_offset.unwrap_or(0);
        let used = total_before.saturating_sub(free);
        res.estimated_real_bytes = used + first;
        msg!(
            "cap_corrupt",
            format!("{:.2}", gib(first)),
            res.bad_blocks,
            format!("{:.1}", gib(res.estimated_real_bytes))
        )
    } else if res.partial {
        msg!("cap_partial", format!("{:.2}", gib(res.tested_bytes)))
    } else {
        msg!("cap_ok", format!("{:.2}", gib(res.tested_bytes)))
    });
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: usize = 1024 * 1024;

    #[test]
    fn healthy_volume() {
        let d = tempfile::tempdir().unwrap();
        let r = run_with_block(
            &d.path().to_string_lossy(),
            8 * MB as u64,
            MB,
            &|_, _| {},
            &|_, _| {},
            &|| false,
        );
        assert_eq!((r.bad_blocks, r.error.is_none()), (0, true));
        assert_eq!(r.tested_bytes, 8 * MB as u64);
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }

    #[test]
    fn detects_corruption_like_a_fake_capacity() {
        let d = tempfile::tempdir().unwrap();
        let tamper = |i: usize, data: &mut [u8]| {
            if i >= 5 {
                let last = data.len() - 1;
                data[last] ^= 0xFF;
            }
        };
        let r = run_with_block(
            &d.path().to_string_lossy(),
            8 * MB as u64,
            MB,
            &tamper,
            &|_, _| {},
            &|| false,
        );
        assert_eq!(r.first_bad_offset, Some(5 * MB as u64));
        assert_eq!(r.bad_blocks, 3);
        assert!(r
            .verdict
            .unwrap()
            .render()
            .to_lowercase()
            .contains("fausse capacité"));
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }

    #[test]
    fn cancel_cleans_up() {
        let d = tempfile::tempdir().unwrap();
        let r = run_with_block(
            &d.path().to_string_lossy(),
            8 * MB as u64,
            MB,
            &|_, _| {},
            &|_, _| {},
            &|| true,
        );
        assert!(r.cancelled);
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }

    #[test]
    fn too_small_a_target() {
        let d = tempfile::tempdir().unwrap();
        let r = run_with_block(
            &d.path().to_string_lossy(),
            2 * MB as u64,
            MB,
            &|_, _| {},
            &|_, _| {},
            &|| false,
        );
        assert!(r.error.is_some());
    }
}
