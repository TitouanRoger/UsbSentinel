use std::path::Path;
use sysinfo::Disks;

#[derive(Clone, Debug)]
pub struct Volume {
    pub mount: String,
    pub fstype: String,
    pub total: u64,
    pub free: u64,
    pub removable: bool,
    pub label: String,
}

#[cfg(windows)]
fn optical_volumes() -> Vec<Volume> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };
    const DRIVE_CDROM: u32 = 5;
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .filter_map(|i| {
            let mount = format!("{}:\\", (b'A' + i) as char);
            let root: Vec<u16> = mount.encode_utf16().chain(Some(0)).collect();
            if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_CDROM {
                return None;
            }
            let mut label = [0u16; 261];
            let mut fs = [0u16; 261];
            let ok = unsafe {
                GetVolumeInformationW(
                    root.as_ptr(),
                    label.as_mut_ptr(),
                    label.len() as u32,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    fs.as_mut_ptr(),
                    fs.len() as u32,
                )
            };
            if ok == 0 {
                return None;
            }
            let text = |b: &[u16]| {
                String::from_utf16_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())])
            };
            let (mut free, mut total) = (0u64, 0u64);
            unsafe {
                GetDiskFreeSpaceExW(root.as_ptr(), &mut free, &mut total, std::ptr::null_mut());
            }
            Some(Volume {
                mount,
                fstype: text(&fs),
                total,
                free,
                removable: true,
                label: text(&label),
            })
        })
        .collect()
}

pub fn list() -> Vec<Volume> {
    #[allow(unused_mut)]
    let mut volumes: Vec<Volume> = Disks::new_with_refreshed_list()
        .iter()
        .filter_map(|d| {
            let fstype = d.file_system().to_string_lossy().into_owned();
            if fstype.is_empty() {
                return None;
            }
            let mount = d.mount_point().to_string_lossy().into_owned();
            let removable = if cfg!(windows) {
                d.is_removable()
            } else {
                mount.starts_with("/media/")
                    || mount.starts_with("/run/media/")
                    || mount.starts_with("/Volumes/")
            };
            Some(Volume {
                mount,
                fstype,
                total: d.total_space(),
                free: d.available_space(),
                removable,
                label: d.name().to_string_lossy().into_owned(),
            })
        })
        .collect();
    #[cfg(windows)]
    volumes.extend(optical_volumes());
    volumes
}

pub fn disk_usage(path: &str) -> Option<(u64, u64)> {
    let target = std::fs::canonicalize(path).ok()?;
    let target = std::path::PathBuf::from(crate::util::display_path(&target));
    let disks = Disks::new_with_refreshed_list();
    disks
        .iter()
        .filter(|d| target.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .map(|d| (d.total_space(), d.available_space()))
}

pub fn is_folder(mount: &str) -> bool {
    Path::new(mount).is_dir() && !list().iter().any(|v| v.mount == mount)
}

pub fn is_removable(mount: &str) -> bool {
    list().iter().any(|v| v.mount == mount && v.removable)
}

pub fn is_system_volume(mount: &str) -> bool {
    if cfg!(windows) {
        let sys = std::env::var("SYSTEMDRIVE").unwrap_or_else(|_| "C:".into());
        mount
            .chars()
            .take(2)
            .collect::<String>()
            .eq_ignore_ascii_case(&sys)
    } else {
        std::fs::canonicalize(Path::new(mount))
            .map(|p| p == Path::new("/"))
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(windows))]
    fn root_is_the_system_volume() {
        assert!(is_system_volume("/"));
        assert!(!is_system_volume("/media/usb"));
    }

    #[test]
    fn usage_of_a_temp_dir() {
        let d = tempfile::tempdir().unwrap();
        let (total, free) = disk_usage(&d.path().to_string_lossy()).unwrap();
        assert!(total >= free && total > 0);
    }
}
