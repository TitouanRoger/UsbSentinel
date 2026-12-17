use crate::cleanup::safe_path;
use crate::tr;
use crate::util::display_path;
use crate::volumes::is_system_volume;
use regex::Regex;
use std::path::Path;
use std::time::{Duration, Instant};

const CR_SUCCESS: u32 = 0x00;
const CR_REMOVE_VETOED: u32 = 0x17;

pub fn open_location(mount: &str, rel: &str) -> bool {
    let target = (!rel.is_empty() && rel != "/" && !rel.starts_with('('))
        .then(|| safe_path(mount, rel))
        .flatten();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("explorer");
        match target.filter(|t| t.exists()) {
            Some(t) => cmd.raw_arg(format!("/select,\"{}\"", display_path(&t))),
            None => cmd.arg(mount),
        };
        cmd.spawn().is_ok()
    }
    #[cfg(not(windows))]
    {
        let dir = target
            .as_deref()
            .and_then(Path::parent)
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| Path::new(mount).to_path_buf());
        std::process::Command::new("xdg-open")
            .arg(display_path(&dir))
            .spawn()
            .is_ok()
    }
}

const RESOLVE_SCRIPT: &str = r#"
$ErrorActionPreference='SilentlyContinue'
$ld = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='__DRIVE__'"
$p  = Get-CimAssociatedInstance -InputObject $ld -ResultClassName Win32_DiskPartition
$dd = Get-CimAssociatedInstance -InputObject $p  -ResultClassName Win32_DiskDrive | Select-Object -First 1
$id = $dd.PNPDeviceID
for ($i=0; $i -lt 8 -and $id; $i++) {
  $id = (Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_Parent').Data
  if ($id -match '^USB\\VID_' -and $id -notmatch '&MI_') { Write-Output $id; break }
}
"#;

fn resolve_usb_instance(drive: &str) -> String {
    crate::ps::run_simple(
        &RESOLVE_SCRIPT.replace("__DRIVE__", drive),
        Duration::from_secs(25),
    )
    .and_then(|out| {
        out.lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(String::from)
    })
    .unwrap_or_default()
}

#[cfg(windows)]
fn cm_eject(instance_id: &str) -> (u32, i32, String) {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Locate_DevNodeW, CM_Request_Device_EjectW,
    };
    let wide: Vec<u16> = instance_id
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut devinst = 0u32;
    let cr = unsafe { CM_Locate_DevNodeW(&mut devinst, wide.as_ptr(), 0) };
    if cr != CR_SUCCESS {
        return (cr, -1, String::new());
    }
    let mut veto = 0i32;
    let mut name = [0u16; 260];
    let cr = unsafe { CM_Request_Device_EjectW(devinst, &mut veto, name.as_mut_ptr(), 260, 0) };
    let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    (cr, veto, String::from_utf16_lossy(&name[..len]))
}

#[cfg(not(windows))]
fn cm_eject(_instance_id: &str) -> (u32, i32, String) {
    (1, -1, String::new())
}

fn veto_message(veto_type: i32, name: &str) -> String {
    let who = if name.is_empty() {
        String::new()
    } else {
        format!(" « {} »", name)
    };
    match veto_type {
        2 => tr!("veto_pending"),
        3 => tr!("veto_app", who),
        4 => tr!("veto_service", who),
        5 if name.is_empty() => tr!("veto_file"),
        5 => tr!("veto_file_by", who),
        6 => tr!("veto_device", who),
        12 => tr!("veto_rights"),
        _ => tr!("veto_other", who),
    }
}

fn wait_gone(mount: &str) -> bool {
    let end = Instant::now() + Duration::from_secs(8);
    while Instant::now() < end {
        if !Path::new(mount).exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    !Path::new(mount).exists()
}

#[allow(clippy::too_many_arguments)]
fn eject_with(
    mount: &str,
    usb_instance: &str,
    system: bool,
    windows: bool,
    resolve: &dyn Fn(&str) -> String,
    eject: &dyn Fn(&str) -> (u32, i32, String),
    gone: &dyn Fn(&str) -> bool,
) -> (bool, String) {
    let drive = mount.trim_end_matches(['\\', '/']);
    if system {
        return (false, tr!("eject_system"));
    }
    if !windows || !Regex::new(r"^[A-Za-z]:$").unwrap().is_match(drive) {
        return (false, tr!("eject_unsupported"));
    }
    let instance = if usb_instance.is_empty() {
        resolve(drive)
    } else {
        usb_instance.to_string()
    };
    if instance.is_empty() {
        return (false, tr!("eject_no_instance"));
    }
    let (cr, veto, name) = eject(&instance);
    if cr == CR_REMOVE_VETOED {
        return (false, tr!("eject_vetoed", veto_message(veto, &name)));
    }
    if cr != CR_SUCCESS {
        return (false, tr!("eject_code", format!("{:#x}", cr)));
    }
    if gone(mount) {
        (true, tr!("eject_ok", drive))
    } else {
        (false, tr!("eject_still_there", drive))
    }
}

pub fn eject_volume(mount: &str, usb_instance: &str) -> (bool, String) {
    eject_with(
        mount,
        usb_instance,
        is_system_volume(mount),
        cfg!(windows),
        &resolve_usb_instance,
        &cm_eject,
        &wait_gone,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eject(cm: (u32, i32, String), gone: bool, instance: &str) -> (bool, String) {
        eject_with(
            "E:\\",
            "",
            false,
            true,
            &|_| instance.to_string(),
            &|_| cm.clone(),
            &|_| gone,
        )
    }

    #[test]
    fn open_location_never_leaves_the_volume() {
        let d = tempfile::tempdir().unwrap();
        assert!(safe_path(&d.path().to_string_lossy(), "../../etc/passwd").is_none());
    }

    #[test]
    fn system_volume_is_refused() {
        assert!(
            !eject_with(
                "C:\\",
                "x",
                true,
                true,
                &|_| String::new(),
                &|_| (0, 0, String::new()),
                &|_| true
            )
            .0
        );
    }

    #[test]
    fn eject_success_is_verified() {
        let (ok, msg) = eject((0, 0, String::new()), true, "USB\\VID_1&PID_2\\X");
        assert!(ok && msg.contains("débrancher"));
        let (ok, msg) = eject((0, 0, String::new()), false, "USB\\VID_1&PID_2\\X");
        assert!(!ok && msg.contains("toujours présent"));
    }

    #[test]
    fn veto_names_the_culprit() {
        let (ok, msg) = eject((0x17, 5, "explorer.exe".into()), false, "X");
        assert!(!ok && msg.contains("explorer.exe"));
    }

    #[test]
    fn unidentified_device_and_error_code() {
        let called = std::cell::Cell::new(false);
        let (ok, _) = eject_with(
            "E:\\",
            "",
            false,
            true,
            &|_| String::new(),
            &|_| {
                called.set(true);
                (0, 0, String::new())
            },
            &|_| true,
        );
        assert!(!ok && !called.get());
        let (ok, msg) = eject((0x0D, -1, String::new()), false, "X");
        assert!(!ok && msg.contains("0xd"));
    }
}
