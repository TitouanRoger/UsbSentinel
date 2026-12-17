use crate::elevated;

const USBSTOR: &str = r"SYSTEM\CurrentControlSet\Services\USBSTOR";
const WRITE_POLICY: &str = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies";
const EXPLORER: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
const AUTORUN_MASK: u32 = 0x24;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Allow,
    ReadOnly,
    Block,
}

pub fn mode_from(start: Option<u32>, write_protect: Option<u32>) -> Mode {
    if start == Some(4) {
        Mode::Block
    } else if write_protect == Some(1) {
        Mode::ReadOnly
    } else {
        Mode::Allow
    }
}

pub fn script(mode: Mode) -> String {
    let start = if mode == Mode::Block { 4 } else { 3 };
    let key = r"HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies";
    let write = match mode {
        Mode::ReadOnly => format!(
            "if (-not (Test-Path '{0}')) {{ New-Item -Path '{0}' -Force | Out-Null }}; Set-ItemProperty -Path '{0}' -Name WriteProtect -Type DWord -Value 1",
            key
        ),
        _ => format!(
            "if (Test-Path '{0}') {{ Set-ItemProperty -Path '{0}' -Name WriteProtect -Type DWord -Value 0 }}",
            key
        ),
    };
    elevated::guard(&format!(
        "Set-ItemProperty -Path 'HKLM:\\{}' -Name Start -Type DWord -Value {}; {}",
        USBSTOR, start, write
    ))
}

pub fn apply(mode: Mode) -> Result<(), String> {
    elevated::run(&script(mode), "policy_failed")
}

#[cfg(windows)]
fn reg_dword(
    root: windows_sys::Win32::System::Registry::HKEY,
    sub: &str,
    name: &str,
) -> Option<u32> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_DWORD};
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let (sub, name) = (wide(sub), wide(name));
    let mut data = 0u32;
    let mut size = 4u32;
    let rc = unsafe {
        RegGetValueW(
            root,
            sub.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            &mut data as *mut u32 as *mut core::ffi::c_void,
            &mut size,
        )
    };
    (rc == 0).then_some(data)
}

#[cfg(windows)]
pub fn current() -> Mode {
    use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
    mode_from(
        reg_dword(HKEY_LOCAL_MACHINE, USBSTOR, "Start"),
        reg_dword(HKEY_LOCAL_MACHINE, WRITE_POLICY, "WriteProtect"),
    )
}

#[cfg(not(windows))]
pub fn current() -> Mode {
    mode_from(None, None)
}

pub fn autorun_value_blocks(value: Option<u32>) -> bool {
    value.is_some_and(|v| v & AUTORUN_MASK == AUTORUN_MASK)
}

#[cfg(windows)]
pub fn autorun_blocked() -> bool {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;
    autorun_value_blocks(reg_dword(HKEY_CURRENT_USER, EXPLORER, "NoDriveTypeAutoRun"))
}

#[cfg(not(windows))]
pub fn autorun_blocked() -> bool {
    let _ = EXPLORER;
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_values_give_the_mode() {
        assert_eq!(mode_from(None, None), Mode::Allow);
        assert_eq!(mode_from(Some(3), Some(0)), Mode::Allow);
        assert_eq!(mode_from(Some(3), Some(1)), Mode::ReadOnly);
        assert_eq!(mode_from(Some(4), Some(1)), Mode::Block);
    }

    #[test]
    fn scripts_match_the_mode() {
        assert!(script(Mode::Block).contains("-Name Start -Type DWord -Value 4"));
        assert!(script(Mode::Allow).contains("-Name Start -Type DWord -Value 3"));
        let ro = script(Mode::ReadOnly);
        assert!(ro.contains("-Value 3") && ro.contains("WriteProtect -Type DWord -Value 1"));
        assert!(script(Mode::Allow).contains("WriteProtect -Type DWord -Value 0"));
    }

    #[test]
    fn autorun_needs_removable_and_optical_bits() {
        assert!(autorun_value_blocks(Some(255)));
        assert!(autorun_value_blocks(Some(0x24)));
        assert!(!autorun_value_blocks(Some(0x20)));
        assert!(!autorun_value_blocks(None));
    }
}
