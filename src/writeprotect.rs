use crate::elevated;
use crate::tr;
use crate::volumes::is_system_volume;

pub fn build_script(disk: u32, on: bool) -> String {
    elevated::guard(&format!(
        "Set-Disk -Number {} -IsReadOnly ${}",
        disk,
        if on { "true" } else { "false" }
    ))
}

pub fn set_read_only(mount: &str, disk: Option<i64>, on: bool) -> Result<(), String> {
    if is_system_volume(mount) {
        return Err(tr!("fmt_err_system"));
    }
    let disk = disk
        .and_then(|d| u32::try_from(d).ok())
        .ok_or_else(|| tr!("ro_failed"))?;
    elevated::run(&build_script(disk, on), "ro_failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_targets_the_given_disk_only() {
        assert!(build_script(3, true).contains("Set-Disk -Number 3 -IsReadOnly $true"));
        assert!(build_script(12, false).contains("-Number 12 -IsReadOnly $false"));
    }
}
