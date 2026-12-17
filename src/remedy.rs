use crate::elevated::{guard, run};
use crate::settings::{Disabled, Restore};
use crate::{ps, tr};
use regex::Regex;
use std::path::Path;
use std::time::Duration;

const AUTORUN_KEY: &str = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";

#[derive(Clone, Debug, PartialEq)]
pub enum Remedy {
    DisableCd { instance: String, label: String },
    RemoveLetter { letter: String },
    EjectMedia { letter: String },
    DisableHid { vendor: String, product: String },
    Restore(Disabled),
    Autorun(bool),
}

pub struct Outcome {
    pub message: String,
    pub added: Option<Disabled>,
    pub removed: Option<Disabled>,
}

fn done(message: String) -> Outcome {
    Outcome {
        message,
        added: None,
        removed: None,
    }
}

fn instance_ok(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "\\&_-.{}#".contains(c))
}

fn letter_ok(l: &str) -> bool {
    l.len() == 1 && l.as_bytes()[0].is_ascii_uppercase()
}

fn volume_ok(v: &str) -> bool {
    Regex::new(r"^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\$")
        .unwrap()
        .is_match(v)
}

fn hex4(s: &str) -> bool {
    s.len() == 4 && s.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn bare_letter(mount: &str) -> String {
    mount
        .chars()
        .next()
        .map(|c| c.to_ascii_uppercase().to_string())
        .unwrap_or_default()
}

pub fn disable_script(instance: &str) -> String {
    guard(&format!(
        "Disable-PnpDevice -InstanceId '{}' -Confirm:$false",
        instance
    ))
}

pub fn enable_script(instance: &str) -> String {
    guard(&format!(
        "Enable-PnpDevice -InstanceId '{}' -Confirm:$false",
        instance
    ))
}

pub fn hid_script(vendor: &str, product: &str) -> String {
    guard(&format!(
        "Get-PnpDevice -PresentOnly | Where-Object {{ $_.InstanceId -like 'HID\\VID_{}&PID_{}*' }} | ForEach-Object {{ Disable-PnpDevice -InstanceId $_.InstanceId -Confirm:$false }}",
        vendor, product
    ))
}

pub fn remove_letter_script(letter: &str) -> String {
    guard(&format!(
        "mountvol {}: /D; if ($LASTEXITCODE -ne 0) {{ throw 'mountvol' }}",
        letter
    ))
}

pub fn restore_letter_script(letter: &str, volume: &str) -> String {
    guard(&format!(
        "mountvol {}: '{}'; if ($LASTEXITCODE -ne 0) {{ throw 'mountvol' }}",
        letter, volume
    ))
}

pub fn eject_script(letter: &str) -> String {
    format!(
        "(New-Object -ComObject Shell.Application).NameSpace(17).ParseName('{}:').InvokeVerb('Eject')",
        letter
    )
}

pub fn autorun_script(block: bool) -> String {
    if block {
        guard(&format!(
            "if (-not (Test-Path '{0}')) {{ New-Item -Path '{0}' -Force | Out-Null }}; Set-ItemProperty -Path '{0}' -Name NoDriveTypeAutoRun -Type DWord -Value 255",
            AUTORUN_KEY
        ))
    } else {
        guard(&format!(
            "Remove-ItemProperty -Path '{}' -Name NoDriveTypeAutoRun -ErrorAction SilentlyContinue",
            AUTORUN_KEY
        ))
    }
}

pub fn vendor_url(vendor: &str, product: &str) -> Option<String> {
    (hex4(vendor) && hex4(product)).then(|| {
        format!(
            "https://duckduckgo.com/?q=VID_{}+PID_{}+firmware+mass+production+tool",
            vendor, product
        )
    })
}

fn volume_of(letter: &str) -> Option<String> {
    let out = ps::run_simple(&format!("mountvol {}: /L", letter), Duration::from_secs(15))?;
    out.lines()
        .map(str::trim)
        .find(|l| volume_ok(l))
        .map(String::from)
}

fn quiet(script: &str, failure: &str) -> Result<(), String> {
    match ps::run(script, None, Duration::from_secs(30), &|| false) {
        Ok(o) if o.code == 0 => Ok(()),
        _ => Err(crate::i18n::trn(failure)),
    }
}

pub fn apply(remedy: Remedy) -> Result<Outcome, String> {
    let failed = tr!("remedy_failed");
    match remedy {
        Remedy::DisableCd { instance, label } => {
            if !instance_ok(&instance) {
                return Err(failed);
            }
            run(&disable_script(&instance), "remedy_failed")?;
            Ok(Outcome {
                message: tr!("remedy_disabled_done", label),
                added: Some(Disabled {
                    label,
                    restore: Restore::Device { instance },
                }),
                removed: None,
            })
        }
        Remedy::RemoveLetter { letter } => {
            if !letter_ok(&letter) {
                return Err(failed);
            }
            let volume = volume_of(&letter).ok_or(failed)?;
            run(&remove_letter_script(&letter), "remedy_failed")?;
            Ok(Outcome {
                message: tr!("remedy_letter_done", letter),
                added: Some(Disabled {
                    label: format!("{}:", letter),
                    restore: Restore::Letter { letter, volume },
                }),
                removed: None,
            })
        }
        Remedy::EjectMedia { letter } => {
            if !letter_ok(&letter) {
                return Err(failed);
            }
            let _ = ps::run(
                &eject_script(&letter),
                None,
                Duration::from_secs(20),
                &|| false,
            );
            std::thread::sleep(Duration::from_millis(1500));
            if Path::new(&format!("{}:\\", letter)).is_dir() {
                Err(tr!("remedy_eject_noeffect"))
            } else {
                Ok(done(tr!("remedy_eject_done", letter)))
            }
        }
        Remedy::DisableHid { vendor, product } => {
            if !hex4(&vendor) || !hex4(&product) {
                return Err(failed);
            }
            run(&hid_script(&vendor, &product), "remedy_failed")?;
            Ok(done(tr!("remedy_hid_done")))
        }
        Remedy::Restore(item) => {
            match &item.restore {
                Restore::Device { instance } if instance_ok(instance) => {
                    run(&enable_script(instance), "remedy_failed")?
                }
                Restore::Letter { letter, volume } if letter_ok(letter) && volume_ok(volume) => {
                    run(&restore_letter_script(letter, volume), "remedy_failed")?
                }
                _ => return Err(failed),
            }
            Ok(Outcome {
                message: tr!("remedy_restored", item.label),
                added: None,
                removed: Some(item),
            })
        }
        Remedy::Autorun(block) => {
            quiet(&autorun_script(block), "remedy_failed")?;
            Ok(done(crate::i18n::trn(if block {
                "remedy_autorun_on"
            } else {
                "remedy_autorun_off"
            })))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_ids_cannot_carry_commands() {
        assert!(instance_ok(
            r"USBSTOR\CDROM&VEN_USB&PROD_FLASH_DISK&REV_1100\FBG1108231100513&0"
        ));
        assert!(!instance_ok("x'; calc; '"));
        assert!(!instance_ok("a b"));
        assert!(!instance_ok(""));
    }

    #[test]
    fn letters_volumes_and_ids_are_validated() {
        assert!(letter_ok("D") && !letter_ok("d") && !letter_ok("DD") && !letter_ok("1"));
        assert!(volume_ok(
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\"
        ));
        assert!(!volume_ok(r"\\?\Volume{x}\"));
        assert!(hex4("090C") && !hex4("090") && !hex4("GGGG"));
    }

    #[test]
    fn scripts_target_exactly_what_is_asked() {
        assert!(disable_script("A\\B").contains("Disable-PnpDevice -InstanceId 'A\\B'"));
        assert!(enable_script("A\\B").contains("Enable-PnpDevice -InstanceId 'A\\B'"));
        assert!(hid_script("090C", "1000").contains("'HID\\VID_090C&PID_1000*'"));
        assert!(remove_letter_script("D").contains("mountvol D: /D"));
        assert!(restore_letter_script("D", "V").contains("mountvol D: 'V'"));
        assert!(eject_script("D").contains("ParseName('D:')"));
        assert!(autorun_script(true).contains("NoDriveTypeAutoRun -Type DWord -Value 255"));
        assert!(autorun_script(false).contains("Remove-ItemProperty"));
    }

    #[test]
    fn vendor_search_needs_clean_ids() {
        assert!(vendor_url("090C", "1000")
            .unwrap()
            .contains("VID_090C+PID_1000"));
        assert!(vendor_url("", "1000").is_none());
        assert_eq!(bare_letter("d:\\"), "D");
    }

    #[cfg(not(windows))]
    #[test]
    fn nothing_runs_outside_windows() {
        let r = apply(Remedy::DisableHid {
            vendor: "090C".into(),
            product: "1000".into(),
        });
        assert!(r.is_err());
        let r = apply(Remedy::DisableCd {
            instance: "x'y".into(),
            label: "D:".into(),
        });
        assert!(r.is_err());
    }
}
