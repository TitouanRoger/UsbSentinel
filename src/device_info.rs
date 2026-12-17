use crate::models::{DeviceInfo, DeviceKind, Partition, Smart};
use crate::usb_speed::query_usb_speed;
use crate::volumes;
use crate::{ps, tr};
use regex::Regex;
use serde_json::Value;
use std::time::Duration;

const SCRIPT: &str = r#"
$ErrorActionPreference='SilentlyContinue'
$ld = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='__DRIVE__'"
$optical = ($ld.DriveType -eq 5)
$dd = $null; $cd = $null
if ($optical) {
  $cd = Get-CimInstance Win32_CDROMDrive -Filter "Drive='__DRIVE__'" | Select-Object -First 1
  $mine = $cd.PNPDeviceID
} else {
  $p  = Get-CimAssociatedInstance -InputObject $ld -ResultClassName Win32_DiskPartition
  $dd = Get-CimAssociatedInstance -InputObject $p  -ResultClassName Win32_DiskDrive | Select-Object -First 1
  $mine = $dd.PNPDeviceID
}
$id = $mine; $usb = $null; $hub = $null; $port = $null
for ($i=0; $i -lt 8 -and $id; $i++) {
  $id = (Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_Parent').Data
  if ($id -match '^USB\\VID_' -and $id -notmatch '&MI_') { $usb = $id; break }
}
if ($usb) {
  $hub  = (Get-PnpDeviceProperty -InstanceId $usb -KeyName 'DEVPKEY_Device_Parent').Data
  $port = (Get-PnpDeviceProperty -InstanceId $usb -KeyName 'DEVPKEY_Device_Address').Data
}
$pd = $null; $style = $null; $ro = $false; $parts = @()
if ($dd) {
  $pd = Get-PhysicalDisk | Where-Object { $_.DeviceId -eq "$($dd.Index)" } | Select-Object -First 1
  $disk = Get-Disk -Number $dd.Index
  $style = $disk.PartitionStyle
  $ro = [bool]$disk.IsReadOnly
  $parts = @(Get-Partition -DiskNumber $dd.Index | ForEach-Object {
    [pscustomobject]@{ n=$_.PartitionNumber; letter="$($_.DriveLetter)"; size=$_.Size; type="$($_.Type)" } })
}
function Get-Key($p) {
  if ($p -match '^USBSTOR\\[^&\\]+&([^\\]+)\\([^&\\]+)') { "$($Matches[1])|$($Matches[2])" }
}
$others = @(); $key = Get-Key $mine
if ($key) {
  foreach ($d in (Get-CimInstance Win32_DiskDrive | Where-Object { $_.PNPDeviceID -like 'USBSTOR*' })) {
    if ((Get-Key $d.PNPDeviceID) -eq $key) {
      foreach ($q in (Get-Partition -DiskNumber $d.Index | Where-Object { $_.DriveLetter })) {
        $others += [pscustomobject]@{ letter="$($q.DriveLetter)"; optical=$false }
      }
    }
  }
  foreach ($c in (Get-CimInstance Win32_CDROMDrive | Where-Object { $_.PNPDeviceID -like 'USBSTOR*' -and $_.Drive })) {
    if ((Get-Key $c.PNPDeviceID) -eq $key) { $others += [pscustomobject]@{ letter=$c.Drive.TrimEnd(':'); optical=$true; pnp=$c.PNPDeviceID } }
  }
}
function Get-Desc($id, $depth) {
  if ($depth -gt 3) { return }
  foreach ($c in (Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_Children').Data) {
    $cls = (Get-PnpDeviceProperty -InstanceId $c -KeyName 'DEVPKEY_Device_Class').Data
    "$cls|$c"
    Get-Desc $c ($depth + 1)
  }
}
$desc = @(); if ($usb) { $desc = @(Get-Desc $usb 0) }
$rc = $null; if ($pd) { $rc = $pd | Get-StorageReliabilityCounter }
$smart = [pscustomobject]@{ health="$($pd.HealthStatus)"; temp=$rc.Temperature; wear=$rc.Wear; poh=$rc.PowerOnHours;
  rerr=$rc.ReadErrorsTotal; werr=$rc.WriteErrorsTotal }
if ($dd) { $model = $dd.Model; $iface = $dd.InterfaceType; $size = $dd.Size }
else { $model = $cd.Caption; $iface = $(if ($mine -like 'USBSTOR*') { 'USB' } else { '' }); $size = $ld.Size }
[pscustomobject]@{ label=$ld.VolumeName; model=$model; serial=$dd.SerialNumber; iface=$iface;
  pnp=$mine; fw=$dd.FirmwareRevision; size=$size; usb=$usb; hub=$hub; port=$port; optical=$optical; others=$others; diskno=$dd.Index; ro=$ro;
  media="$($pd.MediaType)"; style="$style"; parts=$parts; desc=$desc; smart=$smart } | ConvertTo-Json -Compress -Depth 4
"#;

pub fn drive_letter(mount: &str) -> Option<String> {
    let drive = mount.trim_end_matches(['\\', '/']);
    Regex::new(r"^[A-Za-z]:$")
        .unwrap()
        .is_match(drive)
        .then(|| drive.to_string())
}

pub fn letter(v: &str) -> String {
    let v: String = v.chars().filter(|c| *c != '\0').collect();
    let v = v.trim();
    if v.chars().count() == 1 && v.chars().all(|c| c.is_alphabetic()) {
        v.to_uppercase()
    } else {
        String::new()
    }
}

fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn int(v: &Value, key: &str) -> Option<i64> {
    match v.get(key)? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn list(v: Option<&Value>) -> Vec<Value> {
    match v {
        Some(Value::Array(a)) => a.clone(),
        Some(Value::Null) | None => Vec::new(),
        Some(other) => vec![other.clone()],
    }
}

fn apply_windows(d: &mut DeviceInfo, data: &Value, drive: &str) {
    d.label = text(data, "label");
    d.model = text(data, "model");
    d.interface = text(data, "iface");
    d.firmware = text(data, "fw");
    d.physical_size = int(data, "size").unwrap_or(0).max(0) as u64;
    let pnp = text(data, "pnp");
    let usb = text(data, "usb");
    d.usb_instance = usb.clone();

    if let Some(m) = Regex::new(r"(?i)VID_([0-9A-F]{4}).*?PID_([0-9A-F]{4})")
        .unwrap()
        .captures(&usb)
    {
        d.vendor_id = m[1].to_uppercase();
        d.product_id = m[2].to_uppercase();
    }
    d.serial = if pnp.to_uppercase().starts_with("USBSTOR") {
        pnp.rsplit('\\')
            .next()
            .unwrap_or("")
            .split('&')
            .next()
            .unwrap_or("")
            .to_string()
    } else {
        text(data, "serial")
    };
    d.is_usb = d.interface.eq_ignore_ascii_case("USB")
        || pnp.to_uppercase().starts_with("USBSTOR")
        || !usb.is_empty();

    d.media_type = text(data, "media");
    d.partition_style = text(data, "style");
    d.partitions = list(data.get("parts"))
        .iter()
        .map(|x| Partition {
            number: int(x, "n").unwrap_or(0),
            letter: letter(&text(x, "letter")),
            size: int(x, "size").unwrap_or(0).max(0) as u64,
            kind: text(x, "type"),
        })
        .collect();
    let current = drive
        .chars()
        .next()
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_default();
    d.optical = data
        .get("optical")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let others: Vec<(String, bool, String)> = list(data.get("others"))
        .iter()
        .map(|x| {
            (
                letter(&text(x, "letter")),
                x.get("optical").and_then(Value::as_bool).unwrap_or(false),
                text(x, "pnp"),
            )
        })
        .filter(|(l, _, _)| !l.is_empty() && *l != current)
        .collect();
    let as_path = |l: &String| format!("{}:\\", l);
    d.sibling_letters = if d.is_usb {
        others.iter().map(|(l, _, _)| as_path(l)).collect()
    } else {
        Vec::new()
    };
    d.cd_letters = if d.is_usb {
        others
            .iter()
            .filter(|(_, optical, _)| *optical)
            .map(|(l, _, _)| as_path(l))
            .collect()
    } else {
        Vec::new()
    };
    d.cd_instance = if d.optical {
        pnp.clone()
    } else {
        others
            .iter()
            .find(|(_, optical, _)| *optical)
            .map(|(_, _, id)| id.clone())
            .unwrap_or_default()
    };
    d.disk_number = int(data, "diskno");
    d.read_only = data.get("ro").and_then(Value::as_bool).unwrap_or(false);
    d.has_virtual_cd = d.is_usb && (d.optical || !d.cd_letters.is_empty());
    if let Some(sm) = data.get("smart") {
        d.smart = Smart {
            health: Some(text(sm, "health")).filter(|h| !h.is_empty()),
            temperature: int(sm, "temp"),
            wear: int(sm, "wear"),
            power_on_hours: int(sm, "poh"),
            read_errors: int(sm, "rerr"),
            write_errors: int(sm, "werr"),
        };
    }
    d.hid_interfaces = list(data.get("desc"))
        .iter()
        .filter_map(|x| x.as_str())
        .filter(|x| matches!(x.split('|').next(), Some("Keyboard" | "HIDClass" | "Mouse")))
        .map(String::from)
        .collect();

    let hub = text(data, "hub");
    if !hub.is_empty() {
        if let Some(port) = int(data, "port") {
            if let Some(sp) = query_usb_speed(&hub, port as u32) {
                d.declared_bus = sp.operating;
                d.declared_mbps = sp.practical_mbps;
                d.bus_capable = sp.capable;
                d.usb_note = sp.note;
            }
        }
    }
}

fn fill_windows(d: &mut DeviceInfo) {
    let Some(drive) = drive_letter(&d.mount) else {
        return;
    };
    let script = SCRIPT.replace("__DRIVE__", &drive);
    let data = ps::run_simple(&script, Duration::from_secs(25))
        .and_then(|out| {
            serde_json::from_str::<Value>(out.trim().trim_start_matches('\u{feff}')).ok()
        })
        .unwrap_or(Value::Null);
    apply_windows(d, &data, &drive);
}

fn guess_bus(d: &DeviceInfo) -> (String, f64) {
    let text = format!("{} {}", d.model, d.interface).to_lowercase();
    if ["usb 3", "3.0", "3.1", "3.2", "superspeed"]
        .iter()
        .any(|k| text.contains(k))
    {
        (tr!("bus_guess_usb3"), 100.0)
    } else if ["usb 2", "2.0"].iter().any(|k| text.contains(k)) {
        (tr!("bus_guess_usb2"), 30.0)
    } else {
        (tr!("bus_unknown"), 0.0)
    }
}

fn kind_of(d: &DeviceInfo) -> DeviceKind {
    if !d.is_usb {
        return DeviceKind::NotUsb;
    }
    if d.optical {
        return DeviceKind::VirtualCd;
    }
    match d.media_type.as_str() {
        "HDD" => DeviceKind::ExternalHdd,
        "SSD" => DeviceKind::ExternalSsd,
        _ => DeviceKind::Flash,
    }
}

pub fn query_device(mount: &str) -> DeviceInfo {
    let mut d = DeviceInfo::new(mount);
    if volumes::is_folder(mount) {
        d.kind = DeviceKind::Folder;
        d.label = std::path::Path::new(mount)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        d.declared_bus = tr!("bus_unknown");
        return d;
    }
    if let Some(v) = volumes::list().into_iter().find(|v| v.mount == mount) {
        d.total = v.total;
        d.free = v.free;
        d.used = v.total.saturating_sub(v.free);
        d.filesystem = v.fstype;
        d.label = v.label;
    }
    if cfg!(windows) {
        fill_windows(&mut d);
    } else {
        d.is_usb = true;
    }
    if d.declared_mbps == 0.0 {
        let (bus, mbps) = guess_bus(&d);
        d.declared_bus = bus;
        d.declared_mbps = mbps;
    }
    d.kind = kind_of(&d);
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letter_sanitizing() {
        assert_eq!(letter("e"), "E");
        assert_eq!(letter("\0"), "");
        assert_eq!(letter(""), "");
        assert_eq!(letter("EF"), "");
    }

    #[test]
    fn drive_letter_validation() {
        assert_eq!(drive_letter("E:\\").as_deref(), Some("E:"));
        assert_eq!(drive_letter("E:").as_deref(), Some("E:"));
        assert!(drive_letter("E:\\x'; evil").is_none());
        assert!(drive_letter("/media/usb").is_none());
    }

    #[test]
    fn powershell_output_is_interpreted() {
        let json = serde_json::json!({
            "label": "CLE", "model": "SanDisk Ultra USB Device ", "serial": "0000", "iface": "USB",
            "pnp": "USBSTOR\\DISK&VEN_SANDISK&PROD_ULTRA\\4C530001&0", "fw": "1.00", "size": 32000000000i64,
            "usb": "USB\\VID_0781&PID_5581\\4C530001", "hub": null, "port": null, "media": "Unspecified", "style": "MBR",
            "parts": {"n": 1, "letter": "E", "size": 31000000000i64, "type": "Basic"},
            "desc": "Keyboard|HID\\VID_0781",
            "smart": {"health": "Healthy", "temp": 34, "wear": null, "poh": 120, "rerr": 0, "werr": 0}
        });
        let mut d = DeviceInfo::new("E:\\");
        apply_windows(&mut d, &json, "E:");
        assert!(d.is_usb);
        assert_eq!(
            (d.vendor_id.as_str(), d.product_id.as_str()),
            ("0781", "5581")
        );
        assert_eq!(d.serial, "4C530001");
        assert_eq!(d.model, "SanDisk Ultra USB Device");
        assert_eq!(d.partitions.len(), 1);
        assert!(d.sibling_letters.is_empty());
        assert!(!d.has_virtual_cd && !d.optical);
        assert_eq!(d.hid_interfaces, vec!["Keyboard|HID\\VID_0781"]);
        assert_eq!(d.smart.temperature, Some(34));
        assert_eq!(d.smart.wear, None);
    }

    fn composite_json(optical: bool) -> serde_json::Value {
        let cd_id = "USBSTOR\\CDROM&VEN_USB&PROD_FLASH_DISK&REV_1100\\FBG1&0";
        serde_json::json!({
            "label": "JPJ 2012", "model": "USB Flash Disk USB Device", "iface": "USB", "optical": optical,
            "pnp": if optical { cd_id } else { "USBSTOR\\DISK&VEN_USB&PROD_FLASH_DISK&REV_1100\\FBG1&0" },
            "size": 72955904,
            "usb": "USB\\VID_090C&PID_1000\\FBG1",
            "others": [
                {"letter": "E", "optical": false},
                {"letter": "D", "optical": true, "pnp": cd_id}
            ]
        })
    }

    #[test]
    fn virtual_cd_next_to_a_disk_is_detected() {
        let mut d = DeviceInfo::new("D:\\");
        apply_windows(&mut d, &composite_json(true), "D:");
        assert!(d.is_usb && d.optical && d.has_virtual_cd);
        assert_eq!(d.sibling_letters, vec!["E:\\"]);
        assert_eq!(d.cd_letters, Vec::<String>::new());
        assert!(d.cd_instance.starts_with("USBSTOR\\CDROM"));
        assert_eq!(d.serial, "FBG1");
        d.media_type = String::new();
        assert_eq!(kind_of(&d), DeviceKind::VirtualCd);
    }

    #[test]
    fn the_disk_lists_its_virtual_cd_apart() {
        let mut d = DeviceInfo::new("E:\\");
        apply_windows(&mut d, &composite_json(false), "E:");
        assert!(!d.optical && d.has_virtual_cd);
        assert_eq!(d.sibling_letters, vec!["D:\\"]);
        assert_eq!(d.cd_letters, vec!["D:\\"]);
        assert!(d.cd_instance.starts_with("USBSTOR\\CDROM"));
    }

    #[test]
    fn a_plain_folder_is_not_a_device() {
        let dir = tempfile::tempdir().unwrap();
        let d = query_device(&dir.path().to_string_lossy());
        assert_eq!(d.kind, DeviceKind::Folder);
        assert!(!d.is_usb && d.total == 0);
    }

    #[test]
    fn default_is_not_usb() {
        assert!(!DeviceInfo::new("X:\\").is_usb);
    }

    #[test]
    fn bus_guess() {
        let mut d = DeviceInfo::new("E:\\");
        d.model = "Kingston DataTraveler 3.0".into();
        assert_eq!(guess_bus(&d).1, 100.0);
        d.model = "Truc".into();
        assert_eq!(guess_bus(&d).1, 0.0);
    }
}
