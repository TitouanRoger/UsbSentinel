#[derive(Debug, PartialEq)]
pub struct UsbSpeed {
    pub operating: String,
    pub capable: String,
    pub practical_mbps: f64,
    pub note: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Level {
    Low,
    Full,
    High,
    Super,
    SuperPlus,
}

impl Level {
    fn label(self) -> &'static str {
        match self {
            Level::Low => "USB 1.0 (1.5 Mbit/s)",
            Level::Full => "USB 1.1 (12 Mbit/s)",
            Level::High => "USB 2.0 (480 Mbit/s)",
            Level::Super => "USB 3.0 (5 Gbit/s)",
            Level::SuperPlus => "USB 3.1+ (10 Gbit/s)",
        }
    }

    fn practical_mbps(self) -> f64 {
        match self {
            Level::Low => 0.1,
            Level::Full => 0.8,
            Level::High => 30.0,
            Level::Super => 100.0,
            Level::SuperPlus => 200.0,
        }
    }

    fn rank(self) -> u8 {
        match self {
            Level::Low | Level::Full => 1,
            Level::High => 2,
            Level::Super => 3,
            Level::SuperPlus => 4,
        }
    }

    fn short(self) -> &'static str {
        self.label().split(" (").next().unwrap_or("")
    }
}

pub fn interpret(speed: u8, v2_flags: Option<u32>) -> UsbSpeed {
    let flags = v2_flags.unwrap_or(0);
    let operating = if flags & 0x4 != 0 {
        Level::SuperPlus
    } else if flags & 0x1 != 0 {
        Level::Super
    } else {
        match speed {
            0 => Level::Low,
            1 => Level::Full,
            3 => Level::Super,
            _ => Level::High,
        }
    };
    let capable = if flags & 0x8 != 0 {
        Level::SuperPlus
    } else if flags & 0x2 != 0 {
        Level::Super
    } else {
        operating
    };
    let (capable_label, note) = if capable.rank() > operating.rank() {
        (
            capable.label().to_string(),
            crate::tr!("usb_note_slow_port", capable.short(), operating.short()),
        )
    } else {
        (String::new(), String::new())
    };
    UsbSpeed {
        operating: operating.label().into(),
        capable: capable_label,
        practical_mbps: operating.practical_mbps(),
        note,
    }
}

#[cfg(windows)]
mod ffi {
    use super::{interpret, UsbSpeed};
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const IOCTL_EX: u32 = 0x0022_0448;
    const IOCTL_EX_V2: u32 = 0x0022_045C;
    const GUID_USB_HUB: &str = "{f18a0e88-c30c-11d0-8815-00a0c906bed8}";

    #[repr(C, packed(1))]
    #[derive(Clone, Copy)]
    struct DeviceDescriptor {
        b_length: u8,
        b_descriptor_type: u8,
        bcd_usb: u16,
        b_device_class: u8,
        b_device_sub_class: u8,
        b_device_protocol: u8,
        b_max_packet_size0: u8,
        id_vendor: u16,
        id_product: u16,
        bcd_device: u16,
        i_manufacturer: u8,
        i_product: u8,
        i_serial_number: u8,
        b_num_configurations: u8,
    }

    #[repr(C, packed(1))]
    struct NodeConnectionEx {
        connection_index: u32,
        device_descriptor: DeviceDescriptor,
        current_configuration_value: u8,
        speed: u8,
        device_is_hub: u8,
        device_address: u16,
        number_of_open_pipes: u32,
        connection_status: u32,
    }

    #[repr(C, packed(1))]
    struct NodeConnectionExV2 {
        connection_index: u32,
        length: u32,
        supported_usb_protocols: u32,
        flags: u32,
    }

    pub fn query(hub_instance_id: &str, port: u32) -> Option<UsbSpeed> {
        let link = format!(
            r"\\?\{}#{}",
            hub_instance_id.replace('\\', "#"),
            GUID_USB_HUB
        );
        let wide: Vec<u16> = std::ffi::OsStr::new(&link)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut returned = 0u32;
        let mut ex: NodeConnectionEx = unsafe { std::mem::zeroed() };
        ex.connection_index = port;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_EX,
                &ex as *const _ as *const _,
                std::mem::size_of::<NodeConnectionEx>() as u32,
                &mut ex as *mut _ as *mut _,
                std::mem::size_of::<NodeConnectionEx>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        } != 0;
        let mut v2: NodeConnectionExV2 = unsafe { std::mem::zeroed() };
        v2.connection_index = port;
        v2.length = std::mem::size_of::<NodeConnectionExV2>() as u32;
        v2.supported_usb_protocols = 0x4;
        let has_v2 = ok
            && unsafe {
                DeviceIoControl(
                    handle,
                    IOCTL_EX_V2,
                    &v2 as *const _ as *const _,
                    std::mem::size_of::<NodeConnectionExV2>() as u32,
                    &mut v2 as *mut _ as *mut _,
                    std::mem::size_of::<NodeConnectionExV2>() as u32,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            } != 0;
        unsafe { CloseHandle(handle) };
        if !ok {
            return None;
        }
        let speed = ex.speed;
        let flags = v2.flags;
        Some(interpret(speed, has_v2.then_some(flags)))
    }
}

#[cfg(windows)]
pub fn query_usb_speed(hub_instance_id: &str, port: u32) -> Option<UsbSpeed> {
    if hub_instance_id.is_empty() {
        return None;
    }
    ffi::query(hub_instance_id, port)
}

#[cfg(not(windows))]
pub fn query_usb_speed(_hub_instance_id: &str, _port: u32) -> Option<UsbSpeed> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_speeds() {
        assert_eq!(interpret(2, None).operating, "USB 2.0 (480 Mbit/s)");
        assert_eq!(interpret(3, None).practical_mbps, 100.0);
        assert!(interpret(2, None).note.is_empty());
    }

    #[test]
    fn super_speed_key_on_a_usb2_port_is_flagged() {
        let s = interpret(2, Some(0x2));
        assert_eq!(s.operating, "USB 2.0 (480 Mbit/s)");
        assert_eq!(s.capable, "USB 3.0 (5 Gbit/s)");
        assert!(s.note.contains("USB 3.0") && s.note.contains("USB 2.0"));
    }

    #[test]
    fn superspeed_plus_flags() {
        let s = interpret(3, Some(0x4 | 0x8));
        assert_eq!(s.operating, "USB 3.1+ (10 Gbit/s)");
        assert!(s.capable.is_empty());
    }
}
