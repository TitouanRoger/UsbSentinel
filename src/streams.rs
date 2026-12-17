use std::path::Path;

pub fn normalize(found: Vec<(String, u64)>) -> Vec<(String, u64)> {
    found
        .into_iter()
        .filter_map(|(raw, size)| {
            let parts: Vec<&str> = raw.split(':').collect();
            let name = if parts.len() >= 3 { parts[1] } else { "" };
            (!name.is_empty() && !name.eq_ignore_ascii_case("zone.identifier"))
                .then(|| (name.to_string(), size))
        })
        .collect()
}

#[cfg(windows)]
pub fn alternate_streams(path: &Path) -> Vec<(String, u64)> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
        WIN32_FIND_STREAM_DATA,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut data: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
    let handle = unsafe {
        FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            &mut data as *mut _ as *mut c_void,
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let mut found = Vec::new();
    loop {
        let len = data
            .cStreamName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cStreamName.len());
        found.push((
            String::from_utf16_lossy(&data.cStreamName[..len]),
            data.StreamSize.max(0) as u64,
        ));
        if unsafe { FindNextStreamW(handle, &mut data as *mut _ as *mut c_void) } == 0 {
            break;
        }
    }
    unsafe { FindClose(handle) };
    normalize(found)
}

#[cfg(not(windows))]
pub fn alternate_streams(_path: &Path) -> Vec<(String, u64)> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_names() {
        let raw = vec![
            ("::$DATA".to_string(), 10),
            (":Zone.Identifier:$DATA".to_string(), 26),
            (":payload:$DATA".to_string(), 4096),
        ];
        assert_eq!(normalize(raw), vec![("payload".to_string(), 4096)]);
        #[cfg(not(windows))]
        assert!(alternate_streams(Path::new("/tmp/x")).is_empty());
    }
}
