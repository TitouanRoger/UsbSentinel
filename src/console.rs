#[cfg(windows)]
pub fn attach() {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Console::{
        AttachConsole, GetStdHandle, SetStdHandle, ATTACH_PARENT_PROCESS, STD_ERROR_HANDLE,
        STD_OUTPUT_HANDLE,
    };
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            return;
        }
        for std_handle in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let current = GetStdHandle(std_handle);
            if current.is_null() || current == INVALID_HANDLE_VALUE {
                let name: Vec<u16> = "CONOUT$\0".encode_utf16().collect();
                let console = CreateFileW(
                    name.as_ptr(),
                    GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                );
                if console != INVALID_HANDLE_VALUE {
                    SetStdHandle(std_handle, console);
                }
            }
        }
    }
}

#[cfg(not(windows))]
pub fn attach() {}
