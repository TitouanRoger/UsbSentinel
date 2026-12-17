use crate::volumes::{self, is_system_volume};
use std::collections::HashMap;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::time::Duration;

pub enum DetEvent {
    Arrived { mount: String, manual: bool },
    Removed(String),
}

enum DetCmd {
    #[cfg(windows)]
    Delayed,
    ScanExisting,
}

pub struct Detector {
    tx: Sender<DetCmd>,
}

impl Detector {
    pub fn start(emit: impl Fn(DetEvent) + Send + 'static) -> Detector {
        let (tx, rx) = channel::<DetCmd>();
        #[cfg(windows)]
        watch::spawn(tx.clone());
        std::thread::spawn(move || {
            let mut known: HashMap<String, bool> = HashMap::new();
            let mut first = true;
            let refresh =
                |known: &mut HashMap<String, bool>, first: &mut bool, emit: &dyn Fn(DetEvent)| {
                    let current: HashMap<String, bool> = volumes::list()
                        .into_iter()
                        .map(|v| (v.mount, v.removable))
                        .collect();
                    for (mount, removable) in &current {
                        if !known.contains_key(mount)
                            && (*removable || !*first || !is_system_volume(mount))
                        {
                            emit(DetEvent::Arrived {
                                mount: mount.clone(),
                                manual: false,
                            });
                        }
                    }
                    for mount in known.keys() {
                        if !current.contains_key(mount) {
                            emit(DetEvent::Removed(mount.clone()));
                        }
                    }
                    *known = current;
                    *first = false;
                };
            loop {
                match rx.recv_timeout(Duration::from_secs(2)) {
                    #[cfg(windows)]
                    Ok(DetCmd::Delayed) => {
                        std::thread::sleep(Duration::from_millis(700));
                        refresh(&mut known, &mut first, &emit);
                    }
                    Err(RecvTimeoutError::Timeout) => refresh(&mut known, &mut first, &emit),
                    Ok(DetCmd::ScanExisting) => {
                        refresh(&mut known, &mut first, &emit);
                        for mount in known.keys().filter(|m| !is_system_volume(m)) {
                            emit(DetEvent::Arrived {
                                mount: mount.clone(),
                                manual: true,
                            });
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        });
        Detector { tx }
    }

    pub fn scan_existing(&self) {
        let _ = self.tx.send(DetCmd::ScanExisting);
    }
}

#[cfg(windows)]
mod watch {
    use super::DetCmd;
    use std::sync::mpsc::Sender;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, MSG, WNDCLASSW,
    };

    const WM_DEVICECHANGE: u32 = 0x0219;
    const DBT_DEVNODES_CHANGED: usize = 0x0007;
    const DBT_DEVICEARRIVAL: usize = 0x8000;
    const DBT_DEVICEREMOVECOMPLETE: usize = 0x8004;

    static TX: OnceLock<Sender<DetCmd>> = OnceLock::new();

    unsafe extern "system" fn wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_DEVICECHANGE
            && matches!(
                wparam,
                DBT_DEVICEARRIVAL | DBT_DEVICEREMOVECOMPLETE | DBT_DEVNODES_CHANGED
            )
        {
            if let Some(tx) = TX.get() {
                let _ = tx.send(DetCmd::Delayed);
            }
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    pub fn spawn(tx: Sender<DetCmd>) {
        let _ = TX.set(tx);
        std::thread::spawn(|| unsafe {
            let class: Vec<u16> = "UsbSentinelDeviceWatcher\0".encode_utf16().collect();
            let hinstance = GetModuleHandleW(std::ptr::null());
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wndproc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinstance,
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: class.as_ptr(),
            };
            if RegisterClassW(&wc) == 0 {
                return;
            }
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                class.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinstance,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                return;
            }
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        });
    }
}
