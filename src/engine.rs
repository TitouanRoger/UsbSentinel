use crate::actions::eject_volume;
use crate::capacity::run_capacity_test;
use crate::cleanup::{apply_actions, Action};
use crate::detector::{DetEvent, Detector};
use crate::device_info::query_device;
use crate::history::{audit_key, health_alerts, AuditRow, History};
use crate::models::{AuditReport, CapacityResult, Category, DeviceInfo, Finding, Level, Severity};
use crate::notify::toast;
use crate::pipeline::{audit_device, AuditOptions, ScanMode};
use crate::policy::Mode;
use crate::reformat::reformat_volume;
use crate::remedy::{Outcome, Remedy};
use crate::scoring::evaluate_report;
use crate::settings::Settings;
use crate::volumes::{is_folder, is_removable, is_system_volume};
use crate::{msg, tr};
use eframe::egui;
use std::collections::{HashMap, HashSet, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub enum Msg {
    Arrived {
        mount: String,
        manual: bool,
    },
    Removed(String),
    DetectAll,
    Request {
        mount: String,
        force: bool,
    },
    Rescan(String),
    StartCapacity {
        mount: String,
        target: u64,
    },
    CancelCapacity,
    CancelAudit(String),
    ApplyCleanup {
        mount: String,
        actions: Vec<Action>,
    },
    Reformat {
        mount: String,
        fs: String,
        label: String,
    },
    Eject(String),
    Show,
    Ui(UiRequest),
    UpdateFound(crate::selfupdate::Info),
    SelfUpdate(crate::selfupdate::Info),
    SelfUpdated(Result<(), String>),
    Stage(String, String),
    Progress(String, i32),
    Device(String, Box<DeviceInfo>),
    Siblings(String, Vec<String>),
    Report(String, Box<AuditReport>),
    Skipped(String),
    Failed(String, String),
    WorkerDone,
    CapacityStage(String, i32, String),
    CapacityDone(String, Box<CapacityResult>),
    FormatDone(String, bool, String),
    EjectDone(String, bool, String),
    SetReadOnly {
        mount: String,
        on: bool,
    },
    ReadOnlyDone(String, bool, Result<(), String>),
    Remedy(Remedy),
    RemedyDone(Result<Outcome, String>),
    Defender(String),
    DefenderDone(String, Vec<Finding>),
    ApplyPolicy {
        mode: Mode,
        autorun: bool,
    },
    PolicyDone(Result<(), String>),
    OpenImage(String),
    ImageMounted(String, Result<String, String>),
}

#[derive(Clone, PartialEq, Debug)]
pub enum Phase {
    Waiting,
    Queued,
    Running,
    Done,
    Failed(String),
}

pub struct Entry {
    pub mount: String,
    pub phase: Phase,
    pub stage: String,
    pub progress: i32,
    pub device: Option<DeviceInfo>,
    pub report: Option<AuditReport>,
    pub key: String,
    pub is_new: bool,
    pub recent: Vec<AuditRow>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum UiRequest {
    Pick,
    Journal,
    Settings,
}

pub enum Busy {
    Capacity { mount: String, progress: i32 },
    Format,
}

pub struct Popup {
    pub title: String,
    pub body: String,
    pub warning: bool,
}

pub struct Shared {
    pub entries: Vec<Entry>,
    pub current: Option<String>,
    pub status: String,
    pub note: String,
    pub busy: Option<Busy>,
    pub ejecting: Option<String>,
    pub settings: Settings,
    pub popups: Vec<Popup>,
    pub ui_request: Option<UiRequest>,
    pub update_offer: Option<crate::selfupdate::Info>,
}

impl Shared {
    pub fn entry(&self, mount: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.mount == mount)
    }

    fn entry_mut(&mut self, mount: &str) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|e| e.mount == mount)
    }

    pub fn current_entry(&self) -> Option<&Entry> {
        self.current.as_deref().and_then(|m| self.entry(m))
    }
}

#[derive(Clone)]
pub struct Engine {
    pub tx: Sender<Msg>,
    shared: Arc<Mutex<Shared>>,
    cancels: Arc<Mutex<Vec<Arc<AtomicBool>>>>,
    active: Arc<AtomicUsize>,
    images: Arc<Mutex<HashMap<String, String>>>,
}

impl Engine {
    pub fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn send(&self, m: Msg) {
        let _ = self.tx.send(m);
    }

    pub fn shutdown(&self) {
        for c in self
            .cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            c.store(true, Ordering::Relaxed);
        }
        let end = Instant::now() + Duration::from_secs(5);
        while self.active.load(Ordering::Relaxed) > 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        let mounted: Vec<String> = self
            .images
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, path)| path)
            .collect();
        for path in mounted {
            crate::image::dismount(&path);
        }
    }
}

#[cfg(windows)]
fn native_show() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE,
    };
    let title: Vec<u16> = "UsbSentinel\0".encode_utf16().collect();
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}

pub fn show_window(ctx: &egui::Context) {
    #[cfg(windows)]
    native_show();
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    ctx.request_repaint();
}

struct Core {
    ctx: egui::Context,
    tx: Sender<Msg>,
    shared: Arc<Mutex<Shared>>,
    cancels: Arc<Mutex<Vec<Arc<AtomicBool>>>>,
    active: Arc<AtomicUsize>,
    history: History,
    detector: Detector,
    queue: VecDeque<String>,
    running: Option<(String, Arc<AtomicBool>)>,
    force: HashSet<String>,
    capacity_cancel: Option<Arc<AtomicBool>>,
    images: Arc<Mutex<HashMap<String, String>>>,
}

pub fn start(ctx: egui::Context, settings: Settings, history: History) -> (Engine, Sender<Msg>) {
    let (tx, rx) = channel::<Msg>();
    let shared = Arc::new(Mutex::new(Shared {
        entries: Vec::new(),
        current: None,
        status: tr!("status_waiting"),
        note: String::new(),
        busy: None,
        ejecting: None,
        settings,
        popups: Vec::new(),
        ui_request: None,
        update_offer: None,
    }));
    if shared
        .lock()
        .map(|s| s.settings.check_updates)
        .unwrap_or(true)
    {
        let update_tx = tx.clone();
        std::thread::spawn(move || {
            if let Some(info) = crate::selfupdate::newer_release() {
                let _ = update_tx.send(Msg::UpdateFound(info));
            }
        });
    }
    let cancels = Arc::new(Mutex::new(Vec::new()));
    let active = Arc::new(AtomicUsize::new(0));
    let images = Arc::new(Mutex::new(HashMap::new()));
    let det_tx = tx.clone();
    let detector = Detector::start(move |e| {
        let _ = det_tx.send(match e {
            DetEvent::Arrived { mount, manual } => Msg::Arrived { mount, manual },
            DetEvent::Removed(m) => Msg::Removed(m),
        });
    });
    let mut core = Core {
        ctx,
        tx: tx.clone(),
        shared: shared.clone(),
        cancels: cancels.clone(),
        active: active.clone(),
        history,
        detector,
        queue: VecDeque::new(),
        running: None,
        force: HashSet::new(),
        capacity_cancel: None,
        images: images.clone(),
    };
    std::thread::spawn(move || {
        while let Ok(m) = rx.recv() {
            core.handle(m);
            core.ctx.request_repaint();
        }
    });
    (
        Engine {
            tx: tx.clone(),
            shared,
            cancels,
            active,
            images,
        },
        tx,
    )
}

fn bare_drive(m: &str) -> bool {
    m.len() == 2 && m.as_bytes()[0].is_ascii_alphabetic() && m.as_bytes()[1] == b':'
}

impl Core {
    fn sh(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_status(&self, s: String) {
        self.sh().status = s;
    }

    fn handle(&mut self, m: Msg) {
        match m {
            Msg::Arrived { mount, manual } => self.request_audit(&mount, false, true, manual),
            Msg::Removed(mount) => self.on_removed(&mount),
            Msg::DetectAll => {
                self.set_status(tr!("status_detecting"));
                self.detector.scan_existing();
            }
            Msg::Request { mount, force } => self.request_audit(&mount, force, false, false),
            Msg::Rescan(mount) => self.rescan(&mount),
            Msg::SetReadOnly { mount, on } => {
                let disk = self
                    .sh()
                    .entry(&mount)
                    .and_then(|e| e.device.as_ref().and_then(|d| d.disk_number));
                let tx = self.tx.clone();
                std::thread::spawn(move || {
                    let r = crate::writeprotect::set_read_only(&mount, disk, on);
                    let _ = tx.send(Msg::ReadOnlyDone(mount, on, r));
                });
            }
            Msg::ReadOnlyDone(mount, on, result) => {
                let mut sh = self.sh();
                match result {
                    Ok(()) => {
                        if let Some(e) = sh.entry_mut(&mount) {
                            if let Some(d) = e.device.as_mut() {
                                d.read_only = on;
                            }
                            if let Some(r) = e.report.as_mut() {
                                r.device.read_only = on;
                            }
                        }
                        sh.popups.push(Popup {
                            title: tr!("ro_title"),
                            body: crate::i18n::fmt(
                                if on { "ro_on_done" } else { "ro_off_done" },
                                &[mount],
                            ),
                            warning: false,
                        });
                    }
                    Err(e) => sh.popups.push(Popup {
                        title: tr!("ro_title"),
                        body: e,
                        warning: true,
                    }),
                }
            }
            Msg::Remedy(action) => {
                let tx = self.tx.clone();
                std::thread::spawn(move || {
                    let _ = tx.send(Msg::RemedyDone(crate::remedy::apply(action)));
                });
            }
            Msg::RemedyDone(result) => {
                let mut sh = self.sh();
                match result {
                    Ok(outcome) => {
                        let changed = outcome.added.is_some() || outcome.removed.is_some();
                        if let Some(item) = outcome.added {
                            sh.settings.disabled.push(item);
                        }
                        if let Some(item) = &outcome.removed {
                            sh.settings.disabled.retain(|d| d != item);
                        }
                        if changed {
                            crate::settings::save(&sh.settings);
                        }
                        sh.popups.push(Popup {
                            title: tr!("remedy_title"),
                            body: outcome.message,
                            warning: false,
                        });
                    }
                    Err(e) => sh.popups.push(Popup {
                        title: tr!("remedy_title"),
                        body: e,
                        warning: true,
                    }),
                }
            }
            Msg::Defender(mount) => {
                let timeout = {
                    let mut sh = self.sh();
                    sh.note = tr!("remedy_defender_running");
                    sh.settings.defender_timeout * 60
                };
                let tx = self.tx.clone();
                std::thread::spawn(move || {
                    let found = crate::defender::defender_scan(&mount, timeout, &|| false);
                    let _ = tx.send(Msg::DefenderDone(mount, found));
                });
            }
            Msg::DefenderDone(mount, found) => {
                let body = if found.is_empty() {
                    tr!("remedy_defender_none")
                } else {
                    found
                        .iter()
                        .map(|f| f.message.render())
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                let mut sh = self.sh();
                sh.note.clear();
                if let Some(r) = sh.entry_mut(&mount).and_then(|e| e.report.as_mut()) {
                    r.scan
                        .findings
                        .retain(|f| f.category != Category::Antivirus);
                    r.scan.findings.extend(found);
                    evaluate_report(r);
                }
                sh.popups.push(Popup {
                    title: tr!("remedy_defender_title"),
                    body,
                    warning: false,
                });
            }
            Msg::ApplyPolicy { mode, autorun } => {
                let tx = self.tx.clone();
                std::thread::spawn(move || {
                    let result = if mode == crate::policy::current() {
                        Ok(())
                    } else {
                        crate::policy::apply(mode)
                    }
                    .and_then(|_| crate::remedy::apply(Remedy::Autorun(autorun)).map(|_| ()));
                    let _ = tx.send(Msg::PolicyDone(result));
                });
            }
            Msg::PolicyDone(result) => {
                let (body, warning) = match result {
                    Ok(()) => (tr!("policy_done"), false),
                    Err(e) => (e, true),
                };
                self.sh().popups.push(Popup {
                    title: tr!("policy_title"),
                    body,
                    warning,
                });
            }
            Msg::OpenImage(path) => {
                self.set_status(tr!("image_mounting"));
                let tx = self.tx.clone();
                std::thread::spawn(move || {
                    let result = crate::image::mount(&path);
                    let _ = tx.send(Msg::ImageMounted(path, result));
                });
            }
            Msg::ImageMounted(path, result) => match result {
                Ok(letter) => {
                    let mount = format!("{}:\\", letter);
                    self.images
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(mount.clone(), path);
                    self.request_audit(&mount, true, false, false);
                }
                Err(e) => {
                    self.set_status(tr!("status_waiting"));
                    self.sh().popups.push(Popup {
                        title: tr!("image_title"),
                        body: e,
                        warning: true,
                    });
                }
            },
            Msg::StartCapacity { mount, target } => self.start_capacity(mount, target),
            Msg::CancelAudit(mount) => {
                self.queue.retain(|m| m != &mount);
                if let Some((m, c)) = &self.running {
                    if m == &mount {
                        c.store(true, Ordering::Relaxed);
                    }
                }
            }
            Msg::CancelCapacity => {
                if let Some(c) = &self.capacity_cancel {
                    c.store(true, Ordering::Relaxed);
                }
            }
            Msg::ApplyCleanup { mount, actions } => {
                let log = apply_actions(&actions);
                self.sh().popups.push(crate::engine::Popup {
                    title: tr!("clean_done_title"),
                    body: format!("{}\n\n{}", log.join("\n"), tr!("clean_rerun")),
                    warning: false,
                });
                self.rescan(&mount);
            }
            Msg::UpdateFound(info) => {
                self.sh().update_offer = Some(info);
                self.ctx.request_repaint();
            }
            Msg::SelfUpdate(info) => {
                let tx = self.tx.clone();
                std::thread::spawn(move || {
                    let _ = tx.send(Msg::SelfUpdated(crate::selfupdate::download_and_replace(
                        &info,
                    )));
                });
            }
            Msg::SelfUpdated(Ok(())) => {
                let settings = self.sh().settings.clone();
                crate::settings::save(&settings);
                #[cfg(windows)]
                crate::selfupdate::restart();
                std::process::exit(0);
            }
            Msg::SelfUpdated(Err(e)) => self.sh().popups.push(Popup {
                title: tr!("update_failed"),
                body: e,
                warning: true,
            }),
            Msg::Reformat { mount, fs, label } => self.start_format(mount, fs, label),
            Msg::Eject(mount) => self.start_eject(mount),
            Msg::Show => show_window(&self.ctx),
            Msg::Ui(req) => {
                self.sh().ui_request = Some(req);
                show_window(&self.ctx);
            }
            Msg::Stage(mount, text) => {
                let mut sh = self.sh();
                if sh.current.as_deref() == Some(mount.as_str()) {
                    sh.note.clear();
                }
                if let Some(e) = sh.entry_mut(&mount) {
                    e.stage = text;
                }
            }
            Msg::Progress(mount, p) => {
                if let Some(e) = self.sh().entry_mut(&mount) {
                    e.progress = p;
                }
            }
            Msg::Device(mount, dev) => self.on_device(&mount, *dev),
            Msg::Siblings(mount, letters) => {
                for letter in letters {
                    if self.sh().entry(&letter).is_none() {
                        self.request_audit(&letter, false, false, false);
                    }
                }
                let mut sh = self.sh();
                if sh.entry(&mount).is_some() {
                    sh.current = Some(mount);
                }
            }
            Msg::Report(mount, report) => self.on_report(&mount, *report),
            Msg::Skipped(mount) => {
                let mut sh = self.sh();
                sh.entries.retain(|e| e.mount != mount);
                if sh.current.as_deref() == Some(mount.as_str()) {
                    sh.current = sh.entries.first().map(|e| e.mount.clone());
                }
            }
            Msg::Failed(mount, err) => {
                let mut sh = self.sh();
                if let Some(e) = sh.entry_mut(&mount) {
                    e.stage = tr!("stage_error", err);
                    e.phase = Phase::Failed(err);
                }
            }
            Msg::WorkerDone => {
                if let Some((m, _)) = self.running.take() {
                    if let Some(e) = self.sh().entry_mut(&m) {
                        if e.phase == Phase::Running {
                            e.phase = Phase::Failed(tr!("stage_cancelled"));
                            e.stage = tr!("stage_cancelled");
                        }
                    }
                }
                self.pump();
            }
            Msg::CapacityStage(mount, p, text) => {
                let mut sh = self.sh();
                sh.note = text;
                if let Some(Busy::Capacity { mount: m, progress }) = &mut sh.busy {
                    if *m == mount {
                        *progress = p;
                    }
                }
            }
            Msg::CapacityDone(mount, res) => self.on_capacity_done(&mount, *res),
            Msg::FormatDone(mount, ok, text) => self.on_format_done(&mount, ok, text),
            Msg::EjectDone(mount, ok, text) => {
                let mut sh = self.sh();
                sh.ejecting = None;
                sh.note = text.clone();
                drop(sh);
                if ok {
                    toast(&tr!("toast_eject_title"), &text);
                } else {
                    self.sh().popups.push(Popup {
                        title: tr!("eject_title"),
                        body: text,
                        warning: true,
                    });
                }
                let _ = mount;
            }
        }
    }

    fn options(&self) -> AuditOptions {
        let st = self.sh().settings.clone();
        AuditOptions {
            bench_mb: st.bench_mb,
            run_bench: true,
            scan_mode: ScanMode::from_id(&st.scan_mode),
            signatures: st.signatures,
            defender: st.defender_scan,
            defender_timeout_s: st.defender_timeout * 60,
            virustotal: st.virustotal,
            vt_key: st.vt_key.trim().to_string(),
        }
    }

    fn request_audit(&mut self, mount: &str, force: bool, from_detector: bool, start_now: bool) {
        let mut mount = mount.to_string();
        if bare_drive(&mount) {
            mount.push('\\');
        }
        if is_system_volume(&mount) && !is_folder(&mount) {
            self.set_status(tr!("status_system_excluded", mount));
            return;
        }
        if !Path::new(&mount).is_dir() {
            return;
        }
        if force {
            self.force.insert(mount.clone());
        }
        if self.sh().entry(&mount).is_some() {
            if force || !from_detector {
                self.sh().current = Some(mount.clone());
            }
            let running = self
                .running
                .as_ref()
                .map(|(m, _)| m == &mount)
                .unwrap_or(false);
            if force && !self.queue.contains(&mount) && !running {
                self.rescan(&mount);
            }
            return;
        }
        let auto = self.sh().settings.auto_audit;
        let wait = from_detector && !force && !start_now && !auto;
        if wait && !is_removable(&mount) {
            return;
        }
        {
            let mut sh = self.sh();
            sh.entries.push(Entry {
                mount: mount.clone(),
                phase: if wait { Phase::Waiting } else { Phase::Queued },
                stage: String::new(),
                progress: 0,
                device: None,
                report: None,
                key: String::new(),
                is_new: false,
                recent: Vec::new(),
            });
            sh.current = Some(mount.clone());
            sh.status = tr!("status_detected", mount);
        }
        if wait {
            toast(&tr!("toast_detected"), &tr!("toast_detected_body", mount));
        } else {
            self.queue.push_back(mount);
            self.pump();
        }
    }

    fn rescan(&mut self, mount: &str) {
        if self.queue.contains(&mount.to_string()) {
            return;
        }
        {
            let mut sh = self.sh();
            let Some(e) = sh.entry_mut(mount) else {
                return;
            };
            e.phase = Phase::Queued;
            e.report = None;
            e.progress = 0;
            e.stage.clear();
        }
        self.queue.push_back(mount.to_string());
        self.pump();
    }

    fn busy_special(&self) -> bool {
        self.sh().busy.is_some()
    }

    fn pump(&mut self) {
        if self.running.is_some() || self.busy_special() {
            return;
        }
        while let Some(mount) = self.queue.pop_front() {
            if self.sh().entry(&mount).is_none() {
                continue;
            }
            let cancel = Arc::new(AtomicBool::new(false));
            self.cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(cancel.clone());
            self.running = Some((mount.clone(), cancel.clone()));
            {
                let mut sh = self.sh();
                if let Some(e) = sh.entry_mut(&mount) {
                    e.phase = Phase::Running;
                    e.progress = 0;
                    e.report = None;
                }
            }
            let (tx, opts, force, active) = (
                self.tx.clone(),
                self.options(),
                self.force.contains(&mount),
                self.active.clone(),
            );
            let image = self
                .images
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&mount)
                .cloned();
            active.fetch_add(1, Ordering::Relaxed);
            std::thread::spawn(move || {
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    audit_worker(&mount, force, image.as_deref(), &opts, &cancel, &tx)
                }));
                if outcome.is_err() {
                    let _ = tx.send(Msg::Failed(mount.clone(), tr!("worker_crashed")));
                }
                active.fetch_sub(1, Ordering::Relaxed);
                let _ = tx.send(Msg::WorkerDone);
            });
            break;
        }
    }

    fn on_removed(&mut self, mount: &str) {
        let image = self
            .images
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(mount);
        if let Some(path) = image {
            std::thread::spawn(move || crate::image::dismount(&path));
        }
        if let Some((m, c)) = &self.running {
            if m == mount {
                c.store(true, Ordering::Relaxed);
            }
        }
        self.queue.retain(|m| m != mount);
        let mut sh = self.sh();
        sh.entries.retain(|e| e.mount != mount);
        if sh.current.as_deref() == Some(mount) {
            sh.current = sh.entries.first().map(|e| e.mount.clone());
        }
        if sh.entries.is_empty() {
            sh.current = None;
            sh.status = tr!("status_waiting");
        }
    }

    fn on_device(&mut self, mount: &str, dev: DeviceInfo) {
        let is_new = !dev.kind.is_virtual_source() && self.history.register(&dev);
        let notifications = self.sh().settings.notifications;
        if is_new && notifications {
            let name = if !dev.model.is_empty() {
                dev.model.clone()
            } else if !dev.label.is_empty() {
                dev.label.clone()
            } else {
                mount.to_string()
            };
            let extra = if dev.hid_interfaces.is_empty() {
                String::new()
            } else {
                tr!("toast_new_hid")
            };
            toast(
                &tr!("toast_new_device"),
                &tr!("toast_new_device_body", name, extra),
            );
        }
        let mut sh = self.sh();
        if let Some(e) = sh.entry_mut(mount) {
            e.is_new = is_new;
            e.device = Some(dev);
        }
    }

    fn on_report(&mut self, mount: &str, mut report: AuditReport) {
        let key = audit_key(&report.device);
        let prev = self.history.previous(&key);
        if let Some(p) = &prev {
            let alerts = health_alerts(&report, p);
            if !alerts.is_empty() {
                report.scan.findings.extend(alerts);
                evaluate_report(&mut report);
            }
        }
        report.comparison = prev.as_ref().map(|p| self.history.compare(&report, p));
        self.history.add(&report, &key);
        let recent = self.history.recent(&key, 10);
        self.notify_result(&report);
        let mut sh = self.sh();
        sh.status = tr!("status_audit_done", mount);
        if let Some(e) = sh.entry_mut(mount) {
            e.key = key;
            e.recent = recent;
            e.progress = 100;
            e.stage = tr!("stage_done");
            e.phase = Phase::Done;
            e.report = Some(report);
        }
    }

    fn notify_result(&self, r: &AuditReport) {
        let worse = r
            .comparison
            .as_ref()
            .map(|c| c.score_delta < -10 || !c.new_findings.is_empty())
            .unwrap_or(false);
        let problem = r.level != Level::Green || worse;
        if r.level == Level::Red {
            show_window(&self.ctx);
        }
        let (notifications, mode) = {
            let sh = self.sh();
            (sh.settings.notifications, sh.settings.notify_mode.clone())
        };
        if !notifications || (!problem && mode == "problems") {
            return;
        }
        let d = &r.device;
        let mut body = tr!(
            "toast_result",
            r.level.label(),
            r.score,
            format!("{:.0}", r.bench.read_mbps),
            format!("{:.0}", r.bench.write_mbps)
        );
        if problem {
            body.push('\n');
            body.push_str(r.summary.split(" — ").next().unwrap_or(""));
        }
        let name = if d.label.is_empty() {
            d.mount.clone()
        } else {
            d.label.clone()
        };
        toast(&format!("{} ({})", name, d.mount), &body);
    }

    fn start_capacity(&mut self, mount: String, target: u64) {
        if self.sh().busy.is_some()
            || self
                .sh()
                .entry(&mount)
                .and_then(|e| e.report.as_ref())
                .is_none()
        {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(cancel.clone());
        self.capacity_cancel = Some(cancel.clone());
        {
            let mut sh = self.sh();
            sh.busy = Some(Busy::Capacity {
                mount: mount.clone(),
                progress: 0,
            });
            sh.note = tr!("cap_running");
        }
        let (tx, active) = (self.tx.clone(), self.active.clone());
        active.fetch_add(1, Ordering::Relaxed);
        std::thread::spawn(move || {
            let res = catch_unwind(AssertUnwindSafe(|| {
                run_capacity_test(
                    &mount,
                    target,
                    &|p, s| {
                        let _ = tx.send(Msg::CapacityStage(
                            mount.clone(),
                            (p * 100.0) as i32,
                            s.to_string(),
                        ));
                    },
                    &|| cancel.load(Ordering::Relaxed),
                )
            }))
            .unwrap_or_else(|_| {
                let t = msg!("raw", tr!("worker_crashed"));
                CapacityResult {
                    error: Some(t.clone()),
                    verdict: Some(t),
                    ..Default::default()
                }
            });
            active.fetch_sub(1, Ordering::Relaxed);
            let _ = tx.send(Msg::CapacityDone(mount, Box::new(res)));
        });
    }

    fn on_capacity_done(&mut self, mount: &str, res: CapacityResult) {
        self.capacity_cancel = None;
        let verdict = res.verdict.as_ref().map(|t| t.render()).unwrap_or_default();
        let mut alert = None;
        {
            let mut sh = self.sh();
            sh.busy = None;
            sh.note = if verdict.is_empty() {
                tr!("cap_finished")
            } else {
                verdict.clone()
            };
            if let Some(r) = sh.entry_mut(mount).and_then(|e| e.report.as_mut()) {
                if !res.cancelled {
                    r.scan
                        .findings
                        .retain(|f| f.category != Category::CapacityTest);
                    let sev = if res.bad_blocks > 0 {
                        Severity::Critical
                    } else if res.error.is_some() {
                        Severity::Warning
                    } else {
                        Severity::Info
                    };
                    if let Some(v) = &res.verdict {
                        r.scan.findings.push(Finding::new(
                            sev,
                            Category::CapacityTest,
                            "/",
                            v.clone(),
                        ));
                    }
                    alert = Some(res.bad_blocks > 0);
                    r.capacity = Some(res);
                    evaluate_report(r);
                }
            }
        }
        match alert {
            Some(true) => {
                show_window(&self.ctx);
                toast(&tr!("toast_capacity_bad"), &verdict);
            }
            Some(false) => toast(&tr!("toast_capacity_done"), &verdict),
            None => {}
        }
        self.pump();
    }

    fn start_format(&mut self, mount: String, fs: String, label: String) {
        let info = self
            .sh()
            .entry(&mount)
            .and_then(|e| e.report.as_ref().map(|r| (r.device.is_usb, r.device.total)));
        let Some((is_usb, total)) = info else {
            return;
        };
        if self.sh().busy.is_some() {
            return;
        }
        {
            let mut sh = self.sh();
            sh.busy = Some(Busy::Format);
            sh.note = tr!("fmt_running");
        }
        let (tx, active) = (self.tx.clone(), self.active.clone());
        active.fetch_add(1, Ordering::Relaxed);
        std::thread::spawn(move || {
            let (ok, text) = catch_unwind(AssertUnwindSafe(|| {
                reformat_volume(&mount, &fs, &label, is_usb, total)
            }))
            .unwrap_or((false, tr!("worker_crashed")));
            active.fetch_sub(1, Ordering::Relaxed);
            let _ = tx.send(Msg::FormatDone(mount, ok, text));
        });
    }

    fn on_format_done(&mut self, mount: &str, ok: bool, text: String) {
        {
            let mut sh = self.sh();
            sh.busy = None;
            sh.note = text.clone();
            sh.popups.push(Popup {
                title: if ok {
                    tr!("fmt_done_title")
                } else {
                    tr!("fmt_title")
                },
                body: if ok {
                    format!("{}\n\n{}", text, tr!("clean_rerun"))
                } else {
                    text
                },
                warning: !ok,
            });
        }
        if ok {
            self.request_audit(mount, true, false, false);
        }
        self.pump();
    }

    fn start_eject(&mut self, mount: String) {
        let instance = {
            let mut sh = self.sh();
            if sh.ejecting.is_some() {
                return;
            }
            sh.ejecting = Some(mount.clone());
            sh.note = tr!("eject_running");
            sh.entry(&mount)
                .and_then(|e| e.report.as_ref().map(|r| r.device.usb_instance.clone()))
                .unwrap_or_default()
        };
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let (ok, text) = catch_unwind(AssertUnwindSafe(|| eject_volume(&mount, &instance)))
                .unwrap_or_else(|_| (false, tr!("worker_crashed")));
            let _ = tx.send(Msg::EjectDone(mount, ok, text));
        });
    }
}

fn audit_worker(
    mount: &str,
    force: bool,
    image: Option<&str>,
    opts: &AuditOptions,
    cancel: &Arc<AtomicBool>,
    tx: &Sender<Msg>,
) {
    let cancelled = || cancel.load(Ordering::Relaxed);
    let send = |m: Msg| {
        let _ = tx.send(m);
    };
    if is_system_volume(mount) && !is_folder(mount) {
        send(Msg::Skipped(mount.to_string()));
        return;
    }
    send(Msg::Stage(mount.to_string(), tr!("stage_identify")));
    let mut dev = query_device(mount);
    if let Some(path) = image {
        dev.kind = crate::models::DeviceKind::Image;
        dev.label = Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
    }
    if !dev.is_usb && !force {
        send(Msg::Skipped(mount.to_string()));
        return;
    }
    send(Msg::Device(mount.to_string(), Box::new(dev.clone())));
    if dev.is_usb && !dev.sibling_letters.is_empty() {
        send(Msg::Siblings(
            mount.to_string(),
            dev.sibling_letters.clone(),
        ));
    }
    let limits = opts.scan_mode.limits();
    let report = audit_device(
        dev,
        opts,
        &limits,
        &|s| send(Msg::Stage(mount.to_string(), s.to_string())),
        &|p| send(Msg::Progress(mount.to_string(), p)),
        &cancelled,
    );
    if let Some(r) = report {
        send(Msg::Report(mount.to_string(), Box::new(r)));
    }
}
