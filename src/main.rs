#![cfg_attr(not(windows), allow(dead_code))]
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod actions;
mod app;
mod assets;
mod autostart;
mod benchmark;
mod capacity;
mod cleanup;
mod cli;
mod console;
mod defender;
mod detector;
mod device_info;
mod dialogs;
mod elevated;
mod engine;
mod history;
mod i18n;
mod image;
mod instance;
mod models;
mod notify;
mod pdf;
mod pipeline;
mod policy;
mod ps;
mod rawio;
mod reformat;
mod remedy;
mod remedy_ui;
mod report;
mod rules;
mod scanner;
mod scoring;
mod seal;
mod selfupdate;
mod settings;
mod signatures;
mod smart;
mod streams;
mod theme;
#[cfg(windows)]
mod tray;
mod usb_speed;
mod util;
mod view;
mod virustotal;
mod volumes;
mod writeprotect;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if cli::wanted(&args) {
        std::process::exit(cli::run(&args));
    }
    let background = args.iter().any(|a| a == "--background");
    let target = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map(|a| a.trim_end_matches(['\\', '/']).to_string());
    selfupdate::cleanup_old();
    let st = settings::load();
    i18n::set(&st.lang);
    let listener = match instance::acquire(target.as_deref()) {
        Ok(l) => l,
        Err(()) => return Ok(()),
    };
    let [x, y, w, h] = st.window.unwrap_or([f32::NAN, f32::NAN, 1100.0, 720.0]);
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("UsbSentinel")
        .with_inner_size([w.max(900.0), h.max(600.0)])
        .with_min_inner_size([900.0, 600.0])
        .with_icon(assets::window_icon())
        .with_visible(!background)
        .with_drag_and_drop(true);
    if x.is_finite() && y.is_finite() {
        viewport = viewport.with_position([x, y]);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "UsbSentinel",
        options,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, target, listener, background)))),
    )
}
