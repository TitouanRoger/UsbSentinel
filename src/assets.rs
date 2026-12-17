pub fn logo_rgba() -> image::RgbaImage {
    image::load_from_memory(include_bytes!("../assets/logo.png"))
        .map(|i| i.to_rgba8())
        .unwrap_or_else(|_| image::RgbaImage::new(1, 1))
}

pub fn window_icon() -> eframe::egui::IconData {
    let i = logo_rgba();
    eframe::egui::IconData {
        width: i.width(),
        height: i.height(),
        rgba: i.into_raw(),
    }
}
