use crate::models::Level;
use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, Rounding, Stroke};
use std::sync::atomic::{AtomicBool, Ordering};

static LIGHT: AtomicBool = AtomicBool::new(false);

pub fn set_light(light: bool) {
    LIGHT.store(light, Ordering::Relaxed);
}

pub fn is_light() -> bool {
    LIGHT.load(Ordering::Relaxed)
}

fn pick(dark: Color32, light: Color32) -> Color32 {
    if is_light() {
        light
    } else {
        dark
    }
}

pub fn bg() -> Color32 {
    pick(
        Color32::from_rgb(0x0B, 0x0E, 0x14),
        Color32::from_rgb(0xF4, 0xF6, 0xF8),
    )
}

pub fn panel() -> Color32 {
    pick(
        Color32::from_rgb(0x12, 0x17, 0x22),
        Color32::from_rgb(0xFF, 0xFF, 0xFF),
    )
}

pub fn hover() -> Color32 {
    pick(
        Color32::from_rgb(0x1A, 0x22, 0x30),
        Color32::from_rgb(0xE6, 0xF4, 0xF8),
    )
}

pub fn border() -> Color32 {
    pick(
        Color32::from_rgb(0x1F, 0x27, 0x33),
        Color32::from_rgb(0xD5, 0xDC, 0xE4),
    )
}

pub fn text() -> Color32 {
    pick(
        Color32::from_rgb(0xE6, 0xED, 0xF3),
        Color32::from_rgb(0x1C, 0x25, 0x30),
    )
}

pub fn muted() -> Color32 {
    pick(
        Color32::from_rgb(0x8B, 0x98, 0xA9),
        Color32::from_rgb(0x5D, 0x6B, 0x7A),
    )
}

pub fn accent() -> Color32 {
    pick(
        Color32::from_rgb(0x22, 0xD3, 0xEE),
        Color32::from_rgb(0x08, 0x91, 0xB2),
    )
}

pub fn green() -> Color32 {
    pick(
        Color32::from_rgb(0x22, 0xC5, 0x5E),
        Color32::from_rgb(0x16, 0xA3, 0x4A),
    )
}

pub fn orange() -> Color32 {
    pick(
        Color32::from_rgb(0xF5, 0x9E, 0x0B),
        Color32::from_rgb(0xC2, 0x6A, 0x00),
    )
}

pub fn red() -> Color32 {
    pick(
        Color32::from_rgb(0xEF, 0x44, 0x44),
        Color32::from_rgb(0xD0, 0x2D, 0x2D),
    )
}

pub fn level_color(l: Level) -> Color32 {
    match l {
        Level::Green => green(),
        Level::Orange => orange(),
        Level::Red => red(),
    }
}

pub fn resolve(setting: &str, ctx: &egui::Context) -> bool {
    match setting {
        "light" => true,
        "system" => ctx.system_theme() == Some(egui::Theme::Light),
        _ => false,
    }
}

pub fn load_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    for (name, file) in [("segoe", "segoeui.ttf"), ("segoe-symbol", "seguisym.ttf")] {
        if let Ok(bytes) = std::fs::read(format!("C:\\Windows\\Fonts\\{}", file)) {
            fonts
                .font_data
                .insert(name.into(), FontData::from_owned(bytes));
            for family in [FontFamily::Proportional, FontFamily::Monospace] {
                fonts.families.entry(family).or_default().push(name.into());
            }
        }
    }
    if fonts.font_data.contains_key("segoe") {
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .retain(|n| n != "segoe");
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe".into());
    }
    ctx.set_fonts(fonts);
}

pub fn apply(ctx: &egui::Context) {
    let mut v = if is_light() {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    v.panel_fill = bg();
    v.window_fill = panel();
    v.extreme_bg_color = if is_light() { panel() } else { bg() };
    v.faint_bg_color = panel();
    v.override_text_color = Some(text());
    v.window_stroke = Stroke::new(1.0_f32, border());
    let a = accent();
    v.selection.bg_fill = Color32::from_rgba_unmultiplied(a.r(), a.g(), a.b(), 70);
    v.selection.stroke = Stroke::new(1.0_f32, a);
    v.hyperlink_color = a;
    let r = Rounding::same(6.0);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.rounding = r;
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, border());
    v.widgets.inactive.bg_fill = panel();
    v.widgets.inactive.weak_bg_fill = panel();
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, border());
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, a);
    v.widgets.hovered.weak_bg_fill = hover();
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, a);
    ctx.set_visuals(v);
    ctx.style_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = egui::vec2(12.0, 6.0);
    });
}

pub fn tray_icon() -> (Vec<u8>, u32, u32) {
    let n = 32u32;
    let img = image::imageops::resize(
        &crate::assets::logo_rgba(),
        n,
        n,
        image::imageops::FilterType::Lanczos3,
    );
    (img.into_raw(), n, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_setting_picks_the_palette() {
        let ctx = egui::Context::default();
        assert!(resolve("light", &ctx));
        assert!(!resolve("dark", &ctx));
        assert!(!resolve("anything else", &ctx));
        set_light(false);
        let dark = bg();
        set_light(true);
        assert_ne!(dark, bg());
        set_light(false);
    }
}
