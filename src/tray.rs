use crate::engine::{self, Engine, Msg, UiRequest};
use crate::theme;
use crate::tr;
use eframe::egui;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

pub struct Tray {
    _icon: TrayIcon,
    auto: CheckMenuItem,
}

fn icon() -> Option<Icon> {
    let (px, w, h) = theme::tray_icon();
    Icon::from_rgba(px, w, h).ok()
}

impl Tray {
    pub fn new(engine: &Engine, ctx: &egui::Context) -> Option<Tray> {
        let menu = Menu::new();
        let open = MenuItem::new(tr!("tray_open"), true, None);
        let pick = MenuItem::new(tr!("tray_pick"), true, None);
        let detect = MenuItem::new(tr!("tray_detect"), true, None);
        let auto = CheckMenuItem::new(
            tr!("tray_auto"),
            true,
            engine.lock().settings.auto_audit,
            None,
        );
        let journal = MenuItem::new(tr!("tray_journal"), true, None);
        let settings = MenuItem::new(tr!("tray_settings"), true, None);
        let quit = MenuItem::new(tr!("tray_quit"), true, None);
        menu.append_items(&[
            &open,
            &pick,
            &detect,
            &auto,
            &journal,
            &settings,
            &PredefinedMenuItem::separator(),
            &quit,
        ])
        .ok()?;
        let ids = (
            open.id().clone(),
            pick.id().clone(),
            detect.id().clone(),
            auto.id().clone(),
            journal.id().clone(),
            settings.id().clone(),
            quit.id().clone(),
        );
        let mut builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip("UsbSentinel");
        if let Some(i) = icon() {
            builder = builder.with_icon(i);
        }
        let icon = builder.build().ok()?;
        let (e1, c1) = (engine.clone(), ctx.clone());
        MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
            if ev.id == ids.0 {
                engine::show_window(&c1);
            } else if ev.id == ids.1 {
                e1.send(Msg::Ui(UiRequest::Pick));
            } else if ev.id == ids.2 {
                e1.send(Msg::DetectAll);
            } else if ev.id == ids.3 {
                let mut sh = e1.lock();
                sh.settings.auto_audit = !sh.settings.auto_audit;
                crate::settings::save(&sh.settings);
            } else if ev.id == ids.4 {
                e1.send(Msg::Ui(UiRequest::Journal));
            } else if ev.id == ids.5 {
                e1.send(Msg::Ui(UiRequest::Settings));
            } else if ev.id == ids.6 {
                e1.shutdown();
                let st = e1.lock().settings.clone();
                crate::settings::save(&st);
                std::process::exit(0);
            }
        }));
        let (e2, c2) = (engine.clone(), ctx.clone());
        TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = ev
            {
                e2.send(Msg::Show);
                c2.request_repaint();
            }
        }));
        Some(Tray { _icon: icon, auto })
    }

    pub fn set_auto(&self, on: bool) {
        self.auto.set_checked(on);
    }
}
