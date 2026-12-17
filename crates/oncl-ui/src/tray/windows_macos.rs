//! The tray on Windows and macOS: `tray-icon`, its menu in `muda`. Both report on the main
//! thread from inside the event loop's message dispatch; commands still go through
//! [`deliver`] so that `on_command` never runs inside a window procedure.

#[cfg(windows)]
use super::balloon::Balloons;
#[cfg(target_os = "macos")]
use super::notification_center::NotificationCenter;
use super::{
    IconKind, MenuRow, Notification, PRODUCT, TrayCommand, TrayError, TrayModel, TrayState, deliver,
};
use oncl_flows::Locale;
use std::cell::RefCell;
use std::rc::Rc;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

/// The tray of [`start_tray`](super::start_tray).
pub(super) struct Tray {
    shared: Rc<RefCell<Shared>>,
}

struct Shared {
    model: TrayModel,
    /// `None` until the icon exists (on macOS: once the event loop runs).
    icon: Option<TrayIcon>,
    /// The icon's balloons.
    #[cfg(windows)]
    balloons: Option<Balloons>,
    /// The Notification Center, or why there is none (made with the icon).
    #[cfg(target_os = "macos")]
    notifications: Result<NotificationCenter, TrayError>,
}

impl Tray {
    pub(super) fn start(model: TrayModel) -> Result<Tray, TrayError> {
        MenuEvent::set_event_handler(Some(|event: MenuEvent| {
            match TrayCommand::from_id(event.id.as_ref()) {
                Some(command) => deliver(command),
                None => tracing::warn!(id = ?event.id, "unknown tray menu item"),
            }
        }));
        // Clicks on the icon itself are not used (a click opens the menu); without a handler
        // they would pile up in the library's channel.
        TrayIconEvent::set_event_handler(Some(|_: TrayIconEvent| {}));
        let shared = Rc::new(RefCell::new(Shared {
            model,
            icon: None,
            #[cfg(windows)]
            balloons: None,
            #[cfg(target_os = "macos")]
            notifications: Err(TrayError("the event loop has not started".to_owned())),
        }));
        #[cfg(windows)]
        {
            // The icon's hidden window gets its messages from the event loop that the main
            // thread runs next.
            let icon = build(&shared.borrow().model)?;
            let mut shared = shared.borrow_mut();
            shared.balloons = Some(Balloons::new(icon.window_handle()));
            shared.icon = Some(icon);
        }
        #[cfg(target_os = "macos")]
        {
            // AppKit wants the status item made while the application runs: on the event
            // loop's first turn. A failure there is told to `TrayHandle::when_unavailable`.
            let weak = Rc::downgrade(&shared);
            slint::Timer::single_shot(std::time::Duration::ZERO, move || {
                let Some(shared) = weak.upgrade() else {
                    return;
                };
                // Like the status item, once the application runs.
                shared.borrow_mut().notifications = NotificationCenter::new();
                if let Err(e) = &shared.borrow().notifications {
                    tracing::warn!(error = %e, "notifications are only logged");
                }
                let built = build(&shared.borrow().model);
                match built {
                    Ok(icon) => shared.borrow_mut().icon = Some(icon),
                    Err(e) => super::unavailable(e),
                }
            });
        }
        Ok(Tray { shared })
    }

    /// Shows `notification` next to the icon.
    #[cfg(windows)]
    pub(super) fn notify(&self, notification: Notification) -> Result<(), TrayError> {
        match &self.shared.borrow().balloons {
            Some(balloons) => balloons.show(notification),
            None => Err(TrayError("there is no tray icon".to_owned())),
        }
    }

    /// Shows `notification` through the Notification Center.
    #[cfg(target_os = "macos")]
    pub(super) fn notify(&self, notification: Notification) -> Result<(), TrayError> {
        match &self.shared.borrow().notifications {
            Ok(center) => center.show(notification),
            Err(e) => Err(TrayError(e.0.clone())),
        }
    }

    pub(super) fn set_state(&self, state: TrayState) {
        let mut shared = self.shared.borrow_mut();
        let menu_before = shared.model.menu();
        if !shared.model.set_state(state) {
            return;
        }
        let Shared { model, icon, .. } = &*shared;
        let Some(tray) = icon else {
            return;
        };
        let updated = icon_of(model.icon())
            .and_then(|icon| tray.set_icon(Some(icon)).map_err(tray_error))
            .and_then(|()| tray.set_tooltip(Some(model.tooltip())).map_err(tray_error));
        if let Err(e) = updated {
            tracing::warn!(error = %e, "cannot update the tray icon");
        }
        // «Остановить оригинал…» comes and goes with the state.
        if model.menu() != menu_before {
            match menu(model) {
                Ok(menu) => tray.set_menu(Some(Box::new(menu))),
                Err(e) => tracing::warn!(error = %e, "cannot update the tray menu"),
            }
        }
    }

    pub(super) fn set_locale(&self, locale: Locale) {
        let mut shared = self.shared.borrow_mut();
        if !shared.model.set_locale(locale) {
            return;
        }
        let Shared { model, icon, .. } = &*shared;
        let Some(tray) = icon else {
            return;
        };
        match menu(model) {
            Ok(menu) => tray.set_menu(Some(Box::new(menu))),
            Err(e) => tracing::warn!(error = %e, "cannot update the tray menu"),
        }
    }
}

/// The menu of `model`.
fn menu(model: &TrayModel) -> Result<Menu, TrayError> {
    let menu = Menu::new();
    for row in model.menu() {
        match row {
            MenuRow::Item(command, label) => {
                menu.append(&MenuItem::with_id(command.id(), label, true, None))
            }
            MenuRow::Separator => menu.append(&PredefinedMenuItem::separator()),
        }
        .map_err(|e| TrayError(format!("tray menu: {e}")))?;
    }
    Ok(menu)
}

/// The tray icon of `model`, with its menu.
fn build(model: &TrayModel) -> Result<TrayIcon, TrayError> {
    TrayIconBuilder::new()
        .with_id(PRODUCT)
        .with_menu(Box::new(menu(model)?))
        .with_tooltip(model.tooltip())
        .with_icon(icon_of(model.icon())?)
        .build()
        .map_err(tray_error)
}

fn icon_of(kind: IconKind) -> Result<Icon, TrayError> {
    let rgba = kind.rgba()?;
    Icon::from_rgba(rgba.pixels, rgba.width, rgba.height)
        .map_err(|e| TrayError(format!("tray icon {kind:?}: {e}")))
}

fn tray_error(e: tray_icon::Error) -> TrayError {
    TrayError(format!("tray icon: {e}"))
}
