//! Notifications on macOS through the Notification Center (`UNUserNotificationCenter`), as any
//! app sends them: with the app's name and icon, in the notification list, under the app's
//! entry in System Settings > Notifications, and clickable.
//!
//! The Notification Center serves bundled apps only (it needs the bundle identifier): a
//! program started outside `OpenNCALayer.app` (`cargo run`) is told so by
//! [`NotificationCenter::new`] and only logs its notifications.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use block2::{DynBlock, RcBlock};
use objc2::rc::Retained;
use objc2::runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{AllocAnyThread, define_class, msg_send};
use objc2_foundation::{NSBundle, NSError, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotification,
    UNNotificationDefaultActionIdentifier, UNNotificationPresentationOptions,
    UNNotificationRequest, UNNotificationResponse, UNUserNotificationCenter,
    UNUserNotificationCenterDelegate,
};

use super::{ActionTarget, Notification, TrayError, deliver_click};

/// The prefix of the request identifiers: a click on an older notification of an earlier run
/// (still in the list) is told apart from this run's.
const ID_PREFIX: &str = "oncl-";
/// `UNErrorCodeNotificationsNotAllowed` (domain `UNErrorDomain`).
const NOT_ALLOWED: isize = 1;
/// How many clickable notifications are remembered; older ones are clicked in vain.
const REMEMBERED: usize = 16;

/// What clicking this run's notifications does, by request identifier, newest last. The
/// Notification Center reports clicks on a queue of its own.
static CLICKS: Mutex<VecDeque<(String, ActionTarget)>> = Mutex::new(VecDeque::new());
/// The number of the next notification.
static NEXT: AtomicU64 = AtomicU64::new(1);

/// The Notification Center of this app, with OpenNCALayer's delegate set.
pub(super) struct NotificationCenter {
    center: Retained<UNUserNotificationCenter>,
    /// The center holds its delegate weakly: this keeps it alive.
    _delegate: Retained<Delegate>,
}

impl NotificationCenter {
    /// The center, its delegate set, and the user asked (once per installation) whether
    /// OpenNCALayer may show notifications.
    ///
    /// # Errors
    ///
    /// The program does not run from an app bundle.
    pub(super) fn new() -> Result<NotificationCenter, TrayError> {
        if NSBundle::mainBundle().bundleIdentifier().is_none() {
            return Err(TrayError(
                "not an app bundle: the Notification Center serves OpenNCALayer.app only"
                    .to_owned(),
            ));
        }
        let center = UNUserNotificationCenter::currentNotificationCenter();
        let delegate = Delegate::new();
        center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        let answered = RcBlock::new(|granted: Bool, error: *mut NSError| {
            // SAFETY: the center passes a valid error or null.
            match unsafe { error.as_ref() } {
                // UNErrorCodeNotificationsNotAllowed: the user said no (or dismissed the
                // question); the notifications are dropped until System Settings allows them.
                Some(e) if e.code() == NOT_ALLOWED => tracing::info!(
                    "notifications are turned off for OpenNCALayer in System Settings"
                ),
                Some(e) => tracing::warn!(
                    error = %e.localizedDescription(),
                    "cannot ask for permission to show notifications"
                ),
                None if !granted.as_bool() => {
                    tracing::info!("notifications are turned off for OpenNCALayer")
                }
                None => {}
            }
        });
        center.requestAuthorizationWithOptions_completionHandler(
            UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound,
            &answered,
        );
        Ok(NotificationCenter {
            center,
            _delegate: delegate,
        })
    }

    /// Hands `notification` to the Notification Center. A click on it carries out its action;
    /// the action's label is the last line of the text (a notification of an app without a
    /// category has no buttons).
    pub(super) fn show(&self, notification: Notification) -> Result<(), TrayError> {
        let id = format!("{ID_PREFIX}{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let content = UNMutableNotificationContent::new();
        content.setTitle(&NSString::from_str(&notification.title));
        content.setBody(&NSString::from_str(&body(&notification)));
        let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
            &NSString::from_str(&id),
            &content,
            None,
        );
        if let Some(action) = notification.action {
            remember(id, action.target);
        }
        let added = RcBlock::new(|error: *mut NSError| {
            // SAFETY: the center passes a valid error or null.
            if let Some(e) = unsafe { error.as_ref() } {
                tracing::warn!(
                    error = %e.localizedDescription(),
                    "the Notification Center did not take the notification"
                );
            }
        });
        self.center
            .addNotificationRequest_withCompletionHandler(&request, Some(&added));
        Ok(())
    }
}

/// The text of `notification`: its body, and the action's label on a line of its own.
fn body(notification: &Notification) -> String {
    match &notification.action {
        Some(action) => format!("{}\n{}", notification.body, action.label),
        None => notification.body.clone(),
    }
}

/// Remembers that clicking notification `id` leads to `target`; forgets the oldest beyond
/// [`REMEMBERED`].
fn remember(id: String, target: ActionTarget) {
    let mut clicks = CLICKS.lock().unwrap_or_else(|e| e.into_inner());
    clicks.push_back((id, target));
    while clicks.len() > REMEMBERED {
        clicks.pop_front();
    }
}

/// What clicking notification `id` leads to, once: a second click (from the list) does
/// nothing.
fn clicked(id: &str) -> Option<ActionTarget> {
    let mut clicks = CLICKS.lock().unwrap_or_else(|e| e.into_inner());
    let at = clicks.iter().position(|(known, _)| known == id)?;
    clicks.remove(at).map(|(_, target)| target)
}

define_class!(
    /// Shows OpenNCALayer's notifications while one of its windows is in front too, and
    /// carries out a clicked one's action.
    #[unsafe(super(NSObject))]
    #[name = "OpenNCALayerNotificationDelegate"]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl UNUserNotificationCenterDelegate for Delegate {
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn will_present(
            &self,
            _center: &UNUserNotificationCenter,
            _notification: &UNNotification,
            completion_handler: &DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
        ) {
            completion_handler
                .call((UNNotificationPresentationOptions::Banner
                    | UNNotificationPresentationOptions::List,));
        }

        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn did_receive(
            &self,
            _center: &UNUserNotificationCenter,
            response: &UNNotificationResponse,
            completion_handler: &DynBlock<dyn Fn()>,
        ) {
            // SAFETY: a constant of the framework, set before any code runs.
            let default = unsafe { UNNotificationDefaultActionIdentifier };
            // The default action is a click on the notification; dismissing it is not.
            if &*response.actionIdentifier() == default {
                let id = response.notification().request().identifier().to_string();
                if let Some(target) = clicked(&id) {
                    deliver_click(target);
                }
            }
            completion_handler.call(());
        }
    }
);

impl Delegate {
    fn new() -> Retained<Delegate> {
        let this = Delegate::alloc().set_ivars(());
        // SAFETY: NSObject's `init` on a freshly allocated object.
        unsafe { msg_send![super(this), init] }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray::{NotificationAction, TrayCommand};

    #[test]
    fn a_click_is_carried_out_once_and_old_ones_are_forgotten() {
        remember(
            "oncl-test-1".into(),
            ActionTarget::Command(TrayCommand::About),
        );
        assert_eq!(
            clicked("oncl-test-1"),
            Some(ActionTarget::Command(TrayCommand::About))
        );
        assert_eq!(clicked("oncl-test-1"), None);
        for n in 0..=REMEMBERED {
            remember(
                format!("oncl-test-old-{n}"),
                ActionTarget::Url(String::new()),
            );
        }
        assert_eq!(clicked("oncl-test-old-0"), None);
        assert!(clicked(&format!("oncl-test-old-{REMEMBERED}")).is_some());
    }

    #[test]
    fn the_action_label_ends_the_text() {
        let notification = Notification {
            title: "t".into(),
            body: "b".into(),
            action: Some(NotificationAction {
                label: "Open".into(),
                target: ActionTarget::Command(TrayCommand::Settings),
            }),
        };
        assert_eq!(body(&notification), "b\nOpen");
    }
}
