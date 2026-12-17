//! Notifications on macOS through the Notification Center (`UNUserNotificationCenter`), as any
//! app sends them: with the app's name and icon, in the notification list, under the app's
//! entry in System Settings > Notifications, and clickable.
//!
//! The Notification Center serves bundled apps only (it needs the bundle identifier): a
//! program started outside `OpenNCALayer.app` (`cargo run`) is told so by
//! [`NotificationCenter::new`] and only logs its notifications.
//!
//! The user is asked whether OpenNCALayer may show notifications at the first notification,
//! not at the start. Each notification goes out once the answer is known; the permission is
//! asked again for every notification, so turning them on later in System Settings takes
//! effect without a restart (the system shows its question only once).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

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

/// `UNErrorCodeNotificationsNotAllowed` (domain `UNErrorDomain`).
const NOT_ALLOWED: isize = 1;
/// How many clickable notifications are remembered; older ones are clicked in vain.
const REMEMBERED: usize = 16;
/// How many notifications wait for the user's answer; older ones are dropped.
const QUEUED: usize = 8;

/// The prefix of this run's request identifiers: the process id and the start time, so that
/// a notification of an earlier run (still in the list) is neither replaced by a new one nor
/// clicked through to this run's action.
static RUN: LazyLock<String> = LazyLock::new(|| {
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    format!("oncl-{}-{started}-", std::process::id())
});
/// What clicking this run's notifications does, by request identifier, newest last. The
/// Notification Center reports clicks on a queue of its own.
static CLICKS: Mutex<VecDeque<(String, ActionTarget)>> = Mutex::new(VecDeque::new());
/// The number of the next notification.
static NEXT: AtomicU64 = AtomicU64::new(1);
/// The notifications that wait for the answer to the permission request.
static PENDING: Mutex<Pending> = Mutex::new(Pending::new());

/// The Notification Center of this app, with OpenNCALayer's delegate set.
pub(super) struct NotificationCenter {
    center: Retained<UNUserNotificationCenter>,
    /// The center holds its delegate weakly: this keeps it alive.
    _delegate: Retained<Delegate>,
}

impl NotificationCenter {
    /// The center with its delegate set. Nothing is asked yet.
    ///
    /// # Errors
    ///
    /// The program does not run from an app bundle (the center would throw).
    pub(super) fn new() -> Result<NotificationCenter, TrayError> {
        let bundled = NSBundle::mainBundle()
            .bundleIdentifier()
            .is_some_and(|id| id.length() > 0);
        if !bundled {
            return Err(TrayError(
                "not an app bundle: the Notification Center serves OpenNCALayer.app only"
                    .to_owned(),
            ));
        }
        let center = UNUserNotificationCenter::currentNotificationCenter();
        let delegate = Delegate::new();
        center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        Ok(NotificationCenter {
            center,
            _delegate: delegate,
        })
    }

    /// Hands `notification` to the Notification Center once the user allows notifications
    /// (asked now if no question is open). A click on it carries out its action; the action's
    /// label is the last line of the text (a notification of an app without a category has no
    /// buttons).
    pub(super) fn show(&self, notification: Notification) -> Result<(), TrayError> {
        let ask = PENDING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(notification);
        if ask {
            let answered = RcBlock::new(|granted: Bool, error: *mut NSError| {
                let queued = PENDING.lock().unwrap_or_else(|e| e.into_inner()).answered();
                // SAFETY: the center passes a valid error or null.
                match unsafe { error.as_ref() } {
                    None if granted.as_bool() => {
                        // On the center's queue: the center is thread-safe.
                        let center = UNUserNotificationCenter::currentNotificationCenter();
                        for notification in queued {
                            add(&center, notification);
                        }
                    }
                    // UNErrorCodeNotificationsNotAllowed: the user said no (or dismissed the
                    // question).
                    Some(e) if e.code() != NOT_ALLOWED => tracing::warn!(
                        error = %e.localizedDescription(),
                        dropped = queued.len(),
                        "cannot ask for permission to show notifications"
                    ),
                    _ => tracing::info!(
                        dropped = queued.len(),
                        "notifications are turned off for OpenNCALayer in System Settings"
                    ),
                }
            });
            // No sound: the notifications are hints.
            self.center
                .requestAuthorizationWithOptions_completionHandler(
                    UNAuthorizationOptions::Alert,
                    &answered,
                );
        }
        Ok(())
    }
}

/// Notifications that wait for the answer to a permission request.
struct Pending {
    /// A permission request is open.
    asking: bool,
    queue: VecDeque<Notification>,
}

impl Pending {
    const fn new() -> Pending {
        Pending {
            asking: false,
            queue: VecDeque::new(),
        }
    }

    /// Queues `notification` (dropping the oldest beyond [`QUEUED`]); true if the permission
    /// must be asked now, false if a request is open already.
    fn push(&mut self, notification: Notification) -> bool {
        self.queue.push_back(notification);
        while self.queue.len() > QUEUED {
            self.queue.pop_front();
        }
        !std::mem::replace(&mut self.asking, true)
    }

    /// The request was answered: the queued notifications, and the next one asks again.
    fn answered(&mut self) -> VecDeque<Notification> {
        self.asking = false;
        std::mem::take(&mut self.queue)
    }
}

/// Adds `notification` to `center` under a new identifier of this run.
fn add(center: &UNUserNotificationCenter, notification: Notification) {
    let id = format!("{}{}", *RUN, NEXT.fetch_add(1, Ordering::Relaxed));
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
    center.addNotificationRequest_withCompletionHandler(&request, Some(&added));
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

    fn note(title: &str) -> Notification {
        Notification {
            title: title.into(),
            body: String::new(),
            action: None,
        }
    }

    fn titles(queue: VecDeque<Notification>) -> Vec<String> {
        queue.into_iter().map(|n| n.title).collect()
    }

    #[test]
    fn notifications_wait_for_one_question_at_a_time() {
        let mut pending = Pending::new();
        assert!(pending.push(note("1")), "the first notification asks");
        assert!(
            !pending.push(note("2")),
            "a second question is not asked meanwhile"
        );
        assert_eq!(titles(pending.answered()), ["1", "2"]);
        // Asked again: notifications allowed later in System Settings work without a restart.
        assert!(pending.push(note("3")));
    }

    #[test]
    fn only_the_newest_notifications_wait() {
        let mut pending = Pending::new();
        for n in 0..QUEUED + 2 {
            pending.push(note(&n.to_string()));
        }
        let waiting = titles(pending.answered());
        assert_eq!(waiting.len(), QUEUED);
        assert_eq!(waiting[0], "2");
    }

    #[test]
    fn identifiers_carry_the_run() {
        // A restarted process has another id (and start time): its "1" is not this run's "1".
        assert!(RUN.starts_with(&format!("oncl-{}-", std::process::id())));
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
