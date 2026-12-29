//! A turn held at the send of one message, so what arrives meanwhile finds
//! that message still to leave.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use b2bua::turn_probe::{Hold, TurnMark, TurnProbe};

/// How long the armed send is held: past the arrival of what crosses it,
/// short of every SIP timer and of every bound of the transaction layer.
pub const SLOW_SEND: Duration = Duration::from_millis(10);

/// Once armed, holds the next message a turn sends for [`SLOW_SEND`].
#[derive(Default)]
pub struct NextSendIsSlow(AtomicBool);

impl NextSendIsSlow {
    pub fn arm(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether a turn took the armed hold.
    pub fn holds_a_send(&self) -> bool {
        !self.0.load(Ordering::SeqCst)
    }
}

impl TurnProbe for NextSendIsSlow {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn send_step(&self, _node: &str, _call_ref: &str) -> Option<Hold> {
        let armed = self.0.swap(false, Ordering::SeqCst);
        armed.then(|| Box::pin(tokio::time::sleep(SLOW_SEND)) as Hold)
    }
}
