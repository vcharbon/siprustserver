//! What this endpoint's transactions gave up at 64·T1 (RFC 3261 Timers B, F
//! and H): a request no final answered, or a final to an INVITE no ACK
//! acknowledged.

use std::fmt;
use std::sync::Mutex;

/// One exchange given up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GivenUp {
    /// A request no final answered: its method, and whether it was sent
    /// outside any dialog (no To-tag), as a new call's INVITE is.
    Request { method: String, out_of_dialog: bool },
    /// A final to an INVITE no ACK acknowledged: its status.
    Final { status: u16 },
}

impl fmt::Display for GivenUp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GivenUp::Request { method, out_of_dialog: true } => {
                write!(f, "an out-of-dialog {method} drew no final")
            }
            GivenUp::Request { method, .. } => write!(f, "a {method} drew no final"),
            GivenUp::Final { status } => write!(f, "a {status} to an INVITE drew no ACK"),
        }
    }
}

/// The exchanges this endpoint gave up, in the order it gave them up.
#[derive(Default)]
pub(super) struct GivenUps(Mutex<Vec<GivenUp>>);

impl GivenUps {
    pub(super) fn push(&self, given_up: GivenUp) {
        self.0.lock().unwrap().push(given_up);
    }

    pub(super) fn all(&self) -> Vec<GivenUp> {
        self.0.lock().unwrap().clone()
    }
}
