//! How a session ended, read off its messages: the first BYE of one of its
//! dialogs, or the failure final that ended it before any 2xx to an INVITE,
//! until a later initial INVITE retries it (RFC 3261 §8.1.3.5, §22.2: the
//! retry keeps the Call-ID). A BYE under other tags matches no dialog
//! (§12.2.2). A session a 2xx answered ends at its BYE, which a branch's
//! earlier failure does not move (§13.2.1, §16.7).

use std::collections::BTreeSet;

use rtp_rules::Ending as Ended;
use sip_message::sniff;

use crate::Message;

/// What a session's messages so far say of its end.
#[derive(Debug, Default)]
pub(crate) struct Ending {
    answered: bool,
    bye: Option<Ended>,
    failed: Option<Ended>,
    /// The dialogs its INVITEs' responses opened, each by its two tags.
    dialogs: BTreeSet<[String; 2]>,
}

/// The tags of `raw`'s two ends, the same either way it goes.
fn dialog(raw: &[u8]) -> [String; 2] {
    let mut tags = [sniff::from_tag(raw), sniff::to_tag(raw)];
    tags.sort();
    tags
}

impl Ending {
    /// How `message` ends the session, or carries it on.
    pub(crate) fn feed(&mut self, message: &Message<'_>) {
        let raw = message.raw;
        let ending = |by: String| Ended { by, at: message.at };
        let method = sniff::req_method(raw);
        match method.as_deref() {
            Some("BYE") if self.bye.is_none() && self.holds(raw) => {
                self.bye = Some(ending(sniff::from_tag(raw)))
            }
            Some("INVITE") if sniff::to_tag(raw).is_empty() => self.failed = None,
            _ => {}
        }
        let invite = sniff::cseq_method_token(raw).as_deref() == Some("INVITE");
        if invite && sniff::is_response(raw) && !sniff::to_tag(raw).is_empty() {
            self.dialogs.insert(dialog(raw));
        }
        match sniff::resp_status(raw) {
            Some(status) if invite && (200..300).contains(&status) => self.answered = true,
            Some(status) if invite && status >= 300 && !self.answered => {
                self.failed = Some(ending(sniff::to_tag(raw)));
            }
            _ => {}
        }
    }

    /// Whether `raw` belongs to a dialog of the session; any does while none
    /// is known, the response that opened it not among the messages read.
    fn holds(&self, raw: &[u8]) -> bool {
        self.dialogs.is_empty() || self.dialogs.contains(&dialog(raw))
    }

    /// How the session ended, `None` while it lasts.
    pub(crate) fn ended(self) -> Option<Ended> {
        self.bye.or(self.failed)
    }
}
