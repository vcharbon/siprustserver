//! How a session ended, read off its messages: its first BYE, or the
//! failure final that ended it before any 2xx to an INVITE, until a later
//! initial INVITE retries it (RFC 3261 §8.1.3.5, §22.2: the retry keeps the
//! Call-ID). A session a 2xx answered ends at its BYE, which a branch's
//! earlier failure does not move (§13.2.1, §16.7).

use rtp_rules::Ending as Ended;
use sip_message::sniff;

use crate::Message;

/// What a session's messages so far say of its end.
#[derive(Debug, Default)]
pub(crate) struct Ending {
    answered: bool,
    bye: Option<Ended>,
    failed: Option<Ended>,
}

impl Ending {
    /// How `message` ends the session, or carries it on.
    pub(crate) fn feed(&mut self, message: &Message<'_>) {
        let raw = message.raw;
        let ending = |by: String| Ended { by, at: message.at };
        let method = sniff::req_method(raw);
        match method.as_deref() {
            Some("BYE") if self.bye.is_none() => self.bye = Some(ending(sniff::from_tag(raw))),
            Some("INVITE") if sniff::to_tag(raw).is_empty() => self.failed = None,
            _ => {}
        }
        let invite = sniff::cseq_method_token(raw).as_deref() == Some("INVITE");
        match sniff::resp_status(raw) {
            Some(status) if invite && (200..300).contains(&status) => self.answered = true,
            Some(status) if invite && status >= 300 && !self.answered => {
                self.failed = Some(ending(sniff::to_tag(raw)));
            }
            _ => {}
        }
    }

    /// How the session ended, `None` while it lasts.
    pub(crate) fn ended(self) -> Option<Ended> {
        self.bye.or(self.failed)
    }
}
