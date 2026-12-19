//! What the event that takes a call over shows the copy it materialises,
//! read before the copy is served.

use b2bua_sdk::event::CallEvent;
use call::Dialog;
use sip_message::{Method, SipMessage};

/// What the event that takes a call over shows its copy. The default shows
/// nothing: a takeover at a dead verdict or a departure, a reclaim.
#[derive(Debug, Default)]
pub(in crate::router) struct Trigger {
    answered: bool,
    copy_2xx: Option<Copy2xx>,
}

/// The dialog a 2xx to an INVITE names: the Call-ID, the answerer's To-tag,
/// the INVITE's CSeq number.
#[derive(Debug)]
struct Copy2xx {
    call_id: String,
    peer_tag: String,
    cseq: i64,
}

impl Trigger {
    /// What `event` shows: whether it is an ACK or a BYE request, and the
    /// dialog it names when it is a 2xx to an INVITE.
    pub(in crate::router) fn of(event: &CallEvent) -> Self {
        let CallEvent::Sip { message, .. } = event else { return Trigger::default() };
        match message.as_ref() {
            SipMessage::Request(r) => Trigger {
                answered: matches!(r.method(), Method::Ack | Method::Bye),
                copy_2xx: None,
            },
            SipMessage::Response(r) => Trigger {
                answered: false,
                copy_2xx: ((200..300).contains(&r.status()) && r.cseq().method() == Method::Invite)
                    .then(|| r.to().tag())
                    .flatten()
                    .map(|tag| Copy2xx {
                        call_id: r.call_id().as_str().to_string(),
                        peer_tag: tag.to_string(),
                        cseq: i64::from(r.cseq().seq()),
                    }),
            },
        }
    }

    /// Whether the event shows the caller took a final: an ACK reaching the
    /// router proves its sender holds a 2xx, or a refusal no transaction here
    /// holds, since the transaction layer absorbs the ACK of a non-2xx on the
    /// INVITE's own transaction (RFC 3261 §17.2.1); a BYE ends the dialog it
    /// names, early or confirmed (§15). After either, a provisional to the
    /// INVITE tells its sender nothing.
    pub(super) fn answered(&self) -> bool {
        self.answered
    }

    /// Whether the event is a copy of the 2xx the last INVITE of `d`, a
    /// dialog of the leg whose Call-ID is `call_id`, took: the rules re-ACK it
    /// (§13.2.2.4).
    pub(super) fn is_2xx_copy_of(&self, call_id: &str, d: &Dialog) -> bool {
        self.copy_2xx.as_ref().is_some_and(|c| {
            c.call_id == call_id
                && c.peer_tag == d.peer_tag
                && d.sent_invite.as_ref().is_some_and(|r| r.outbound_cseq == c.cseq)
        })
    }
}
