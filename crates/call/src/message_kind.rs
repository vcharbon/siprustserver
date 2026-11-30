//! The kind of a message the stack sends, as a decision names it: a request of
//! a method, with the dialog-creating INVITE told apart from a re-INVITE, or
//! the responses to such a request by status. It is the vocabulary of a relay
//! policy's message class (`sip_message::generators::MessageClass`) held as
//! data, the method as its text: the data model takes no `sip-message`
//! dependency (ADR-0008).

use serde::{Deserialize, Serialize};

/// The most statements of message kinds one set holds: a set listing more
/// takes the first `KINDS_MAX`, in order.
pub const KINDS_MAX: usize = 16;

/// The face of the back-to-back UA a message is sent on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Face {
    /// Toward the originator: the a-leg, the caller.
    Originator,
    /// Toward a leg the B2BUA originated: a b-leg, a callee.
    Originated,
}

impl Face {
    /// The face `leg_id` sits on: `"a"` is the originator's leg, every other
    /// leg is one the B2BUA originated.
    pub fn of_leg(leg_id: &str) -> Self {
        if leg_id == "a" {
            Face::Originator
        } else {
            Face::Originated
        }
    }
}

/// The requests a kind names. A method compares case-sensitively (RFC 3261
/// §7.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RequestKind {
    /// Every request of the method, inside a dialog or outside one.
    Method(String),
    /// The INVITE that creates a dialog: one that carries no To tag.
    DialogCreatingInvite,
    /// An INVITE inside a dialog: one whose To carries a tag.
    ReInvite,
}

impl RequestKind {
    fn names(&self, method: &str, creates_dialog: bool) -> bool {
        match self {
            RequestKind::Method(named) => named == method,
            RequestKind::DialogCreatingInvite => method == INVITE && creates_dialog,
            RequestKind::ReInvite => method == INVITE && !creates_dialog,
        }
    }
}

const INVITE: &str = "INVITE";

/// The statuses a kind of response names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Statuses {
    /// Every status of the class: `1` names the 1xx, `2` the 2xx.
    Class(u16),
    /// One status code.
    Code(u16),
    /// Every final: 200 to 699.
    Finals,
}

impl Statuses {
    fn names(self, status: u16) -> bool {
        match self {
            Statuses::Class(class) => status / 100 == class,
            Statuses::Code(code) => status == code,
            Statuses::Finals => (200..700).contains(&status),
        }
    }
}

/// The messages one statement names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MessageKind {
    /// The requests of a kind.
    Request(RequestKind),
    /// The responses of `statuses` to the requests of a kind.
    Response { to: RequestKind, statuses: Statuses },
}

impl MessageKind {
    /// True iff this kind names `sent`.
    pub fn names(&self, sent: &SentMessage<'_>) -> bool {
        match (self, sent.status) {
            (MessageKind::Request(request), None) => {
                request.names(sent.method, sent.creates_dialog)
            }
            (MessageKind::Response { to, statuses }, Some(status)) => {
                to.names(sent.method, sent.creates_dialog) && statuses.names(status)
            }
            _ => false,
        }
    }
}

/// A message the stack sends, as a [`MessageKind`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SentMessage<'m> {
    /// The request's method, or the method of the request a response answers.
    pub method: &'m str,
    /// The request creates a dialog, or the response answers one that does.
    pub creates_dialog: bool,
    /// The response's status; `None` for a request.
    pub status: Option<u16>,
}

impl<'m> SentMessage<'m> {
    /// A request of `method`, dialog-creating or not.
    pub const fn request(method: &'m str, creates_dialog: bool) -> Self {
        Self { method, creates_dialog, status: None }
    }

    /// A response of `status` to a request of `method`, dialog-creating or
    /// not.
    pub const fn response(status: u16, method: &'m str, creates_dialog: bool) -> Self {
        Self { method, creates_dialog, status: Some(status) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invite_responses(statuses: Statuses) -> MessageKind {
        MessageKind::Response { to: RequestKind::Method(INVITE.into()), statuses }
    }

    #[test]
    fn a_class_names_its_statuses_and_no_other() {
        let ringing = invite_responses(Statuses::Class(1));
        assert!(ringing.names(&SentMessage::response(180, INVITE, true)));
        assert!(ringing.names(&SentMessage::response(183, INVITE, false)));
        assert!(!ringing.names(&SentMessage::response(200, INVITE, true)));
    }

    #[test]
    fn a_code_names_that_status_alone() {
        let progress = invite_responses(Statuses::Code(183));
        assert!(progress.names(&SentMessage::response(183, INVITE, true)));
        assert!(!progress.names(&SentMessage::response(180, INVITE, true)));
    }

    #[test]
    fn every_final_is_named_and_no_provisional() {
        let finals = invite_responses(Statuses::Finals);
        for status in [200, 302, 486, 503, 603] {
            assert!(finals.names(&SentMessage::response(status, INVITE, true)), "{status}");
        }
        assert!(!finals.names(&SentMessage::response(199, INVITE, true)));
    }

    #[test]
    fn a_response_kind_names_the_responses_to_its_method_alone() {
        let answers = invite_responses(Statuses::Class(2));
        assert!(!answers.names(&SentMessage::response(200, "BYE", false)));
        assert!(!answers.names(&SentMessage::request(INVITE, true)));
    }

    #[test]
    fn the_dialog_creating_invite_and_a_reinvite_are_apart() {
        let creating = MessageKind::Request(RequestKind::DialogCreatingInvite);
        let reinvite = MessageKind::Request(RequestKind::ReInvite);
        let any = MessageKind::Request(RequestKind::Method(INVITE.into()));
        let initial = SentMessage::request(INVITE, true);
        let inside = SentMessage::request(INVITE, false);
        assert!(creating.names(&initial) && !creating.names(&inside));
        assert!(reinvite.names(&inside) && !reinvite.names(&initial));
        assert!(any.names(&initial) && any.names(&inside));
        assert!(!reinvite.names(&SentMessage::request("BYE", false)));
        assert!(!reinvite.names(&SentMessage::response(200, INVITE, false)));
    }

    #[test]
    fn a_method_compares_case_sensitively() {
        let bye = MessageKind::Request(RequestKind::Method("BYE".into()));
        assert!(bye.names(&SentMessage::request("BYE", false)));
        assert!(!bye.names(&SentMessage::request("bye", false)));
    }
}
