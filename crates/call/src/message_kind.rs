//! The kind of a message the stack sends, as a decision names it: a request of
//! a method, with the dialog-creating INVITE told apart from a re-INVITE, or
//! the responses to such a request by status. It is the vocabulary of a relay
//! policy's message class (`sip_message::generators::MessageClass`) held as
//! data, the method as its text: the data model takes no `sip-message`
//! dependency (ADR-0008).

use serde::{Deserialize, Serialize};

/// The most entries a call's record holds in one list of statements or
/// advertisements by message kind: a decision listing more is held to its
/// first `KINDS_MAX` that can apply, in order.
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

    /// True iff the kind names INVITEs, dialog-creating or not.
    pub fn names_invites(&self) -> bool {
        match self {
            RequestKind::Method(named) => named == INVITE,
            RequestKind::DialogCreatingInvite | RequestKind::ReInvite => true,
        }
    }

    /// True iff the kind names the method `method` alone.
    pub fn is_method(&self, method: &str) -> bool {
        matches!(self, RequestKind::Method(named) if named == method)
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

    /// True iff some status of 100 to 699 (RFC 3261 §21) is named.
    pub fn names_a_status(self) -> bool {
        match self {
            Statuses::Class(class) => (1..=6).contains(&class),
            Statuses::Code(code) => (100..700).contains(&code),
            Statuses::Finals => true,
        }
    }

    /// True iff some final, 200 to 699, is named.
    pub fn names_a_final(self) -> bool {
        match self {
            Statuses::Class(class) => (2..=6).contains(&class),
            Statuses::Code(code) => (200..700).contains(&code),
            Statuses::Finals => true,
        }
    }

    /// True iff some 2xx is named.
    pub fn names_a_success(self) -> bool {
        match self {
            Statuses::Class(class) => class == 2,
            Statuses::Code(code) => (200..300).contains(&code),
            Statuses::Finals => true,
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

    /// True iff the back-to-back UA can send a message of this kind on
    /// `face`, either face for `None`: a request of a method named, a response
    /// of a status to a request that takes one (an ACK takes none, RFC 3261
    /// §17.1.1.3); a dialog-creating INVITE goes only toward a leg it
    /// originated, and a response to one only toward the originator.
    pub fn can_be_sent(&self, face: Option<Face>) -> bool {
        let toward = |only: Face| face.is_none_or(|f| f == only);
        match self {
            MessageKind::Request(RequestKind::Method(method)) => !method.is_empty(),
            MessageKind::Request(RequestKind::DialogCreatingInvite) => toward(Face::Originated),
            MessageKind::Request(RequestKind::ReInvite) => true,
            MessageKind::Response { to, statuses } => {
                let answered = match to {
                    RequestKind::Method(method) => !method.is_empty() && method != ACK,
                    RequestKind::DialogCreatingInvite => toward(Face::Originator),
                    RequestKind::ReInvite => true,
                };
                answered && statuses.names_a_status()
            }
        }
    }
}

const ACK: &str = "ACK";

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
    fn a_kind_naming_no_status_or_no_answered_request_can_never_be_sent() {
        assert!(!invite_responses(Statuses::Class(18)).can_be_sent(None));
        assert!(!invite_responses(Statuses::Class(0)).can_be_sent(None));
        assert!(!invite_responses(Statuses::Code(99)).can_be_sent(None));
        assert!(!invite_responses(Statuses::Code(700)).can_be_sent(None));
        assert!(invite_responses(Statuses::Class(6)).can_be_sent(None));
        assert!(invite_responses(Statuses::Code(100)).can_be_sent(None));
        let to_ack = MessageKind::Response {
            to: RequestKind::Method("ACK".into()),
            statuses: Statuses::Finals,
        };
        assert!(!to_ack.can_be_sent(None));
        assert!(!MessageKind::Request(RequestKind::Method(String::new())).can_be_sent(None));
        assert!(MessageKind::Request(RequestKind::Method("ACK".into())).can_be_sent(None));
    }

    #[test]
    fn the_dialog_creating_invite_goes_toward_an_originated_leg_and_its_answer_back() {
        let creating = MessageKind::Request(RequestKind::DialogCreatingInvite);
        assert!(creating.can_be_sent(Some(Face::Originated)) && creating.can_be_sent(None));
        assert!(!creating.can_be_sent(Some(Face::Originator)));
        let answer = MessageKind::Response {
            to: RequestKind::DialogCreatingInvite,
            statuses: Statuses::Finals,
        };
        assert!(answer.can_be_sent(Some(Face::Originator)) && answer.can_be_sent(None));
        assert!(!answer.can_be_sent(Some(Face::Originated)));
        let reinvite_answer =
            MessageKind::Response { to: RequestKind::ReInvite, statuses: Statuses::Class(2) };
        assert!(reinvite_answer.can_be_sent(Some(Face::Originated)));
        assert!(reinvite_answer.can_be_sent(Some(Face::Originator)));
    }

    #[test]
    fn a_method_compares_case_sensitively() {
        let bye = MessageKind::Request(RequestKind::Method("BYE".into()));
        assert!(bye.names(&SentMessage::request("BYE", false)));
        assert!(!bye.names(&SentMessage::request("bye", false)));
    }
}
