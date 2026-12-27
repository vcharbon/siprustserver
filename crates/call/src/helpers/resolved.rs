//! What a received message names on the leg it arrived on ([`Resolved`]), as
//! the engine resolves it before any rule reads the message (RFC 3261 §12.2):
//! the dialog its tags name, read by its direction, and for a response the
//! request record it answers (§8.1.3.3). A response that names nothing this
//! stack sent is told apart ([`ResponseOrigin`]) so it reaches no rule.

use super::leg::every_leg;
use crate::model::{Call, Dialog, DialogId, Leg, RequestRecord};

use super::leg::{find_leg, leg_own_tag};
use super::request_records::{answered_record, Answers, RecordHolder};

/// The dialog the turn's message names, and the request record a response or
/// a transaction timeout settles. Empty for any other event, and for a message
/// naming no dialog (a request without a To-tag, a CANCEL, a response
/// creating a dialog).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Resolved {
    /// The dialog of the source leg the message names.
    pub dialog: Option<DialogId>,
    /// The sent request a response answers or a timeout ends, and where it is
    /// kept, as it stood when the event arrived.
    pub record: Option<Box<(RecordHolder, RequestRecord)>>,
    /// The message is the peer's ACK of the refusal of its INVITE this side
    /// awaits on that dialog (`Dialog::refused_invite`, RFC 3261 §14.1 rule
    /// 2). Only a rule that asks for such an ACK sees it.
    pub acked_refusal: bool,
    /// The message is a NOTIFY reporting a subscription this stack is the
    /// subscriber of on that dialog and that had not ended when it arrived
    /// (`Dialog::holds_subscribed`, RFC 6665 §4.1.3): read before the NOTIFY
    /// itself ends it by stating `terminated`.
    pub reports_subscribed: bool,
}

/// The resolution of an event that names no dialog.
pub static UNRESOLVED: Resolved =
    Resolved { dialog: None, record: None, acked_refusal: false, reports_subscribed: false };

/// What a received response answers.
#[derive(Clone, Debug, PartialEq)]
pub enum ResponseOrigin {
    /// A response in the dialog its tags name (a tagless one: the leg's
    /// confirmed dialog), with the request record it answers when it
    /// answers one.
    Dialog(Resolved),
    /// A 1xx or 2xx to the INVITE that dialled the leg, under a To-tag no
    /// dialog of the leg has yet: it creates one (RFC 3261 §12.1.2).
    Creates,
    /// A response to a request this stack sent on the leg that names no
    /// dialog: a non-2xx final of the dialling INVITE, a response with no
    /// To-tag, a CANCEL's.
    Request,
    /// Its From-tag is no tag this stack put on the leg: it answers no request
    /// of this stack's (§8.1.3.3).
    Stray,
}

/// The tags, CSeq and status of a received response.
#[derive(Clone, Copy, Debug)]
pub struct ResponseFacts<'a> {
    pub to: Option<&'a str>,
    pub from: Option<&'a str>,
    pub cseq: i64,
    /// The CSeq method: the method of the request it answers.
    pub method: &'a str,
    pub status: u16,
    /// The top-Via branch: the client transaction it answers.
    pub branch: Option<&'a str>,
}

/// What the response `facts` describes answers on `leg_id`.
pub fn response_origin(call: &Call, leg_id: &str, facts: ResponseFacts<'_>) -> ResponseOrigin {
    let Some(leg) = find_leg(call, leg_id) else { return ResponseOrigin::Stray };
    let named = match facts.to {
        Some(_) => leg.dialogs.of_response(facts.to, facts.from),
        None => leg.dialogs.confirmed().filter(|d| Some(d.our_tag.as_str()) == facts.from),
    };
    if let Some(d) = named {
        let answers = Answers { method: facts.method, cseq: facts.cseq, branch: facts.branch };
        let record = answered_record(call, leg_id, facts.to, facts.from, answers).map(Box::new);
        return ResponseOrigin::Dialog(Resolved {
            dialog: Some(d.id()),
            record,
            acked_refusal: false,
            reports_subscribed: false,
        });
    }
    let Some(from) = facts.from.filter(|f| holds_our_tag(leg, f)) else {
        return ResponseOrigin::Stray;
    };
    let dialling = leg.outbound_invite().is_some_and(|i| i.our_tag == from)
        && leg.dialled_cseq() == Some(facts.cseq);
    let invite = facts.method == "INVITE";
    if dialling && invite && facts.to.is_some() && (101..300).contains(&facts.status) {
        return ResponseOrigin::Creates;
    }
    ResponseOrigin::Request
}

/// The leg of `call` whose Call-ID is `call_id` and on which this stack put `own_tag`:
/// with no leg of that tag, the only one of that Call-ID, and none of several.
pub fn leg_of_own_dialog<'a>(
    call: &'a Call,
    call_id: &str,
    own_tag: Option<&str>,
) -> Option<&'a Leg> {
    let of_call_id = || every_leg(call).filter(|leg| leg.call_id == call_id);
    let tagged = own_tag.and_then(|tag| of_call_id().find(|leg| holds_our_tag(leg, tag)));
    tagged.or_else(|| of_call_id().next().filter(|_| of_call_id().count() == 1))
}

/// Whether `tag` is one this stack put on `leg`: the tag of its INVITE or of
/// the dialog it answers the leg's INVITE under, or its own tag in any of the
/// leg's dialogs.
fn holds_our_tag(leg: &Leg, tag: &str) -> bool {
    leg_own_tag(leg) == Some(tag) || leg.dialogs.iter().any(|d: &Dialog| d.our_tag == tag)
}
