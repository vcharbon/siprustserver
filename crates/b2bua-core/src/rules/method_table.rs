//! What differs by method for a request record (ADR-0055 §2), one row per
//! method; nothing here knows HA.
//!
//! Every non-INVITE row shares one rule: a final ends the exchange, and the
//! client side holds through Timer K below the transaction user (RFC 3261
//! §17.1.2.2), so a repeat of that final settles nothing. An INVITE's 2xx
//! leaves its record open for the ACK it owes (§13.2.2.4). Beyond it:
//!
//! | method | usage | on a dialog this side is ending | a relay toward a leg that ended |
//! |---|---|---|---|
//! | BYE | ends the dialog | passes | — |
//! | PRACK | the session | passes | 200 (RFC 3262 §3) |
//! | NOTIFY | carries a subscription's state; never on a subscription that is terminated (RFC 6665 §4.2.2) | 200 on a subscription this stack is the subscriber of, else 481 (§4.1.3; the dialog gate) | 481 |
//! | REFER | opens an implicit subscription (RFC 3515 §2.4.4) | 487 | 487 |
//! | INFO, MESSAGE, OPTIONS | the session | 200 | 487 |
//! | UPDATE, SUBSCRIBE, any other | the session | 487 (§21.4.25) | 487 |
//!
//! A relay toward a leg that ended is terminated with it: 487 (RFC 3261
//! §15.1.2). While its originator's dialog lives on or this stack is ending
//! it, that ends the transaction alone (RFC 5057 §5.1), where 481 would end
//! the originator's dialog (§12.2.1.2); where the originator's own BYE ends
//! that dialog, §15.1.2 owes the 487 to each request it left pending. A
//! NOTIFY's 481 ends only its subscription, whose subscriber is gone.
//!
//! What the timeout of this stack's own request ends is the rules' to decide
//! (`defaults::request_timeouts`). Glare and offer/answer are facts of the
//! session the dialog carries, not of a record: an offer opens in one
//! transaction and its answer may ride another (a 2xx and its ACK, a reliable
//! provisional and its PRACK).

use call::DialogUsage;
use sip_message::header::Event;
use sip_message::{Method, SipRequest};

/// What a dialog this side is ending (its BYE or CANCEL in flight, RFC 3261
/// §15.1.2) makes of a request of the method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnEnding {
    /// It reaches the rules: a BYE crossing ours, a PRACK.
    Pass,
    /// The dialog takes it and nothing carries it further: 200. A NOTIFY is
    /// taken only on a subscription this stack is the subscriber of there
    /// (the dialog gate).
    Absorb,
    /// The dialog acts on it no more: 487 (§21.4.25).
    Terminate,
}

/// One row of the method table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MethodRow {
    pub on_ending: OnEnding,
    /// The final this stack owes the originator of a relay toward a leg that
    /// ended (RFC 3261 §8.2.6): its target's answer relays no further.
    pub owed_at_leg_end: (u16, &'static str),
}

const TERMINATED: (u16, &str) = (487, "Request Terminated");
const DOES_NOT_EXIST: (u16, &str) = (481, "Call/Transaction Does Not Exist");

/// The row of `method`.
pub fn row(method: &Method) -> MethodRow {
    let ordinary = MethodRow { on_ending: OnEnding::Terminate, owed_at_leg_end: TERMINATED };
    match method {
        Method::Bye => MethodRow { on_ending: OnEnding::Pass, ..ordinary },
        Method::Prack => MethodRow { on_ending: OnEnding::Pass, owed_at_leg_end: (200, "OK") },
        Method::Notify => {
            MethodRow { on_ending: OnEnding::Absorb, owed_at_leg_end: DOES_NOT_EXIST }
        }
        Method::Info | Method::Message | Method::Options => {
            MethodRow { on_ending: OnEnding::Absorb, ..ordinary }
        }
        _ => ordinary,
    }
}

/// The row of the method named `method` on the wire.
pub fn row_of(method: &str) -> MethodRow {
    row(&Method::from_wire(method))
}

/// The usage `req` belongs to (RFC 5057 §3): a REFER opens the implicit
/// subscription its CSeq names (RFC 3515 §2.4.4), a NOTIFY reports the one
/// its `Event` names (RFC 6665 §4.5); anything else rides the session. A
/// NOTIFY whose `Event` does not read is a defect (ingress refuses one):
/// logged, and read as riding the session.
pub fn usage_of(req: &SipRequest) -> DialogUsage {
    match req.method() {
        Method::Refer => DialogUsage::Subscription {
            event: "refer".into(),
            id: Some(req.cseq().seq().to_string()),
        },
        Method::Notify => match req.header::<Event>() {
            Some(Ok(event)) => {
                let (event, id) = subscription_key(&event);
                DialogUsage::Subscription { event, id }
            }
            Some(Err(e)) => {
                tracing::error!(
                    reason = %e.reason,
                    "DEFECT: a NOTIFY's Event past ingress does not read; read as the session's"
                );
                DialogUsage::Session
            }
            None => DialogUsage::Session,
        },
        _ => DialogUsage::Session,
    }
}

/// The subscription an `Event` names (RFC 6665 §4.5): its package and its
/// `id` parameter, as written, both compared byte by byte (§8.2.1).
pub fn subscription_key(event: &Event) -> (String, Option<String>) {
    let id = event.param("id").and_then(|v| v.as_str()).map(str::to_string);
    (event.token().to_string(), id)
}
