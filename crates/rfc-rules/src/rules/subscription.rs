//! What a REFER and the NOTIFYs of a subscription must state (RFC 3515, RFC
//! 6665). FIVE obligations judge one message on its own, each charging the
//! endpoint that EMITTED it:
//!
//!   - [`ReferOneReferTo`] (RFC 3515 §2.4.1): a REFER names exactly one
//!     Refer-To value.
//!   - [`NotifyEventAndState`] (RFC 6665 §3.2.1, §4.2.2): a NOTIFY names its
//!     event package and a subscription state of `active`, `pending` or
//!     `terminated`.
//!   - [`SubscriptionStateExpires`] (RFC 6665 §4.2.2): an `active` or
//!     `pending` state says how long the subscription has left.
//!   - [`ReferTerminatedReason`] (RFC 3515 §2.4.7): the `terminated` state of a
//!     refer subscription states a reason. Its value is not judged.
//!   - [`ReferNotifySipfrag`] (RFC 3515 §2.4.5): a refer NOTIFY carries a
//!     `message/sipfrag` body led by a Status-Line closed by CRLF.
//!
//! **The occasion is one FRESH message the endpoint emitted.** A
//! retransmission is the same act again and opens nothing. Every fact is read
//! off the message's own bytes through `sip_message::sniff`; a vantage that
//! carried no header block settles nothing, and a refer NOTIFY's body read at
//! a vantage that carried none is `Undecidable`.
//!
//! **A NOTIFY relayed onward is marked relayed** (`onward`): where the
//! emitter took, no later, a NOTIFY of the same content it had not yet passed
//! on, the offence is its sender's and the finding on the copy is `relayed`.
//! The mark reads other messages; the verdict reads the NOTIFY alone. A REFER
//! carries no mark: a relayed REFER's Refer-To count charges the relay too.
//!
//! THREE more read which subscriptions the dialog carries (`held`): the
//! NOTIFY an accepted REFER owes ([`ReferImmediateNotify`]), the silence a
//! notifier owes once a subscription ended ([`NoNotifyAfterTerminated`]), and
//! the 481 a subscriber owes a NOTIFY naming none
//! ([`NotifyWithoutSubscription481`]).

use sip_message::{sipfrag, sniff};

use crate::verdict::{Decision, Evidence, Finding, RuleId};
use crate::wire::{Msg, WireView};

use super::charge::charge;
use super::Obligation;
pub use held::{NoNotifyAfterTerminated, NotifyWithoutSubscription481, ReferImmediateNotify};
use onward::Onward;

mod held;
mod onward;

crate::registry::rules! {
    /// RFC 3515 §2.4.1: a REFER request contains exactly one Refer-To header field value. Charges
    /// the sender.
    ReferOneReferTo = "refer-one-refer-to", one_message, relayable;
    /// RFC 6665 §3.2.1, §4.2.2: a NOTIFY contains an Event naming its package and a
    /// Subscription-State of `active`, `pending` or `terminated`. Charges the sender; a copy it
    /// relayed is marked relayed.
    NotifyEventAndState = "notify-event-and-state", one_message, relayable;
    /// RFC 6665 §4.2.2: an `active` or `pending` Subscription-State states an `expires` parameter.
    /// Charges the sender; a copy it relayed is marked relayed.
    SubscriptionStateExpires = "subscription-state-expires", one_message, relayable;
    /// RFC 3515 §2.4.7: a refer NOTIFY stating `terminated` states its `reason`, the value not
    /// judged. Charges the sender; a copy it relayed is marked relayed.
    ReferTerminatedReason = "refer-terminated-reason", one_message, relayable;
    /// RFC 3515 §2.4.5, RFC 3420 §2, RFC 3261 §7.2: a refer NOTIFY carries a `message/sipfrag` body
    /// beginning with a Status-Line closed by CRLF. Charges the sender; a copy it relayed is marked
    /// relayed.
    ReferNotifySipfrag = "refer-notify-sipfrag", one_message, relayable;
    /// RFC 3515 §2.4.4, RFC 6665 §4.2.1.2: an agent that accepted a REFER opening a subscription
    /// sends a refer NOTIFY on it at once. Charges the REFER's UAS; one that relayed the REFER and
    /// passed its 2xx back is undecided while the far party sent none.
    ReferImmediateNotify = "refer-immediate-notify", relayable;
    /// RFC 6665 §4.2.2, §4.1.3: a notifier sends no NOTIFY on a subscription after one stating
    /// `terminated`, or after a final that removes it. Charges the sender; a copy it relayed is
    /// marked relayed.
    NoNotifyAfterTerminated = "no-notify-after-terminated", relayable;
    /// RFC 6665 §4.1.3: a NOTIFY naming no subscription its taker holds draws a 481, or another
    /// 4xx or 5xx. Charges the taker; one that relayed it and passed the answer back is undecided.
    NotifyWithoutSubscription481 = "notify-without-subscription-481", relayable;
}

/// The Subscription-State values RFC 6665 §4.2.2 admits on a NOTIFY.
const STATES: [&str; 3] = ["active", "pending", "terminated"];

/// The fresh requests of `method` in `wire`, each with its index and its head,
/// `None` where the vantage carried no header block.
fn fresh<'w>(
    wire: &'w WireView<'_>,
    method: &'w str,
) -> impl Iterator<Item = (usize, &'w Msg, Option<&'w [u8]>)> + 'w {
    wire.msgs
        .iter()
        .enumerate()
        .filter(move |(_, m)| !m.repeat && m.is_request(method))
        .map(|(mi, m)| (mi, m, m.head.as_deref()))
}

/// Whether the head names the `refer` event package (RFC 3515 §3.1).
fn is_refer_event(head: &[u8]) -> bool {
    sniff::event(head).is_some_and(|event| event.is("refer"))
}

fn absent(msg: &Msg, mi: usize, header: &str) -> Decision {
    Decision::Violated(Evidence::RequiredHeaderAbsent {
        absent_msg: mi,
        absent_hop: msg.hop,
        absent_ts_us: msg.at_us,
        on: method_of(msg),
        header: header.to_string(),
    })
}

fn rejected(msg: &Msg, mi: usize, header: &str, value: String, expected: &str) -> Decision {
    Decision::Violated(Evidence::HeaderValueRejected {
        rejected_msg: mi,
        rejected_hop: msg.hop,
        rejected_ts_us: msg.at_us,
        on: method_of(msg),
        header: header.to_string(),
        value,
        expected: expected.to_string(),
    })
}

fn method_of(msg: &Msg) -> String {
    match &msg.kind {
        crate::wire::Kind::Request { method } => method.clone(),
        crate::wire::Kind::Response { status } => status.to_string(),
    }
}

/// One rule's relay marks over a view: the [`Onward`] reading, built when a
/// first violated NOTIFY asks for it.
struct Marks<'w, 'm> {
    wire: &'w WireView<'m>,
    onward: Option<Onward<'m>>,
}

impl<'w, 'm> Marks<'w, 'm> {
    fn of(wire: &'w WireView<'m>) -> Self {
        Marks { wire, onward: None }
    }

    /// The finding on the NOTIFY at `mi`, marked relayed where it is violated
    /// and carries onward one its emitter took.
    fn charge(&mut self, rule: RuleId, msg: &Msg, mi: usize, decision: Decision) -> Finding {
        let mut finding = charge(rule, msg, mi, decision);
        if finding.violated() {
            let wire = self.wire;
            finding.relayed = self.onward.get_or_insert_with(|| Onward::of(wire)).relays(mi);
        }
        finding
    }
}

/// The first row of `name` as the sender wrote it, empty where none.
fn row(head: &[u8], name: &str) -> String {
    sniff::header_values(head, name).into_iter().next().unwrap_or_default()
}

/// **RFC 3515 §2.4.1 — a REFER names exactly one Refer-To value.** The REFER
/// asks its recipient to contact one resource; none leaves it nothing to
/// contact, two leave it to guess.
///
/// The occasion is one fresh REFER the endpoint sent. Values are counted, not
/// read: one value no reader accepts is one value, and the recipient's 400 to
/// it is the recipient's to give. Charges the sender.
pub struct ReferOneReferTo;

impl Obligation for ReferOneReferTo {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let mut out = Vec::new();
        for (mi, msg, head) in fresh(wire, "REFER") {
            let finding = |d| charge(RuleId::ReferOneReferTo, msg, mi, d);
            let Some(head) = head else {
                out.push(finding(Decision::Undecidable("no header block at this vantage")));
                continue;
            };
            let values = sniff::list_values(head, "Refer-To");
            out.push(finding(match values.len() {
                1 => Decision::Compliant,
                0 => absent(msg, mi, "Refer-To"),
                _ => rejected(msg, mi, "Refer-To", values.join(", "), "exactly one Refer-To value"),
            }));
        }
        out
    }
}

/// **RFC 6665 §3.2.1, §4.2.2 — a NOTIFY names its package and its state.** The
/// subscriber matches a NOTIFY to its subscription by the Event package and
/// learns from Subscription-State whether that subscription still stands; a
/// state outside `active`, `pending` and `terminated` tells it neither.
///
/// The occasion is one fresh NOTIFY the endpoint sent, and it draws ONE
/// finding, the Event read before the state. Charges the sender, unless the
/// NOTIFY carries onward one it took.
pub struct NotifyEventAndState;

impl Obligation for NotifyEventAndState {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let mut marks = Marks::of(wire);
        let mut out = Vec::new();
        for (mi, msg, head) in fresh(wire, "NOTIFY") {
            let Some(head) = head else {
                let d = Decision::Undecidable("no header block at this vantage");
                out.push(charge(RuleId::NotifyEventAndState, msg, mi, d));
                continue;
            };
            let state = sniff::subscription_state(head);
            let decision = if !sniff::has_header(head, "Event") {
                absent(msg, mi, "Event")
            } else if sniff::event(head).is_none() {
                rejected(msg, mi, "Event", row(head, "Event"), "one event package")
            } else if !sniff::has_header(head, "Subscription-State") {
                absent(msg, mi, "Subscription-State")
            } else if !state.is_some_and(|s| STATES.iter().any(|t| s.is(t))) {
                let expected = "active, pending or terminated";
                rejected(msg, mi, "Subscription-State", row(head, "Subscription-State"), expected)
            } else {
                Decision::Compliant
            };
            out.push(marks.charge(RuleId::NotifyEventAndState, msg, mi, decision));
        }
        out
    }
}

/// **RFC 6665 §4.2.2 — an active or pending state says how long it lasts.**
/// The `expires` parameter is the time left on the subscription; without it a
/// subscriber whose SUBSCRIBE forked cannot tell when the subscription lapses.
///
/// The occasion is one fresh NOTIFY the endpoint sent stating `active` or
/// `pending`; a NOTIFY whose state does not read opens none
/// ([`NotifyEventAndState`] judges it). Charges the sender, unless the NOTIFY
/// carries onward one it took.
pub struct SubscriptionStateExpires;

impl Obligation for SubscriptionStateExpires {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let mut marks = Marks::of(wire);
        let mut out = Vec::new();
        for (mi, msg, head) in fresh(wire, "NOTIFY") {
            let Some(head) = head else {
                let d = Decision::Undecidable("no header block at this vantage");
                out.push(charge(RuleId::SubscriptionStateExpires, msg, mi, d));
                continue;
            };
            let Some(state) = sniff::subscription_state(head) else { continue };
            if !(state.is("active") || state.is("pending")) {
                continue;
            }
            let decision = match state.param("expires") {
                None => absent(msg, mi, "Subscription-State;expires"),
                Some(v) if v.as_str().is_some_and(is_delta_seconds) => Decision::Compliant,
                Some(v) => rejected(
                    msg,
                    mi,
                    "Subscription-State;expires",
                    v.as_written().unwrap_or_default(),
                    "delta-seconds",
                ),
            };
            out.push(marks.charge(RuleId::SubscriptionStateExpires, msg, mi, decision));
        }
        out
    }
}

/// `delta-seconds = 1*DIGIT` (RFC 3261 §25.1).
fn is_delta_seconds(v: &str) -> bool {
    !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())
}

/// **RFC 3515 §2.4.7 — a refer subscription ends with a reason.** The final
/// NOTIFY of a refer subscription states `terminated` with `reason`
/// `noresource`; the rule asks that a reason be stated and leaves its value to
/// the tests of the sender that writes it.
///
/// The occasion is one fresh NOTIFY of the `refer` package the endpoint sent
/// stating `terminated`. Charges the sender, unless the NOTIFY carries onward
/// one it took.
pub struct ReferTerminatedReason;

impl Obligation for ReferTerminatedReason {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let mut marks = Marks::of(wire);
        let mut out = Vec::new();
        for (mi, msg, head) in fresh(wire, "NOTIFY") {
            let Some(head) = head else {
                let d = Decision::Undecidable("no header block at this vantage");
                out.push(charge(RuleId::ReferTerminatedReason, msg, mi, d));
                continue;
            };
            let Some(state) = sniff::subscription_state(head) else { continue };
            if !is_refer_event(head) || !state.is("terminated") {
                continue;
            }
            let stated =
                state.param("reason").and_then(|v| v.as_str()).is_some_and(|v| !v.is_empty());
            let decision = if stated {
                Decision::Compliant
            } else {
                absent(msg, mi, "Subscription-State;reason")
            };
            out.push(marks.charge(RuleId::ReferTerminatedReason, msg, mi, decision));
        }
        out
    }
}

/// **RFC 3515 §2.4.5 — a refer NOTIFY carries a sipfrag led by a
/// Status-Line.** The body reports the referenced request's progress as a
/// `message/sipfrag` (its parameters aside) whose first line is a SIP
/// Status-Line, closed by CRLF as RFC 3261 §7.2 writes one.
///
/// The occasion is one fresh NOTIFY of the `refer` package the endpoint sent.
/// A vantage that carried no body leaves it `Undecidable`. Charges the sender,
/// unless the NOTIFY carries onward one it took.
pub struct ReferNotifySipfrag;

impl Obligation for ReferNotifySipfrag {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let mut marks = Marks::of(wire);
        let mut out = Vec::new();
        for (mi, msg, head) in fresh(wire, "NOTIFY") {
            let finding = |d| charge(RuleId::ReferNotifySipfrag, msg, mi, d);
            let Some(head) = head else {
                out.push(finding(Decision::Undecidable("no header block at this vantage")));
                continue;
            };
            if !is_refer_event(head) {
                continue;
            }
            let Some(body) = msg.body.as_deref() else {
                out.push(finding(Decision::Undecidable("no body at this vantage")));
                continue;
            };
            let decision = if !sniff::has_header(head, "Content-Type") {
                absent(msg, mi, "Content-Type")
            } else if !sniff::content_type_is(head, "message/sipfrag") {
                rejected(msg, mi, "Content-Type", row(head, "Content-Type"), "message/sipfrag")
            } else if !sipfrag::begins_with_closed_status_line(body) {
                let first = &body[..body.len().min(64)];
                let value = String::from_utf8_lossy(first).escape_debug().to_string();
                rejected(msg, mi, "message/sipfrag body", value, "a Status-Line closed by CRLF")
            } else {
                Decision::Compliant
            };
            out.push(marks.charge(RuleId::ReferNotifySipfrag, msg, mi, decision));
        }
        out
    }
}

#[cfg(test)]
mod tests;
