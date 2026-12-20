//! The floor RFC 4028 puts under the session interval: no `Session-Expires`
//! below the `Min-SE` its request states, no `Min-SE` below 90 seconds. ONE
//! obligation, charging the endpoint that SENT the message:
//!
//!   - [`SessionExpiresAtLeastMinSe`] (§4, §5, §7.1, §9) — a request's
//!     interval is at least its `Min-SE` (90 where absent), a `Min-SE` in a
//!     request or a 422 is at least 90, a 2xx's interval is at least its
//!     request's `Min-SE` (or 90), and a 422 carries `Min-SE`.
//!
//! **The occasion is one FRESH message the endpoint emitted** that states the
//! timer: a request carrying `Session-Expires` or `Min-SE`, a 422, or a 2xx
//! carrying `Session-Expires`. A retransmission is the same act again.
//!
//! **A response the emitter took on another call and passes on is
//! `Undecidable`**: a back-to-back UA relaying a callee's 2xx or 422 states
//! the callee's interval, not its own. A request has no such escape: the
//! endpoint that sends it states its own floor.
//!
//! Every fact is read off the message's own bytes (`sip_message::sniff`); a
//! 2xx is weighed against the request of its transaction as this vantage saw
//! it.

use sip_message::generators::MIN_SESSION_INTERVAL;
use sip_message::sniff::{self, IntervalRow};

use crate::verdict::{Decision, Evidence, Finding, RuleId};
use crate::wire::{Kind, Msg, WireView};

use super::charge::charge;
use super::correlation::Parties;
use super::Obligation;

crate::registry::rules! {
    /// RFC 4028 §4, §5, §7.1, §9: a request's Session-Expires is at least its Min-SE (90 when
    /// absent), a Min-SE in a request or a 422 is at least 90, a 2xx's Session-Expires is at least
    /// its request's Min-SE (or 90), and a 422 carries Min-SE. Charges the sender; a response it
    /// took on another call and passes on is undecidable.
    SessionExpiresAtLeastMinSe = "session-expires-at-least-min-se", relayable;
}

/// What one message's timer rows owe.
enum Owed {
    /// The verdict stands on the message alone.
    Decided(Decision),
    /// A response whose verdict is a breach, unless the emitter passes it on
    /// from another call; the row the breach reads, `None` for an absent one.
    Breach(Evidence, Option<String>),
}

/// **RFC 4028 §4, §5, §7.1, §9 — the session interval stays at or above its
/// floor.** A `Min-SE` states the smallest interval a session may use and is
/// never below 90 seconds (§5); a UAC asks no interval below it (§7.1), a
/// proxy raises one that is (§8.1), and a UAS answers with none below it
/// (§9). The 422 that refuses an interval states the floor it asks for (§6).
///
/// The occasion is ONE fresh message the endpoint SENT that states the timer
/// (module doc). Charges that endpoint. A row no reader accepts settles
/// nothing (`Undecidable`); a 2xx whose request this vantage did not carry
/// is weighed against the 90-second minimum alone.
pub struct SessionExpiresAtLeastMinSe;

impl Obligation for SessionExpiresAtLeastMinSe {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let parties = Parties::of(wire.msgs);
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            if msg.repeat {
                continue;
            }
            let Some(head) = msg.head.as_deref() else { continue };
            let owed = match msg.kind {
                Kind::Request { .. } => request_owes(msg, mi, head),
                Kind::Response { status: 422 } => refusal_owes(msg, mi, head),
                Kind::Response { status } if (200..300).contains(&status) => {
                    answer_owes(wire, msg, mi, head)
                }
                Kind::Response { .. } => None,
            };
            let decision = match owed {
                None => continue,
                Some(Owed::Decided(decision)) => decision,
                Some(Owed::Breach(_, row)) if passed_on(wire, &parties, mi, row.as_deref()) => {
                    Decision::Undecidable(
                        "the emitter passes on a response it took on another call",
                    )
                }
                Some(Owed::Breach(evidence, _)) => Decision::Violated(evidence),
            };
            out.push(charge(RuleId::SessionExpiresAtLeastMinSe, msg, mi, decision));
        }
        out
    }
}

/// A request's rows: its `Min-SE` at least 90, its interval at least its
/// floor. `None` for a request stating neither.
fn request_owes(msg: &Msg, mi: usize, head: &[u8]) -> Option<Owed> {
    let min_se = sniff::min_se(head);
    let interval = sniff::session_expires(head);
    if min_se.is_none() && interval.is_none() {
        return None;
    }
    if let Some(row) = &min_se {
        match row.seconds {
            None => return Some(unreadable()),
            Some(s) if s < MIN_SESSION_INTERVAL => {
                return Some(Owed::Decided(Decision::Violated(below(msg, mi, "Min-SE", row, 90))))
            }
            Some(_) => {}
        }
    }
    let floor = floor_of(min_se.as_ref());
    let decision = match interval {
        None => Decision::Compliant,
        Some(IntervalRow { seconds: None, .. }) => return Some(unreadable()),
        Some(row) if row.seconds.is_some_and(|s| s < floor) => {
            Decision::Violated(below(msg, mi, "Session-Expires", &row, floor))
        }
        Some(_) => Decision::Compliant,
    };
    Some(Owed::Decided(decision))
}

/// A 422's `Min-SE`: present, and at least 90 (RFC 4028 §5, §6).
fn refusal_owes(msg: &Msg, mi: usize, head: &[u8]) -> Option<Owed> {
    let Some(row) = sniff::min_se(head) else {
        let absent = Evidence::RequiredHeaderAbsent {
            absent_msg: mi,
            absent_hop: msg.hop,
            absent_ts_us: msg.at_us,
            on: "422".to_string(),
            header: "Min-SE".to_string(),
        };
        return Some(Owed::Breach(absent, None));
    };
    Some(match row.seconds {
        None => unreadable(),
        Some(s) if s < MIN_SESSION_INTERVAL => {
            Owed::Breach(below(msg, mi, "Min-SE", &row, 90), Some(row.row))
        }
        Some(_) => Owed::Decided(Decision::Compliant),
    })
}

/// A 2xx's interval: at least the `Min-SE` of the request it answers, 90
/// where that request stated none or this vantage did not carry it (RFC 4028
/// §9). `None` for a 2xx stating no interval.
fn answer_owes(wire: &WireView<'_>, msg: &Msg, mi: usize, head: &[u8]) -> Option<Owed> {
    let row = sniff::session_expires(head)?;
    let Some(seconds) = row.seconds else { return Some(unreadable()) };
    let request = answered_request(wire, msg, mi);
    let floor = floor_of(request.and_then(|r| r.head.as_deref()).and_then(sniff::min_se).as_ref());
    if seconds >= floor {
        return Some(Owed::Decided(Decision::Compliant));
    }
    let evidence = below(msg, mi, "Session-Expires", &row, floor);
    Some(Owed::Breach(evidence, Some(row.row)))
}

/// The request `msg` answers: the last request of its transaction (Call-ID,
/// CSeq, method, top-Via branch) this vantage carried before it.
fn answered_request<'w>(wire: &WireView<'w>, msg: &Msg, mi: usize) -> Option<&'w Msg> {
    wire.msgs.get(..mi)?.iter().rev().find(|r| {
        matches!(r.kind, Kind::Request { .. })
            && r.call_id == msg.call_id
            && r.cseq == msg.cseq
            && r.cseq_method == msg.cseq_method
            && r.via_branch == msg.via_branch
    })
}

/// The floor a `Min-SE` row names: its seconds, read as 90 where absent,
/// unreadable or below 90 (RFC 4028 §5).
fn floor_of(min_se: Option<&IntervalRow>) -> u32 {
    min_se.and_then(|r| r.seconds).map_or(MIN_SESSION_INTERVAL, |s| s.max(MIN_SESSION_INTERVAL))
}

fn unreadable() -> Owed {
    Owed::Decided(Decision::Undecidable("a session-timer row no reader accepts"))
}

/// The breach of `header`'s `row` stating less than `floor` seconds.
fn below(msg: &Msg, mi: usize, header: &str, row: &IntervalRow, floor: u32) -> Evidence {
    Evidence::HeaderValueRejected {
        rejected_msg: mi,
        rejected_hop: msg.hop,
        rejected_ts_us: msg.at_us,
        on: match &msg.kind {
            Kind::Request { method } => method.clone(),
            Kind::Response { status } => status.to_string(),
        },
        header: header.to_string(),
        value: row.row.clone(),
        expected: format!("at least {floor} seconds"),
    }
}

/// Whether the response at `mi` is one its emitter passes on: before it, a
/// socket the emitter holds on its call took, on another call, a response of
/// the same status stating the same row (`None`: stating none) of the header
/// the breach reads.
fn passed_on(wire: &WireView<'_>, parties: &Parties<'_>, mi: usize, row: Option<&str>) -> bool {
    let Some(msg) = wire.msgs.get(mi) else { return false };
    let held = parties.held_on(&msg.call_id, &msg.src);
    let read = |m: &Msg| {
        let head = m.head.as_deref()?;
        let row = match m.status()? {
            422 => sniff::min_se(head),
            _ => sniff::session_expires(head),
        };
        Some(row.map(|r| r.row))
    };
    let mine = Some(row.map(str::to_string));
    wire.msgs.get(..mi).unwrap_or_default().iter().any(|m| {
        m.call_id != msg.call_id
            && m.status() == msg.status()
            && (m.dst == msg.src || held.contains(&m.dst.as_str()))
            && read(m) == mine
    })
}

#[cfg(test)]
mod tests;
