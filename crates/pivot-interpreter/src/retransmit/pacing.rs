//! Pacing: the ladder a class of message rides, and how many rungs of it fit
//! a window (RFC 3261 §17, RFC 3262 §3, on [`sip_retransmit::Schedule`]).

use std::time::Duration;

use sip_message::sniff;
use sip_retransmit::{Class, Schedule};

/// 64·T1 (§17.2.1 Timer H): the transaction envelope, past which no rung is
/// owed. What the audit COUNTS to — a bound on the walk, distinct from the
/// give-up a class's schedule carries, which is what a SUT SENDS to.
const ENVELOPE: Duration = Duration::from_millis(32_000);
/// The rung [`rungs_within`] stops counting at. The envelope is 64·T1 = 32 s
/// (§6.9) and the slowest ladder inside it caps at T2, so no ladder anyone
/// counts reaches here; it bounds the walk, it does not shape it.
const MAX_RUNGS: u32 = 64;

/// The schedule a scripted `send` step paces its ladder by, or why it has
/// none.
///
/// The document's own gaps where it states them (§6.9), one per rung: a
/// captured platform's ladder need not be the RFC's — an implementation may
/// configure any T1 (RFC 3261 §17.1.1.1) — and a fraction of T1 of error is
/// enough to put a reliable provisional's rung on the far side of the PRACK
/// that ends it, which is a sequence the capture never held. A count longer than the
/// stated gaps repeats the last one ([`Schedule::exact`]), so a malformed
/// document paces steadily rather than falling back onto a class it never
/// chose.
///
/// Otherwise the RFC's own schedule for the class the datagram rides
/// ([`class_of`]). A class that rides no timer of its own is REFUSED by name
/// rather than paced by a default nobody wrote down (§14): an ACK is re-sent
/// once per 2xx received, an unreliable provisional at the transaction user's
/// discretion, a non-INVITE final only on a repeat of its request — except on
/// an auto ACK step, whose count [`super::DrawnAcks`] draws from the wire instead of
/// pacing (§6.3). A document that stated the gaps has answered the objection,
/// whatever the class.
pub fn schedule_of(wire: &[u8], measured: &[u64]) -> Result<Schedule, String> {
    if !measured.is_empty() {
        let gaps: Vec<Duration> = measured.iter().map(|ms| Duration::from_millis(*ms)).collect();
        return Ok(Schedule::exact(&gaps, None));
    }
    match class_of(wire) {
        Some(class) => Ok(Schedule::rfc(class)),
        None => Err(no_timer_of_its_own(wire)),
    }
}

/// The retransmission class the RFC puts on whoever emitted `raw`, read off the
/// datagram alone — the obligation a ladder the SUT paced and this side only
/// counted is held to. `None` where the class rides no timer of its own and its
/// repeats are DRAWN by the wire instead: an ACK, an unreliable provisional,
/// and a non-INVITE final — §17.2.2 re-sends that one only when a
/// retransmission of the request arrives, so its count is the request's, not a
/// timer's.
pub fn class_of(raw: &[u8]) -> Option<Class> {
    if sniff::is_response(raw) {
        let status = sniff::resp_status(raw)?;
        if status < 200 {
            return sniff::rseq_of(raw).map(|_| Class::ReliableProvisional);
        }
        if sniff::cseq_method_label(raw) != "INVITE" {
            return None;
        }
        return Some(if status < 300 { Class::Final2xx } else { Class::InviteServerFinal });
    }
    match sniff::req_method(raw)?.as_str() {
        "ACK" => None,
        "INVITE" => Some(Class::InviteClient),
        "CANCEL" => Some(Class::CancelClient),
        _ => Some(Class::NonInviteClient),
    }
}

/// The schedule an EXPECT-side ladder is counted against: the RFC's for the
/// class the SUT owes, or [`Schedule::once`] where the class rides no timer of
/// its own — an emitter that owes no rung is not one paced by a default.
pub(super) fn pacing_of(raw: &[u8]) -> Schedule {
    class_of(raw).map_or_else(Schedule::once, Schedule::rfc)
}

/// Why `raw` has no ladder of its own, in the RFC's words.
fn no_timer_of_its_own(raw: &[u8]) -> String {
    if sniff::is_response(raw) {
        return match sniff::resp_status(raw) {
            Some(status) if status >= 200 => format!(
                "a {status} final to a {} retransmits on no timer of its own — RFC 3261 \
                 §17.2.2 re-sends it only when a retransmission of the request arrives, so \
                 its count is the request's, never paced; state `retransmit_intervals_ms` \
                 to pace it as the capture did, or drop `retransmits`",
                sniff::cseq_method_label(raw)
            ),
            Some(status) => format!(
                "an unreliable {status} provisional retransmits on no timer of its own; \
                 RFC 3262 §3 paces a RELIABLE one, and this response carries no RSeq"
            ),
            None => "a response with no status line rides no ladder".into(),
        };
    }
    match sniff::req_method(raw).as_deref() {
        Some("ACK") => "an ACK retransmits on no timer of its own — the core sends one per 2xx \
                        received (RFC 3261 §13.2.2.4), so its count is drawn by an `auto` step \
                        marking its transaction with `cseq`, never paced"
            .into(),
        _ => "a request with no request line rides no ladder".into(),
    }
}

/// How many rungs `schedule` puts on the wire inside `dwell`, rung 1 being the
/// first repeat: every rung whose cumulative wait falls strictly before the
/// closer that ends the ladder.
///
/// Bounded by the transaction envelope: past 64·T1 the transaction is gone
/// (§17.2.1 Timer H), so a ladder nothing closed inside it stops there rather
/// than counting rungs nobody owes. A schedule with no such rung — [`Schedule::once`]
/// — counts none.
pub fn rungs_within(schedule: &Schedule, dwell: Duration) -> u32 {
    let bound = dwell.min(ENVELOPE);
    let mut cumulative = Duration::ZERO;
    for n in 1..=MAX_RUNGS {
        let Some(wait) = schedule.interval(n) else {
            return n - 1;
        };
        if wait.is_zero() {
            return n - 1;
        }
        cumulative += wait;
        if cumulative >= bound {
            return n - 1;
        }
    }
    MAX_RUNGS
}
