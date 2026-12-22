//! A service deadline shorter than the takeover time may expire during an
//! unannounced kill (ADR-0055 §11): the service's timer runs on no node
//! between the kill and the takeover, and the answer it waited for may reach
//! the survivor only on its sender's next retransmission. A cell is compared
//! with the uncut run only up to the deadline's instant, and its parties may
//! drop their goals, only when the capture shows such a deadline fire: due
//! inside that span with its request unanswered, and the survivor sending
//! the deadline's own message ([`Gives`]) at the instant it fires. The call
//! then ends or continues cleanly, as every other rule of the cell judges.
//!
//! A deadline is read from the first send of its request. One the dead
//! primary armed at a turn whose request never left it was armed before the
//! strike: the survivor sends that request first, at the takeover, and the
//! deadline is due by then when the strike plus its length is. A deadline
//! armed at a turn's start is read from its request a few ms late, which
//! [`AT_ITS_INSTANT`] absorbs.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::time::Duration;

use sip_message::Method;
use sip_net_testkit::{CaptureIndex, Captured, RecordedSipEntry};

use super::parties::ALICE;
use super::SweepShape;
use crate::cluster::Cluster;
use crate::incident::Incident;

/// The longest interval between two retransmissions of a 2xx to an INVITE
/// (RFC 3261 §13.3.1.4, T2): the survivor hears the answer a dead worker
/// lost at most this long after it takes the call over.
const T2: Duration = Duration::from_secs(4);

/// How far from the instant a deadline fires its own message may leave: the
/// turn that armed it ran a few ms before its request left, and the turn
/// that fires it may consult a service first.
const AT_ITS_INSTANT: Duration = Duration::from_millis(20);

/// The message a deadline sends when it expires, which the cell's departure
/// from the uncut run comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gives {
    /// A final non-2xx response to the caller's INVITE.
    CallerFinal,
    /// A 180 to the caller's INVITE.
    CallerRinging,
    /// A request of this method, as a transfer reports its outcome to the
    /// transferor (a NOTIFY, an INFO), sent as a leg fails. For a deadline
    /// armed at a dialled INVITE, that INVITE's leg: the survivor CANCELs it
    /// then, or it never rang and the survivor ends it afterwards, by a
    /// CANCEL or by the ACK and BYE of its late 2xx. For one armed at the
    /// caller's re-INVITE, a third leg, which the survivor BYEs then with no
    /// final to the re-INVITE taken: the caller and the reported leg stay up.
    Request(Method),
}

/// The request a deadline is armed at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArmedAt {
    /// An INVITE starting a dialog.
    Dial,
    /// An INVITE inside the caller's dialog (RFC 3261 §14).
    CallerReInvite,
    /// An in-dialog request of this method, not an INVITE.
    InDialog(Method),
}

impl ArmedAt {
    fn method(&self) -> &Method {
        match self {
            ArmedAt::Dial | ArmedAt::CallerReInvite => &Method::Invite,
            ArmedAt::InDialog(method) => method,
        }
    }

    /// Whether `m` is a request of this kind, the caller's dialog being
    /// `caller_call_id`.
    fn is(&self, m: &Captured, caller_call_id: Option<&str>) -> bool {
        m.method() == Some(self.method())
            && match self {
                ArmedAt::Dial => m.to_tag.is_none(),
                ArmedAt::CallerReInvite => {
                    m.to_tag.is_some() && caller_call_id == Some(m.call_id.as_str())
                }
                ArmedAt::InDialog(method) => *method != Method::Invite,
            }
    }
}

/// A deadline a call's service arms at a request the B2BUA sends.
#[derive(Clone, Debug)]
pub struct ServiceDeadline {
    pub armed_at: ArmedAt,
    pub after: Duration,
    /// What it sends when it expires, any one of.
    pub gives: &'static [Gives],
}

/// Whether `incident` may let a service deadline expire unserved: only an
/// unannounced kill leaves the call on no node until its detection.
pub(super) fn may_expire_in(incident: Incident) -> bool {
    incident == Incident::PrimaryKilledUnannounced
}

/// When the first of `shape`'s deadlines to fire in the takeover of the
/// primary at `primary`, struck at `struck_ms`, fired in `cluster`'s capture
/// ([`fired_in_the_takeover`]); `None` when none did.
pub(super) fn first_expired(
    shape: &dyn SweepShape,
    cluster: &Cluster,
    primary: SocketAddr,
    struck_ms: u64,
) -> Option<u64> {
    let workers: Vec<_> = cluster.workers.iter().map(|w| w.sip_addr()).collect();
    let at = Takeover {
        workers: &workers,
        struck: primary,
        proxy: cluster.proxy.addr(),
        caller: ALICE.parse().expect("the caller's address"),
        struck_ms,
    };
    let capture = CaptureIndex::new(cluster.fh.sip_entries());
    shape.service_deadlines().iter().filter_map(|d| fired_in_the_takeover(&capture, &at, d)).min()
}

/// The nodes and instants of one takeover, as a deadline's judge reads them.
pub(super) struct Takeover<'a> {
    pub workers: &'a [SocketAddr],
    /// The killed primary.
    pub struck: SocketAddr,
    pub proxy: SocketAddr,
    pub caller: SocketAddr,
    pub struck_ms: u64,
}

impl Takeover<'_> {
    /// Whether `e` is a worker's send through the proxy.
    fn sent_by_a_worker(&self, e: &RecordedSipEntry) -> bool {
        e.to == self.proxy && self.workers.contains(&e.from)
    }

    /// Whether `e` is a send of a worker that survived the strike, after it.
    fn sent_by_a_survivor(&self, e: &RecordedSipEntry) -> bool {
        self.sent_by_a_worker(e) && e.from != self.struck && e.sent_ms >= self.struck_ms
    }
}

/// Whether `deadline` fired in the takeover `at` read from `capture`: armed
/// at a request whose first send was the dead primary's before the strike,
/// or the survivor's at the takeover (armed before the strike, then); due in
/// [strike, takeover + T2] with no final to that request taken by a worker
/// before; and the survivor sending one of its [`Gives`], the first of its
/// kind, within [`AT_ITS_INSTANT`] of the instant it fires: when due, or at
/// the takeover when due before it. An answer is taken at the first send of
/// the worker it was delivered to from then on, the turn that took it having
/// left; one whose worker died first ended nothing. The instant the first
/// such deadline fired; `None` when none did, or no worker took over.
pub(super) fn fired_in_the_takeover(
    capture: &CaptureIndex,
    at: &Takeover<'_>,
    deadline: &ServiceDeadline,
) -> Option<u64> {
    let takeover_ms =
        capture.iter().find(|(_, e, _)| at.sent_by_a_survivor(e)).map(|(_, e, _)| e.sent_ms)?;
    let span = at.struck_ms..=takeover_ms.saturating_add(millis(T2));
    let answered = answers_taken(capture, at, deadline.armed_at.method());
    let caller_call_id = capture
        .iter()
        .find(|(_, e, m)| e.from == at.caller && m.method() == Some(&Method::Invite))
        .map(|(_, _, m)| m.call_id.as_str());
    let mut first_sends = HashMap::new();
    for (_, e, m) in capture.iter() {
        if at.sent_by_a_worker(e) && deadline.armed_at.is(m, caller_call_id) {
            first_sends.entry((m.call_id.as_str(), m.cseq)).or_insert((e, m));
        }
    }
    first_sends
        .values()
        .filter_map(|&(e, m)| {
            let due = due(e, at, takeover_ms, deadline.after)?;
            let unanswered = answered.get(&(m.call_id.as_str(), m.cseq)).is_none_or(|&a| a > due);
            let fires = due.max(takeover_ms);
            let failed = match deadline.armed_at {
                ArmedAt::CallerReInvite => given_up(capture, at, m, around(fires)),
                ArmedAt::Dial | ArmedAt::InDialog(_) => Failed::Armed(
                    cancelled(capture, at, m, around(fires))
                        || (!rang_before(capture, at, m, fires)
                            && ended_after(capture, at, m, before_it_fired(fires))),
                ),
            };
            let gives = Gave { caller_call_id, failed };
            (unanswered
                && span.contains(&due)
                && gave(capture, at, &gives, deadline.gives, around(fires)))
            .then_some(fires)
        })
        .min()
}

/// What a deadline's own message is read against: the caller's dialog, and
/// what failed at its instant ([`Gives::Request`]).
struct Gave<'c> {
    caller_call_id: Option<&'c str>,
    failed: Failed<'c>,
}

/// The legs that failed as a deadline fired.
enum Failed<'c> {
    /// Whether the leg it is armed on did.
    Armed(bool),
    /// The Call-IDs of the legs ended, by a re-INVITE's deadline, while the
    /// re-INVITEd one, `kept`, stayed up: none when it did not fire.
    Others { kept: &'c str, ended: Vec<&'c str> },
}

impl Failed<'_> {
    /// Whether a report on the dialog `call_id` tells of such a leg.
    fn reported_on(&self, call_id: &str) -> bool {
        match self {
            Failed::Armed(failed) => *failed,
            Failed::Others { kept, ended } => {
                !ended.is_empty() && *kept != call_id && !ended.contains(&call_id)
            }
        }
    }
}

/// The legs a survivor sent a BYE on within `instants` as it gave the
/// re-INVITE `armed` up: none when it ended the re-INVITEd leg too, or was
/// sent a final to the re-INVITE before the first of those BYEs.
fn given_up<'c>(
    capture: &'c CaptureIndex,
    at: &Takeover<'_>,
    armed: &'c Captured,
    instants: RangeInclusive<u64>,
) -> Failed<'c> {
    let byes: Vec<_> = capture
        .iter()
        .filter(|(_, e, m)| {
            at.sent_by_a_survivor(e)
                && instants.contains(&e.sent_ms)
                && m.method() == Some(&Method::Bye)
        })
        .map(|(_, e, m)| (e.sent_ms, m.call_id.as_str()))
        .collect();
    let first = byes.iter().map(|(sent_ms, _)| *sent_ms).min();
    let answered = capture.iter().any(|(_, e, m)| {
        e.delivered
            && e.to != at.struck
            && at.workers.contains(&e.to)
            && first.is_some_and(|bye| e.sent_ms < bye)
            && m.status().is_some_and(|s| s >= 200)
            && m.cseq_method == Method::Invite
            && m.call_id == armed.call_id
            && m.cseq == armed.cseq
    });
    let kept = armed.call_id.as_str();
    let ended: Vec<_> = byes.into_iter().map(|(_, call_id)| call_id).collect();
    let given_up = !answered && !ended.contains(&kept);
    Failed::Others { kept, ended: if given_up { ended } else { Vec::new() } }
}

/// Whether a survivor CANCELed the INVITE `armed` within `instants`: the
/// leg the deadline armed failed.
fn cancelled(
    capture: &CaptureIndex,
    at: &Takeover<'_>,
    armed: &Captured,
    instants: RangeInclusive<u64>,
) -> bool {
    capture.iter().any(|(_, e, m)| {
        at.sent_by_a_survivor(e)
            && instants.contains(&e.sent_ms)
            && m.method() == Some(&Method::Cancel)
            && m.call_id == armed.call_id
            && m.cseq == armed.cseq
    })
}

/// Whether a survivor ended the leg of the INVITE `armed` from the instant
/// `from` on: it CANCELed that INVITE, or it ACKed the INVITE's 2xx and then
/// sent a BYE on the leg.
fn ended_after(capture: &CaptureIndex, at: &Takeover<'_>, armed: &Captured, from: u64) -> bool {
    let mut acked = false;
    capture.iter().any(|(_, e, m)| {
        let on_the_leg =
            at.sent_by_a_survivor(e) && e.sent_ms >= from && m.call_id == armed.call_id;
        match m.method() {
            Some(Method::Cancel) => on_the_leg && m.cseq == armed.cseq,
            Some(Method::Ack) => {
                acked |= on_the_leg && m.cseq == armed.cseq;
                false
            }
            Some(Method::Bye) => on_the_leg && acked,
            _ => false,
        }
    })
}

/// Whether a worker was delivered a provisional to the INVITE `armed` before
/// `fires`: only then may the leg be CANCELed at once (RFC 3261 §9.1); one
/// with no provisional fails only when the survivor ends it later
/// ([`ended_after`]).
fn rang_before(capture: &CaptureIndex, at: &Takeover<'_>, armed: &Captured, fires: u64) -> bool {
    capture.iter().any(|(_, e, m)| {
        e.delivered
            && at.workers.contains(&e.to)
            && e.sent_ms < fires
            && m.status().is_some_and(|s| s < 200)
            && m.cseq_method == Method::Invite
            && m.call_id == armed.call_id
            && m.cseq == armed.cseq
    })
}

/// When the deadline armed at the request `e` is due: its send plus `after`
/// for the dead primary's send before the strike; for the survivor's send at
/// the takeover, the latest it can be, the strike plus `after`, and only
/// when that is before the takeover. `None` for any other send.
fn due(e: &RecordedSipEntry, at: &Takeover<'_>, takeover_ms: u64, after: Duration) -> Option<u64> {
    if e.from == at.struck && e.sent_ms <= at.struck_ms {
        return Some(e.sent_ms.saturating_add(millis(after)));
    }
    let at_the_takeover = e.sent_ms <= takeover_ms.saturating_add(millis(AT_ITS_INSTANT));
    let latest = at.struck_ms.saturating_add(millis(after));
    (e.from != at.struck && at_the_takeover && latest < takeover_ms).then_some(latest)
}

/// The last instant before a deadline that `fired` could have sent its own
/// message: what precedes it is the call as the uncut run had it.
pub(super) fn before_it_fired(fired: u64) -> u64 {
    fired.saturating_sub(millis(AT_ITS_INSTANT))
}

/// The instants within [`AT_ITS_INSTANT`] of `fires`.
fn around(fires: u64) -> RangeInclusive<u64> {
    let slack = millis(AT_ITS_INSTANT);
    fires.saturating_sub(slack)..=fires.saturating_add(slack)
}

/// When a worker took the first final to each `method` request it sent, by
/// Call-ID and CSeq ([`fired_in_the_takeover`]).
fn answers_taken<'c>(
    capture: &'c CaptureIndex,
    at: &Takeover<'_>,
    method: &Method,
) -> HashMap<(&'c str, u32), u64> {
    let mut taken: HashMap<(&str, u32), u64> = HashMap::new();
    for (_, e, m) in capture.iter() {
        let final_answer = m.status().is_some_and(|s| s >= 200) && m.cseq_method == *method;
        if !(final_answer && e.delivered && at.workers.contains(&e.to)) {
            continue;
        }
        let left = capture
            .iter()
            .find(|(_, s, _)| at.sent_by_a_worker(s) && s.from == e.to && s.sent_ms >= e.sent_ms)
            .map(|(_, s, _)| s.sent_ms);
        if let Some(left) = left {
            let first = taken.entry((m.call_id.as_str(), m.cseq)).or_insert(left);
            *first = (*first).min(left);
        }
    }
    taken
}

/// Whether a survivor sent one of `gives` within `instants`, the first
/// message of its kind any worker sent: a deadline's own message is no
/// copy of one the dead primary had sent.
fn gave(
    capture: &CaptureIndex,
    at: &Takeover<'_>,
    against: &Gave<'_>,
    gives: &[Gives],
    instants: RangeInclusive<u64>,
) -> bool {
    let sent_by_workers: Vec<_> =
        capture.iter().filter(|(_, e, _)| at.sent_by_a_worker(e)).map(|(_, e, m)| (e, m)).collect();
    sent_by_workers.iter().enumerate().any(|(k, (e, m))| {
        let same_kind = |(_, o): &(&RecordedSipEntry, &Captured)| {
            o.call_id == m.call_id && o.cseq == m.cseq && o.kind == m.kind
        };
        at.sent_by_a_survivor(e)
            && instants.contains(&e.sent_ms)
            && gives.iter().any(|g| is(g, m, against))
            && !sent_by_workers[..k].iter().any(same_kind)
    })
}

/// Whether `m` is the message `gives` names: a final failure or a 180 on
/// the caller's dialog, or a report request sent as a leg failed.
fn is(gives: &Gives, m: &Captured, against: &Gave<'_>) -> bool {
    let to_the_caller =
        against.caller_call_id == Some(m.call_id.as_str()) && m.cseq_method == Method::Invite;
    match gives {
        Gives::CallerFinal => to_the_caller && m.status().is_some_and(|s| s >= 300),
        Gives::CallerRinging => to_the_caller && m.status() == Some(180),
        Gives::Request(method) => {
            m.method() == Some(method) && against.failed.reported_on(&m.call_id)
        }
    }
}

/// `d` in whole milliseconds, saturating.
fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[path = "service_deadline_tests.rs"]
mod tests;
