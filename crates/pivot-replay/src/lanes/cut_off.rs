//! Whether a failed cell is the environment's: a party had no connection to send one of its
//! scripted messages on, and the system had done nothing wrong before it.
//!
//! A message no step states is the close's, sent once the script had failed: none excuses a
//! cell. A failure that says a thing did not come may be that message's doing. Any other is
//! the system's where what it names crossed before the message, or has no time of its own.

use std::collections::BTreeMap;

use pivot_schema::bundle::{Arrived, Dir, Failure, RecordedMessage, RunRfcAudit, RunVerdict};
use sip_net_testkit::RecordedSipEntry;

use super::{parties::Parties, sources};

/// The run's recording, by leg.
pub type Ladders = BTreeMap<String, Vec<RecordedMessage>>;

/// A scripted message that had no connection to go on.
pub struct CutOff {
    why: crate::Failure,
    at_us: u64,
}

impl CutOff {
    /// The first of `ladders` that had none on the wire `sent`, where `verdict` holds no
    /// fault of the system's before it.
    pub fn of(
        parties: &Parties,
        sent: &[RecordedSipEntry],
        ladders: &Ladders,
        verdict: &RunVerdict,
    ) -> Option<Self> {
        let scripted = ladders.values().flatten();
        let scripted = scripted.filter(|one| one.dir == Dir::Out && one.step.is_some());
        let unsent = scripted.filter_map(|one| {
            let copies = sent.iter().filter(|entry| entry.raw == one.wire());
            let why = copies.filter_map(|entry| parties.had_none_for(entry)).next()?;
            Some(Self { why, at_us: one.at_us })
        });
        let first = unsent.min_by_key(|one| one.at_us)?;
        let is_earlier = is_the_system_s(verdict, ladders, first.at_us);
        (!is_earlier).then_some(first)
    }

    /// Why the cell is the environment's; `None` where `audit` charges the system with a
    /// message that crossed before.
    pub fn environment(self, audit: &RunRfcAudit, ladders: &Ladders) -> Option<crate::Failure> {
        let RunRfcAudit::Audited { findings } = audit else { return Some(self.why) };
        let at_us = |leg: &str, seq| {
            let one = ladders.get(leg)?.iter().find(|one| one.seq == seq)?;
            Some(one.at_us)
        };
        let mut charged = findings.iter().filter(|finding| finding.gating);
        let is_earlier = charged.any(|finding| {
            let offending = finding.offending_message.as_ref();
            offending.and_then(|at| at_us(&at.leg, at.seq)).is_some_and(|at| at < self.at_us)
        });
        (!is_earlier).then_some(self.why)
    }
}

/// Whether the first failure of `verdict`, or one of where the system sends from, is the
/// system's whatever a message sent at `at_us` became.
fn is_the_system_s(verdict: &RunVerdict, ladders: &Ladders, at_us: u64) -> bool {
    let is_of_sources =
        |one: &Failure| matches!(one, Failure::CheckFailed { site, .. } if site == sources::SITE);
    if verdict.failures.iter().any(is_of_sources) {
        return true;
    }
    match verdict.failures.first() {
        None
        | Some(
            Failure::ExpectTimedOut { .. }
            | Failure::InviteUnanswered { .. }
            | Failure::FinalUnacknowledged { .. }
            | Failure::SettleTimedOut { .. }
            | Failure::FlowIncomplete { .. }
            | Failure::RetransmitCountMismatch { .. }
            | Failure::SendFailed { .. }
            | Failure::TransportClosed { .. }
            | Failure::RunStalled { .. },
        ) => false,
        Some(
            Failure::UnmatchedDatagram { leg, arrived, .. }
            | Failure::UnexpectedDatagram { leg, arrived, .. }
            | Failure::DatagramAfterFlow { leg, arrived }
            | Failure::CopyOverConnection { leg, arrived },
        ) => {
            let ladder = ladders.get(leg).map(Vec::as_slice).unwrap_or_default();
            let mut of_kind = ladder.iter().filter(|one| one.step.is_none() && is(one, arrived));
            of_kind.next().is_none_or(|one| one.at_us < at_us)
        }
        Some(other) => {
            let mut ladder = ladders.values().flatten();
            let at =
                ladder.find(|one| other.step().is_some() && one.step.as_deref() == other.step());
            at.is_none_or(|one| one.at_us < at_us)
        }
    }
}

/// Whether `message` is one that came and reads as `arrived`.
fn is(message: &RecordedMessage, arrived: &Arrived) -> bool {
    let start = match arrived {
        Arrived::Request { method, .. } => format!("{method} "),
        Arrived::Response { status, .. } => format!("SIP/2.0 {status} "),
        Arrived::Unreadable => String::new(),
    };
    message.dir == Dir::In && message.wire().starts_with(start.as_bytes())
}

#[cfg(test)]
#[path = "cut_off_tests.rs"]
mod tests;
