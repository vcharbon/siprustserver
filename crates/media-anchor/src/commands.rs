//! The port's commands as the relay runs them, each answered and counted.

use std::sync::atomic::{AtomicU64, Ordering};

use b2bua::anchor::{
    AnchorCommand, AnchorSideId, Answer, Direction, MediaSource, NoticeAddress, SessionReport,
    SideReport, Tally, Unreachable,
};
use media_relay::{ExpectFarFailure, RelayHandle};
use media_relay_core::{ExpectFarError, FarAddress, Flow, Release, Side, Source};

use crate::session_id;

/// What the port counts.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    /// The commands the relay refused or could not take.
    pub(crate) refused: AtomicU64,
    /// The far addresses stated for a session the relay does not hold.
    pub(crate) not_held: AtomicU64,
    /// The sides told to have a party naming no address the relay can send
    /// to.
    pub(crate) unaddressed: AtomicU64,
}

/// What `relay` made of `command`, its session known by its name alone,
/// counted on `counters`: each command refused or not taken, each far
/// address of a session not held, and each side unaddressed.
pub(crate) async fn perform(
    relay: &RelayHandle,
    command: &AnchorCommand,
    counters: &Counters,
) -> Result<Answer, Unreachable> {
    let answer = match command {
        AnchorCommand::Far(far) => {
            let session = session_id::of(&far.session);
            let stated = FarAddress {
                rtp: far.rtp,
                rtcp: far.rtcp,
                direction: relay_direction(far.direction),
                source: relay_source(far.source),
            };
            let notices = far.notices.as_ref().map(NoticeAddress::as_str);
            match relay.expect_far_notifying(session, relay_side(far.side), stated, notices).await {
                Ok(_) => Ok(Answer::Taken),
                Err(ExpectFarFailure::Refused(ExpectFarError::NotHeld(_))) => {
                    counters.not_held.fetch_add(1, Ordering::Relaxed);
                    return Ok(Answer::NotHeld);
                }
                Err(ExpectFarFailure::Refused(refused)) => Ok(Answer::Refused(refused.to_string())),
                Err(ExpectFarFailure::Closed(closed)) => Err(Unreachable(closed.to_string())),
            }
        }
        AnchorCommand::Unaddressed(_) => {
            counters.unaddressed.fetch_add(1, Ordering::Relaxed);
            return Ok(Answer::Taken);
        }
        AnchorCommand::Release(release) => {
            match relay.release(session_id::of(&release.session)).await {
                Ok(Release::Released(report)) => Ok(Answer::Released(reported(&report))),
                Ok(Release::NotHeld) => return Ok(Answer::NotHeld),
                Err(closed) => Err(Unreachable(closed.to_string())),
            }
        }
    };
    if !matches!(answer, Ok(Answer::Taken | Answer::Released(_))) {
        counters.refused.fetch_add(1, Ordering::Relaxed);
    }
    answer
}

/// The B2BUA's report of the relay's `report`, its side A the caller's.
fn reported(report: &media_relay_core::SessionReport) -> SessionReport {
    let side = |side| {
        report.side(side).map(|s| SideReport {
            received: tally(s.counters.received),
            sent: tally(s.counters.sent),
        })
    };
    SessionReport { caller: side(Side::A), callee: side(Side::B) }
}

fn tally(flow: Flow) -> Tally {
    Tally { packets: flow.packets, bytes: flow.bytes }
}

/// The relay's direction of the B2BUA's `direction`, as the party states it.
fn relay_direction(direction: Direction) -> media_relay_core::Direction {
    match direction {
        Direction::SendRecv => media_relay_core::Direction::SendRecv,
        Direction::SendOnly => media_relay_core::Direction::SendOnly,
        Direction::RecvOnly => media_relay_core::Direction::RecvOnly,
        Direction::Inactive => media_relay_core::Direction::Inactive,
    }
}

/// The relay's source rule of the B2BUA's `source`.
fn relay_source(source: MediaSource) -> Source {
    match source {
        MediaSource::Stated => Source::Stated,
        MediaSource::Learned => Source::Learned,
    }
}

/// The relay side facing the B2BUA's side `side`.
fn relay_side(side: AnchorSideId) -> Side {
    match side {
        AnchorSideId::Caller => Side::A,
        AnchorSideId::Callee => Side::B,
    }
}
