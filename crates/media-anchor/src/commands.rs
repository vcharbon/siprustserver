//! The port's commands as the relay runs them, each answered and counted.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

use b2bua::anchor::{
    AnchorCommand, AnchorSideId, Answer, Direction, FarKeys, FarSecurity, MediaSource,
    NoticeAddress, SessionReport, SideReport, Tally, Unreachable,
};
use media_relay::{ExpectFarFailure, RelayClosed, RelayHandle, StatedKeys};
use media_relay_core::{ExpectFarError, FarAddress, Flow, Release, Side, Source};

use crate::session_id;

/// The port a side that carries nothing is stated at: any but 0 (RFC 863).
const DISCARD: u16 = 9;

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

/// What `relay`, `None` when none runs, made of `command`, its session known by
/// its name alone, counted on `counters`: each command refused or not taken, each far
/// address of a session not held, and each side unaddressed.
pub(crate) async fn perform(
    relay: Option<&RelayHandle>,
    command: &AnchorCommand,
    counters: &Counters,
) -> Result<Answer, Unreachable> {
    let Some(relay) = relay else {
        counters.refused.fetch_add(1, Ordering::Relaxed);
        return Err(Unreachable(RelayClosed.to_string()));
    };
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
            let side = relay_side(far.side);
            let answered = match &far.security {
                FarSecurity::Plain => {
                    relay.expect_far_notifying(session, side, stated, notices).await
                }
                FarSecurity::Secured(None) => {
                    relay.expect_secured_far(session, side, closing(), None, notices).await
                }
                FarSecurity::Secured(Some(keys)) => match stated_keys(keys) {
                    Ok(keys) => {
                        relay.expect_secured_far(session, side, stated, Some(keys), notices).await
                    }
                    Err(why) => {
                        counters.refused.fetch_add(1, Ordering::Relaxed);
                        return Ok(Answer::Refused(why.to_owned()));
                    }
                },
            };
            match answered {
                Ok(_) => Ok(Answer::Taken),
                Err(ExpectFarFailure::Refused(ExpectFarError::NotHeld(_))) => {
                    counters.not_held.fetch_add(1, Ordering::Relaxed);
                    return Ok(Answer::NotHeld);
                }
                Err(ExpectFarFailure::Closed(closed)) => Err(Unreachable(closed.to_string())),
                Err(refused) => Ok(Answer::Refused(refused.to_string())),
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

/// The far address of a side that carries nothing.
fn closing() -> FarAddress {
    FarAddress {
        rtp: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DISCARD),
        rtcp: None,
        direction: media_relay_core::Direction::Inactive,
        source: Source::Stated,
    }
}

/// `keys` as the relay is stated them, both being here and of the suite they
/// name.
fn stated_keys(keys: &FarKeys) -> Result<StatedKeys, &'static str> {
    let (party, ours) = keys.both().ok_or("a key of the side is not at hand")?;
    if [party, ours].iter().any(|key| key.suite().name() != keys.suite.name()) {
        return Err("a key of the side is of another suite");
    }
    Ok(StatedKeys { tag: keys.relay_tag, ours: ours.clone(), party: party.clone() })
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
pub(crate) fn relay_side(side: AnchorSideId) -> Side {
    match side {
        AnchorSideId::Caller => Side::A,
        AnchorSideId::Callee => Side::B,
    }
}
