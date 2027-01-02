//! A session's release: a `delete`, and the report its reply gives.

use b2bua::anchor::{
    Answer, Reported, RtpStatistics, SessionReport, SideReport, SideStatistics, SourceStatistics,
    StreamStatistics, Tally, Unreachable,
};
use rtpengine_ng::bencode::DecodeError;
use rtpengine_ng::frame::{Frame, FrameError};
use rtpengine_ng::heard::{heard, Heard};
use rtpengine_ng::reply::{self, Count, Outcome, Statistics, TagStatistics, NOT_FOUND};
use rtpengine_ng::{Request, Slot};

use crate::counters::Counters;
use crate::port::RtpenginePort;

impl RtpenginePort {
    pub(crate) async fn release(&self, session: &str) -> Result<Answer, Unreachable> {
        self.releasing(session);
        let raw = self.command(session, Slot::Release, &Request::delete(session)).await?;
        let frame = released_frame(&raw).map_err(|e| self.unreadable(e.to_string()))?;
        let outcome = reply::outcome(&frame.body).map_err(|e| self.unreadable(e.to_string()))?;
        let answer = match outcome {
            Outcome::Ok { warning: Some(NOT_FOUND) } if !reply::has_statistics(&frame.body) => {
                Answer::NotHeld
            }
            Outcome::Ok { .. } if !reply::has_statistics(&frame.body) => {
                Answer::Released(SessionReport::default())
            }
            Outcome::Ok { .. } if reply::statistics_passed(&frame.body) => {
                Counters::bump(&self.counters.reports_unread);
                Answer::Released(SessionReport::default())
            }
            Outcome::Ok { .. } => {
                let statistics =
                    reply::statistics(&frame.body).map_err(|e| self.unreadable(e.to_string()))?;
                Answer::Released(report_of(&statistics, heard(&frame.body)))
            }
            Outcome::Error(reason) | Outcome::LoadLimit(reason) => {
                Answer::Refused(reason.to_owned())
            }
            Outcome::Pong => return Err(self.unreadable("a pong".to_owned())),
        };
        match answer {
            Answer::Released(_) => {
                Counters::bump(&self.counters.released);
                self.let_go(session);
            }
            Answer::NotHeld => {
                Counters::bump(&self.counters.refused);
                self.let_go(session);
            }
            Answer::Refused(_) | Answer::Taken => Counters::bump(&self.counters.refused),
        }
        Ok(answer)
    }

    /// The release of `session` is asked, or given up
    /// ([`Sessions::releasing`](crate::sessions::Sessions::releasing)).
    pub(crate) fn releasing(&self, session: &str) {
        self.sessions(|sessions| sessions.releasing(session));
    }
}

/// The frame of a `delete` reply, its SSRC table passed over, and its
/// statistics too when they hold more values than the reader reads.
fn released_frame(raw: &[u8]) -> Result<Frame<'_>, FrameError> {
    match reply::read_passing(raw, reply::NOT_READ) {
        Err(FrameError::Body(DecodeError::TooManyItems)) => {
            reply::read_passing(raw, reply::STATISTICS_PASSED)
        }
        read => read,
    }
}

/// The port's report of `statistics` and of what each side `heard`: a side's
/// `received` what the relay received from its party, its `sent` what the relay
/// sent to it. The relay's own figure of an SSRC's loss is in none of it: it
/// counts 32 of a gap at most.
fn report_of(
    statistics: &Statistics,
    (caller, callee): (Option<Heard>, Option<Heard>),
) -> SessionReport {
    SessionReport {
        caller: statistics.caller.map(|tag| side(&tag, caller.unwrap_or_default())),
        callee: statistics.callee.map(|tag| side(&tag, callee.unwrap_or_default())),
    }
}

fn side(tag: &TagStatistics, heard: Heard) -> SideReport {
    let received = tally(tag.received);
    let of_rtcp = heard.rtp.as_ref().and_then(|(rtp, _)| {
        let packets = received.packets.checked_sub(rtp.packets)?;
        Some(Tally { packets, bytes: received.bytes.checked_sub(rtp.bytes)? })
    });
    let last_at = heard.last.and_then(|second| second.checked_mul(1_000));
    let rtp = heard.rtp.filter(|_| of_rtcp.is_some()).map(|(rtp, sources)| RtpStatistics {
        all: StreamStatistics { packets: rtp.packets, last_at, ..StreamStatistics::default() },
        unfollowed: None,
        sources: Some(sources.into_iter().map(source).collect()),
    });
    let statistics = SideStatistics {
        received_rtcp: of_rtcp,
        rtp,
        reported: heard.reported.map(|said| Reported {
            loss_percent: said.loss_percent,
            jitter_ms: Some(said.jitter_ms),
            round_trip_ms: None,
            samples: said.samples,
        }),
        ..SideStatistics::default()
    };
    let known = statistics != SideStatistics::default();
    SideReport { received, sent: tally(tag.sent), statistics: known.then(|| Box::new(statistics)) }
}

fn source(source: rtpengine_ng::heard::Source) -> SourceStatistics {
    let stream = StreamStatistics { packets: source.packets, ..StreamStatistics::default() };
    SourceStatistics { ssrc: source.ssrc, stream }
}

fn tally(count: Count) -> Tally {
    Tally { packets: count.packets, bytes: count.bytes }
}
