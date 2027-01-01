//! A session's release: a `delete`, and the report its reply gives.

use b2bua::anchor::{Answer, SessionReport, SideReport, Tally, Unreachable};
use rtpengine_ng::bencode::DecodeError;
use rtpengine_ng::frame::{self, Frame, FrameError};
use rtpengine_ng::reply::{self, Outcome, Statistics, TagStatistics, NOT_FOUND};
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
                Answer::Released(report_of(&statistics))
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

    /// The release of `session` is asked, or given up: nothing more is stated
    /// of it, and it may be forgotten.
    pub(crate) fn releasing(&self, session: &str) {
        self.sessions(|sessions| {
            if let Some(session) = sessions.get_mut(session) {
                session.releasing = true;
            }
        });
    }
}

/// The frame of a `delete` reply, its SSRC table passed over, and its
/// statistics too when they hold more values than the reader reads.
fn released_frame(raw: &[u8]) -> Result<Frame<'_>, FrameError> {
    match frame::read_passing(raw, reply::NOT_READ) {
        Err(FrameError::Body(DecodeError::TooManyItems)) => {
            frame::read_passing(raw, reply::STATISTICS_PASSED)
        }
        read => read,
    }
}

/// The port's report of `statistics`: a side's `received` what the relay
/// received from its party, its `sent` what the relay sent to it.
fn report_of(statistics: &Statistics) -> SessionReport {
    let side = |tag: &TagStatistics| SideReport {
        received: Tally { packets: tag.received.packets, bytes: tag.received.bytes },
        sent: Tally { packets: tag.sent.packets, bytes: tag.sent.bytes },
    };
    SessionReport {
        caller: statistics.caller.as_ref().map(side),
        callee: statistics.callee.as_ref().map(side),
    }
}
