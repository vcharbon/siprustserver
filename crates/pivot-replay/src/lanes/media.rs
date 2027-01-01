//! A cell's shape-mode media, on whichever lane plays it: before the run,
//! one endpoint per leg bound on the cell's media plane
//! (`crate::media::plane`) on the IP of the endpoint its leg's actor rides;
//! after it, the media judged off that plane's recording into the cell's
//! bundle. A hosted lane's plane is its binder on real sockets, a simulated
//! lane's the harness of its fabric, under the cell's paused clock.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

use pivot_schema::PivotV3;
use sip_clock::Clock;

use crate::media::director::{Director, LegRun};
use crate::media::keep;
use crate::media::listeners::{self, RunClock};
use crate::media::plane::MediaPlane;
use crate::media::secure::LegSrtp;
use crate::media::unplayed::Unplayed;
use crate::spec::{AudioKeeping, KeepAudio, MediaJudging, MediaReplay, SdpPlane, SrtpEnds};
use crate::{Case, Failure};

use super::sides;

/// The endpoint each actor of `document` rides, by actor.
fn endpoints_of(document: &PivotV3) -> BTreeMap<&str, &str> {
    document.actors.iter().map(|a| (a.id.as_str(), a.endpoint.as_str())).collect()
}

/// What a lane states of a cell's media.
#[derive(Debug, Clone, Copy)]
pub struct MediaLane<'a> {
    /// The lane's name, as a refusal names it.
    pub name: &'a str,
    /// Where the bundle is written.
    pub out_dir: &'a Path,
    /// What the scripted peers do to the SDP they send.
    pub sdp: SdpPlane,
    /// The port book's base.
    pub rtp_base: u16,
    /// What the endpoints do with media.
    pub replay: MediaReplay,
    /// What a shape-mode cell keeps of what its listeners heard.
    pub audio: AudioKeeping,
    /// Which model judges a shape-mode cell's media.
    pub judging: MediaJudging,
    /// The ends whose media is SRTP.
    pub srtp: &'a SrtpEnds,
    /// What the cell's SRTP keys are drawn from: no other cell running
    /// meanwhile has it.
    pub nonce: &'a str,
}

impl MediaLane<'_> {
    /// The cell's bundle cleared of a previous run's media report and kept
    /// audio.
    pub fn clear(&self) -> Result<(), Failure> {
        crate::media::report::clear(self.out_dir)?;
        keep::clear(self.out_dir)
    }

    /// The shape-mode endpoints of `case`, one per leg, each on the IP of
    /// the endpoint its leg's actor rides in `addrs`, its media SRTP where
    /// that endpoint's end of the lane is, bound on `plane` under `clock`;
    /// none where the lane replays no media. Refused under the `verbatim`
    /// plane, where no description would name them.
    pub async fn endpoints(
        &self,
        case: &Case,
        plane: &dyn MediaPlane,
        addrs: &BTreeMap<String, SocketAddr>,
        clock: Clock,
    ) -> Result<Option<Director>, Failure> {
        if self.replay.is_none() {
            return Ok(None);
        }
        if self.sdp.is_verbatim() {
            return Err(Failure::Refused(format!(
                "{}: media `shape` needs the `rewrite` plane: under `verbatim` no description names \
                 the endpoints that play it",
                self.name
            )));
        }
        let document = &case.document;
        let endpoint_of = endpoints_of(document);
        let ip_of = document
            .legs
            .iter()
            .filter_map(|leg| {
                let endpoint = endpoint_of.get(leg.actor.as_str())?;
                Some((leg.id.clone(), addrs.get(*endpoint)?.ip()))
            })
            .collect();
        let mut srtp = self.srtp_of(document);
        let mut plans = crate::media::plan::legs(document);
        for plan in &mut plans {
            plan.srtp = srtp.remove(&plan.leg).flatten();
        }
        let booked = pivot_interpreter::booked_streams(document, &case.base_dir);
        let taping = !self.audio.level.is_none() || !self.judging.by.is_packets();
        let director =
            Director::bind(plane, plans, &ip_of, self.rtp_base, &booked, clock, taping).await?;
        director.sent_as_stored(&pivot_interpreter::sent_as_stored(document, &case.base_dir));
        Ok(Some(director))
    }

    /// The SRTP of the party of each leg of `document`; `None` for one whose
    /// end of the lane is RTP.
    fn srtp_of(&self, document: &PivotV3) -> BTreeMap<String, Option<LegSrtp>> {
        let endpoint_of = endpoints_of(document);
        let called_end = sides::called_end_of(document);
        let of = |leg: &pivot_schema::placement::Leg| {
            let endpoint = endpoint_of.get(leg.actor.as_str())?;
            let end = self.srtp.end(called_end.contains(*endpoint))?;
            Some(LegSrtp { suites: end.suites(), nonce: self.nonce.to_string() })
        };
        document.legs.iter().map(|leg| (leg.id.clone(), of(leg))).collect()
    }

    /// What the legs of `case` state of their media where the lane plays none
    /// and writes their descriptions; `None` elsewhere.
    pub fn unplayed(&self, case: &Case, clock: &Clock) -> Option<Unplayed> {
        if !self.replay.is_none() || self.sdp.is_verbatim() {
            return None;
        }
        let stored = pivot_interpreter::sent_as_stored(&case.document, &case.base_dir);
        Some(Unplayed::new(self.srtp_of(&case.document), &stored, clock))
    }

    /// The cell's media judged off `plane`'s recording: where the lane keeps
    /// audio, what each listener heard written into the bundle, a file per
    /// stream and one per leg over the whole call, and named in the report;
    /// `media.json` written there; each stream cut or lost past the failing
    /// threshold a failure of `outcome`'s verdict, and a file that cannot be
    /// written one too.
    pub fn judge(
        &self,
        plane: &dyn MediaPlane,
        runs: &[LegRun],
        case: &Case,
        outcome: &mut pivot_interpreter::Outcome,
    ) {
        let verdict = &mut outcome.verdict;
        let (trace, kept_out) = crate::media::path::entered(&plane.media_trace(), runs);
        let negotiated = plane.negotiated_media();
        let (mut report, failures) = crate::media::report::judge(
            self.replay,
            self.judging,
            &trace,
            runs,
            negotiated,
            &case.document,
        );
        for (leg, kept_out) in report.figures.legs.iter_mut().zip(kept_out) {
            leg.kept_out = kept_out;
        }
        let kept = match self.audio.level {
            KeepAudio::None => Ok(()),
            KeepAudio::Failing | KeepAudio::All => {
                keep::keep(self.out_dir, &mut report, &trace, runs, self.audio).and_then(|()| {
                    let clock = RunClock::of(&outcome.recording.legs());
                    listeners::keep(self.out_dir, &mut report, &trace, runs, &clock)
                })
            }
        };
        if let Err(detail) = kept {
            verdict.fail(pivot_interpreter::Failure::RecordingFailed { detail });
        }
        if let Err(detail) = crate::media::report::write(self.out_dir, &report) {
            verdict.fail(pivot_interpreter::Failure::RecordingFailed { detail });
        }
        for failure in failures {
            verdict.fail(failure);
        }
    }
}
