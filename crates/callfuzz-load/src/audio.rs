//! The audio of a fuzzed call: each party says a reference voice of its own
//! from the answer to the end of the call, and must hear the other's
//! (`section`). The media player, what it follows of the descriptions and
//! the judgement are the scenario replay's (`pivot_replay::media`); what
//! names the instants a voice starts at is read off the parties' own
//! messages (`steps`).
//!
//! A lane binds the [`Audio`] of a call on its media plane before it builds
//! the call, gives the call's environment its [`addresses`](Audio::addresses),
//! hands its [`Tap`] each datagram a party sends or is delivered, and takes
//! the [`Heard`] once the call ended.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use callfuzz::heard::MEDIA;
use callfuzz::out::Finding;
use callshapes::generator::{Cell, Transferred};
use pivot_interpreter::{Dir, LegTap};
use pivot_replay::media::director::{Director, LegRun};
use pivot_replay::media::report::{self, MediaReport};
use pivot_replay::media::{plan, plane::MediaPlane};
pub use pivot_replay::spec::JudgedBy;
use pivot_replay::spec::{MediaJudging, MediaReplay};
use pivot_schema::bundle::Failure;
use pivot_schema::PivotV3;
use rtp_rules::{Formats, Signalling};
use rtp_trace::MediaTrace;
use sip_clock::Clock;

mod section;
mod steps;

pub use section::{CALLEE, CALLER};
use steps::{Party, Read, Steps};

/// Whether a call of `cell` carries audio: one between two parties to its
/// end, whichever early dialog answers.
pub fn carried_by(cell: &Cell) -> bool {
    cell.transfer == Transferred::None
}

/// The audio of one call.
pub struct Audio {
    director: Director,
    document: PivotV3,
    judging: MediaJudging,
    tap: Tap,
}

/// The audio of a call that ended, not judged yet.
pub struct Ended {
    runs: Vec<LegRun>,
    document: PivotV3,
    judging: MediaJudging,
    talked: bool,
}

/// What became of a call's audio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heard {
    /// Whether the call was answered: the parties talked. One that was not
    /// owes no audio.
    pub talked: bool,
    /// Each kind of failure of the audio, once.
    pub findings: Vec<Finding>,
    /// Why each stream the judgement could not verify was not judged; it is
    /// no finding.
    pub unverified: Vec<String>,
    /// The judgement's figures, of a call that talked.
    pub report: Option<MediaReport>,
}

impl Audio {
    /// The audio of a call between a party on `caller` and one on `callee`,
    /// their media endpoints bound on `plane` at port pairs from `rtp_base`,
    /// under `clock`, the plane's own; what each hears judged `by`.
    pub async fn bind(
        plane: &dyn MediaPlane,
        (caller, callee): (IpAddr, IpAddr),
        rtp_base: u16,
        clock: Clock,
        by: JudgedBy,
    ) -> Result<Self, String> {
        let document = section::document();
        let ips = BTreeMap::from([(CALLER.to_owned(), caller), (CALLEE.to_owned(), callee)]);
        let plans = plan::legs(&document);
        let (booked, taping) = (BTreeMap::new(), !by.is_packets());
        let director = Director::bind(plane, plans, &ips, rtp_base, &booked, clock, taping).await;
        let director = director.map_err(|refused| format!("{refused:?}"))?;
        let judging = MediaJudging { by, ..MediaJudging::default() };
        let tap = Tap { legs: director.tap(), steps: Arc::default() };
        Ok(Self { director, document, judging, tap })
    }

    /// Where each role takes its media, for
    /// [`CallEnv::media`](scenario_harness::realcall::CallEnv::media).
    pub fn addresses(&self) -> Vec<(&'static str, SocketAddr)> {
        let at = |role| Some((role, self.director.local(role)?));
        [CALLER, CALLEE].into_iter().filter_map(at).collect()
    }

    /// What follows the call's signalling.
    pub fn tap(&self) -> Tap {
        self.tap.clone()
    }

    /// The call ended: its endpoints are gone, their sockets free.
    pub async fn stop(self) -> Ended {
        let Self { director, document, judging, tap } = self;
        let runs = director.finish().await;
        let talked = tap.steps().answered();
        Ended { runs, document, judging, talked }
    }

    /// [`stop`](Self::stop), and what the parties heard off `plane`.
    pub async fn finish(self, plane: &dyn MediaPlane) -> Heard {
        self.stop().await.judged(&plane.media_trace(), plane.negotiated_media())
    }
}

impl Ended {
    /// What the call's parties heard, by the plane's media `trace` and what
    /// its SIP `negotiated`.
    pub fn judged(self, trace: &MediaTrace, negotiated: Option<(Signalling, Formats)>) -> Heard {
        let Self { runs, document, judging, talked } = self;
        if !talked {
            return Heard { talked, findings: Vec::new(), unverified: Vec::new(), report: None };
        }
        let (report, failures) =
            report::judge(MediaReplay::Shape, judging, trace, &runs, negotiated, &document);
        let streams = report.figures.streams.iter();
        let unverified = streams.filter_map(|stream| {
            Some(format!("from {}: {}", stream.from_leg, stream.unverified.as_ref()?))
        });
        let unverified = unverified.collect();
        Heard { talked, findings: findings(&failures), unverified, report: Some(report) }
    }
}

/// What an [`Audio`] is told of its call.
#[derive(Clone)]
pub struct Tap {
    legs: Arc<dyn LegTap>,
    steps: Arc<Mutex<Steps>>,
}

impl Tap {
    /// The party `role` sent `wire`, or was delivered it where not `sent`. A
    /// datagram of another role, or beside the call's own dialog, is left
    /// aside.
    pub fn datagram(&self, role: &str, sent: bool, wire: &[u8]) {
        let party = match role {
            CALLER => Party::Caller,
            CALLEE => Party::Callee,
            _ => return,
        };
        let read = self.steps().datagram(party, sent, wire);
        if read != Read::Beside {
            self.legs.datagram(role, if sent { Dir::Out } else { Dir::In }, wire);
        }
        if let Read::Meets(step) = read {
            self.legs.step(role, step);
        }
    }

    fn steps(&self) -> std::sync::MutexGuard<'_, Steps> {
        self.steps.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One finding per kind among `failures`, stating each of that kind.
fn findings(failures: &[Failure]) -> Vec<Finding> {
    let mut by_kind: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for failure in failures {
        by_kind.entry(kind(failure)).or_default().push(failure.to_string());
    }
    let finding = |(clause, observed): (String, Vec<String>)| Finding {
        check: MEDIA.into(),
        clause,
        observed: Some(observed.join("; ")),
        ..Finding::default()
    };
    by_kind.into_iter().map(finding).collect()
}

/// The name of `failure`'s kind, as a run's verdict spells it.
fn kind(failure: &Failure) -> String {
    let stated = serde_json::to_value(failure).unwrap_or_default();
    stated.get("failure").and_then(|kind| kind.as_str()).unwrap_or_default().to_owned()
}

#[cfg(test)]
#[path = "audio_tests.rs"]
mod tests;
