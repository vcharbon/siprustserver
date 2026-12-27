//! The audio of a fuzzed call: each party says a reference voice of its own
//! from the answer to the end of the call, as `drawn` for it, and must hear
//! the other's (`section`). The media player, what it follows of the descriptions and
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
use std::time::Duration;

use callfuzz::carried::Carried;
use callfuzz::heard::MEDIA;
use callfuzz::out::Finding;
use callshapes::generator::{Cell, Transferred};
use pivot_interpreter::{Dir, LegTap};
use pivot_replay::media::director::{Director, LegRun};
use pivot_replay::media::figures::Figures;
use pivot_replay::media::fold::Start;
use pivot_replay::media::report::{self, MediaReport};
use pivot_replay::media::{plan, plane::MediaPlane};
pub use pivot_replay::spec::JudgedBy;
use pivot_replay::spec::{MediaJudging, MediaReplay};
use pivot_schema::bundle::Failure;
use pivot_schema::media::{Expect, Hears};
use pivot_schema::PivotV3;
use rtp_rules::{Formats, Signalling};
use rtp_trace::MediaTrace;
use sip_clock::Clock;

mod drawn;
mod moves;
mod section;
mod steps;

pub(crate) use drawn::binds_events;
pub use drawn::{Admits, Drawn};
use drawn::{Said, When};
pub use moves::MOVED_ROLES;
use moves::MOVED_TO;
pub use section::{CALLEE, CALLER};
use steps::{Party, Read, Steps, ANNOUNCED, ANSWERED, KEPT, MOVED, REFERRED};

/// How long before a call's end what a party sends may still cross it.
const CROSSING_MS: u64 = 200;

/// Whether a call of `cell` carries audio: one between two parties to its
/// end, whichever early dialog answers.
pub fn carried_by(cell: &Cell) -> bool {
    cell.transfer == Transferred::None
}

/// The audio of one call.
pub struct Audio {
    director: Director,
    drawn: Drawn,
    document: PivotV3,
    judging: MediaJudging,
    tap: Tap,
}

/// The audio of a call that ended, not judged yet.
pub struct Ended {
    runs: Vec<LegRun>,
    drawn: Drawn,
    document: PivotV3,
    judging: MediaJudging,
    talked: bool,
    referred: bool,
}

/// What became of a call's audio.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Heard {
    /// Whether the call was answered: the parties talked. One that was not
    /// owes no audio.
    pub talked: bool,
    /// The words of what was drawn on it that came to pass.
    pub held: Vec<String>,
    /// What the caller, then the callee, sent and took, of a call that talked.
    pub carried: Option<[Carried; 2]>,
    /// Each kind of failure of the audio, once.
    pub findings: Vec<Finding>,
    /// Why each stream the judgement could not verify was not judged; it is
    /// no finding.
    pub unverified: Vec<String>,
    /// The judgement's figures, of a call that talked.
    pub report: Option<MediaReport>,
}

impl Audio {
    /// The audio `drawn` of a call between a party on `caller` and one on `callee`,
    /// their media endpoints bound on `plane` at port pairs from `rtp_base`,
    /// under `clock`, the plane's own; what each hears judged `by`.
    pub async fn bind(
        plane: &dyn MediaPlane,
        drawn: Drawn,
        (caller, callee): (IpAddr, IpAddr),
        rtp_base: u16,
        clock: Clock,
        by: JudgedBy,
    ) -> Result<Self, String> {
        let document = section::document(&drawn);
        let ips = BTreeMap::from([(CALLER.to_owned(), caller), (CALLEE.to_owned(), callee)]);
        let mut plans = plan::legs(&document);
        for (plan, said) in plans.iter_mut().zip(&drawn.parties) {
            plan.opening = Some(said.opening);
        }
        let (booked, taping) = (BTreeMap::new(), !by.is_packets());
        let director = Director::bind(plane, plans, &ips, rtp_base, &booked, clock, taping).await;
        let director = director.map_err(|refused| format!("{refused:?}"))?;
        let mut judging = MediaJudging { by, ..MediaJudging::default() };
        let jitter_ms = drawn.parties.iter().map(Said::jitter_ms).max().unwrap_or(0);
        judging.playout_depth += Duration::from_millis(jitter_ms);
        let moving = drawn.moves.and_then(|moves| {
            let party = [Party::Caller, Party::Callee][moves.party];
            Some((party, director.socket(moves.roles()[0], MOVED_TO)?))
        });
        let steps = Arc::new(Mutex::new(Steps::of(moving)));
        let tap = Tap { legs: director.tap(), steps };
        Ok(Self { director, drawn, document, judging, tap })
    }

    /// Where each role takes its media, and one of [`MOVED_ROLES`] where the
    /// party it names moves it to, for
    /// [`CallEnv::media`](scenario_harness::realcall::CallEnv::media).
    pub fn addresses(&self) -> Vec<(&'static str, SocketAddr)> {
        let at = |role| Some((role, self.director.local(role)?));
        let moved = |leg: usize| {
            Some((MOVED_ROLES[leg], self.director.socket([CALLER, CALLEE][leg], MOVED_TO)?))
        };
        let own = [CALLER, CALLEE].into_iter().filter_map(at);
        own.chain((0..2).filter_map(moved)).collect()
    }

    /// What follows the call's signalling.
    pub fn tap(&self) -> Tap {
        self.tap.clone()
    }

    /// The call ended: its endpoints are gone, their sockets free.
    pub async fn stop(self) -> Ended {
        let Self { director, drawn, mut document, judging, tap } = self;
        let runs = director.finish().await;
        let steps = tap.steps();
        let (talked, referred) = (steps.answered(), steps.met(REFERRED));
        owe_one_outcome(&mut document, &steps);
        drop(steps);
        Ended { runs, drawn, document, judging, talked, referred }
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
        let Self { runs, drawn, document, judging, talked, referred } = self;
        if !talked {
            return Heard::default();
        }
        let (report, mut failures) =
            report::judge(MediaReplay::Shape, judging, trace, &runs, negotiated, &document);
        failures.retain(|failure| !cut_off(failure, &runs, &document));
        let held = drawn.held(talked_ms(&runs), |when| match when {
            When::Referred => referred,
            When::Moved => started(MOVED, &runs, &document) || started(KEPT, &runs, &document),
            _ => started(ANNOUNCED, &runs, &document),
        });
        let streams = report.figures.streams.iter();
        let unverified = streams.filter_map(|stream| {
            Some(format!("from {}: {}", stream.from_leg, stream.unverified.as_ref()?))
        });
        let unverified = unverified.collect();
        let carried = carried(&report.figures, trace, &runs);
        let findings = findings(&failures);
        Heard { talked, held, carried, findings, unverified, report: Some(report) }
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

/// What each party of `runs` took by `figures`, and by `trace` what it sent from
/// its own ports, no stranger's, and of that what left from the one it had
/// moved from once it talked from another.
fn carried(figures: &Figures, trace: &MediaTrace, runs: &[LegRun]) -> Option<[Carried; 2]> {
    let of = |role: &str| {
        let leg = figures.legs.iter().find(|leg| leg.leg == role)?;
        let run = runs.iter().find(|run| run.plan.leg == role)?;
        let own = |at: SocketAddr, port: SocketAddr| {
            at.ip() == port.ip() && [port.port(), port.port() + 1].contains(&at.port())
        };
        let (mut sent, mut left, mut moved) = (0, 0, false);
        for from in trace.records().iter().map(|record| record.from) {
            let elsewhere = leg.further.iter().any(|port| own(from, *port));
            moved |= elsewhere;
            sent += u64::from(elsewhere || own(from, leg.local));
            left += u64::from(moved && own(from, leg.local));
        }
        Some(Carried {
            sent,
            optional: left,
            taken: leg.heard + leg.rtcp_heard,
            ptime_ms: run.plan.ptime_ms().into(),
        })
    };
    Some([of(CALLER)?, of(CALLEE)?])
}

/// Whether `failure` is a digit due less than [`CROSSING_MS`] before a party
/// of `runs` ended the call, or after it: no one is owed it.
fn cut_off(failure: &Failure, runs: &[LegRun], document: &PivotV3) -> bool {
    let Failure::MediaEventLost { stream, event, .. } = failure else { return false };
    let stated = document.media.iter().find_map(|media| media.streams.get(*stream));
    let after_us = stated.and_then(|s| Some(s.telephone_events.get(*event)?.at_us));
    let began_ms = runs.iter().flat_map(|run| &run.starts).find(|s| s.index() == *stream);
    let (Some(after_us), Some(began_ms)) = (after_us, began_ms.and_then(Start::due_ms)) else {
        return true;
    };
    began_ms + after_us / 1000 + CROSSING_MS >= ended_ms(runs)
}

/// The instant the first of the parties of `runs` left the call.
fn ended_ms(runs: &[LegRun]) -> u64 {
    runs.iter().map(|run| run.ended_ms).min().unwrap_or(0)
}

/// How long the parties of `runs` talked: from the answer, at which each of
/// their streams stated from it is timed, to the first end.
fn talked_ms(runs: &[LegRun]) -> u64 {
    let answered = |run: &LegRun| {
        run.plan.plays.iter().filter(|p| p.stream.start.step == ANSWERED).find_map(|played| {
            let start = run.starts.iter().find(|start| start.index() == played.index)?;
            let after_ms = u64::try_from(played.stream.start.after_us).ok()? / 1000;
            start.due_ms()?.checked_sub(after_ms)
        })
    };
    let answered_ms = runs.iter().find_map(answered);
    answered_ms.map_or(0, |answered_ms| ended_ms(runs).saturating_sub(answered_ms))
}

/// What a party says of `document` once a move came out one way is owed no one
/// where it came out the other. Of a move that met neither step both are owed:
/// the call fails.
fn owe_one_outcome(document: &mut PivotV3, steps: &Steps) {
    let other = match (steps.met(MOVED), steps.met(KEPT)) {
        (true, false) => KEPT,
        (false, true) => MOVED,
        _ => return,
    };
    let streams = document.media.iter_mut().flat_map(|media| &mut media.streams);
    for stream in streams.filter(|stream| stream.start.step == other) {
        let expect = Some(Expect { heard: Hears::Any, on: None });
        stream.play.get_or_insert_default().expect = expect;
    }
}

/// Whether what `document` states from `step` on was said.
fn started(step: &str, runs: &[LegRun], document: &PivotV3) -> bool {
    let stated = |index: usize| {
        let stream = document.media.as_ref().and_then(|media| media.streams.get(index));
        stream.is_some_and(|stream| stream.start.step == step)
    };
    let mut starts = runs.iter().flat_map(|run| &run.starts);
    starts.any(|start| matches!(start, Start::Played { .. }) && stated(start.index()))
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

#[cfg(test)]
#[path = "audio/system_tests.rs"]
mod system_tests;

#[cfg(test)]
#[path = "audio/seeded_tests.rs"]
mod seeded_tests;
