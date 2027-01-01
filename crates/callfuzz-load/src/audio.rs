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
use callfuzz::heard::{Change, MEDIA, SLOW_CHANGE};
use callfuzz::out::Finding;
use callfuzz::{Refusal, Requester};
use callshapes::generator::{Cell, Transferred};
use pivot_interpreter::{Dir, LegTap};
use pivot_replay::media::director::{Director, LegRun};
use pivot_replay::media::figures::Figures;
use pivot_replay::media::fold::Start;
use pivot_replay::media::report::{self, MediaReport};
use pivot_replay::media::secure::LegSrtp;
use pivot_replay::media::system;
use pivot_replay::media::{plan, plane::MediaPlane};
pub use pivot_replay::spec::{JudgedBy, SrtpEnd, SrtpEnds, SrtpSuite};
use pivot_replay::spec::{MediaJudging, MediaReplay};
use pivot_schema::bundle::Failure;
use pivot_schema::media::{Expect, Hears};
use pivot_schema::PivotV3;
use rtp_rules::{Formats, Signalling};
use rtp_trace::MediaTrace;
use scenario_harness::{Describes, ListenerQuality};
use sip_clock::Clock;

use crate::lateness::Stalls;

mod changes;
mod drawn;
mod moves;
mod section;
mod signalled;
mod steps;
mod waits;

use changes::Measured;
pub(crate) use drawn::binds_events;
pub use drawn::{Admits, Drawn};
use drawn::{Said, When};
pub use moves::MOVED_ROLES;
use moves::MOVED_TO;
pub use section::{CALLEE, CALLER};
use signalled::Turn;
use steps::{Party, Read, Steps, ANNOUNCED, ANSWERED, KEPT, MOVED, REFERRED};

/// The clause of a refusal a party was drawn to give, given in its place.
const NOT_ITS_PEERS: &str = "refused-by-the-system";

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
    refused: Vec<Refusal>,
    /// The changes of the session its parties signalled.
    turns: Vec<Turn>,
    stalls: Stalls,
}

/// What became of a call's audio.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Heard {
    /// Whether the call was answered: the parties talked. One that was not
    /// owes no audio.
    pub talked: bool,
    /// Whether they talked no longer than a listener may miss: it cannot fail
    /// for what was missed.
    pub too_short: bool,
    /// What the media rules charge to a system judged by its packets,
    /// `<rule>/<kind>`, with how many packets, whether or not a finding is made
    /// of it.
    pub charged: BTreeMap<String, u64>,
    /// The words of what was drawn on it that came to pass.
    pub held: Vec<String>,
    /// What the caller, then the callee, sent and took, of a call that talked.
    pub carried: Option<[Carried; 2]>,
    /// Each kind of failure of the audio, once.
    pub findings: Vec<Finding>,
    /// Why each stream the judgement could not verify was not judged; it is
    /// no finding.
    pub unverified: Vec<String>,
    /// What each change of the call cost the party that hears it, judged by its
    /// packets.
    pub changes: Vec<Change>,
    /// How long each offer waited for its answer, one way of the call each, that
    /// closed the way or moved its sender: what was said that way meanwhile is
    /// in no change.
    pub unmeasured_ms: Vec<u64>,
    /// What the call was held to by [`held_within`](Self::held_within).
    pub within_ms: Option<u64>,
    /// The longest the generator did not run while the call went on.
    pub generator_late_ms: u64,
    /// The judgement's figures, of a call that talked.
    pub report: Option<MediaReport>,
}

impl Heard {
    /// This, failed where a listener waited longer than `within_ms` for audio it
    /// was owed, or a way a change closed carried audio past that, where a run
    /// states that.
    pub fn held_within(mut self, within_ms: Option<u64>) -> Self {
        self.within_ms = within_ms;
        let Some(within_ms) = within_ms else { return self };
        let late = self.changes.iter().filter(|change| change.outlasts(within_ms));
        let late = late.map(|change| (SLOW_CHANGE.to_owned(), change.to_string()));
        self.findings.extend(by_clause(late));
        self
    }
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
        let rtp = SrtpEnds::default();
        Self::bind_secured(plane, drawn, (caller, callee), rtp_base, clock, by, &rtp).await
    }

    /// [`bind`](Self::bind), the media of the parties `srtp` names SRTP:
    /// each party's own descriptions are written by what
    /// [`describes`](Self::describes) it.
    pub async fn bind_secured(
        plane: &dyn MediaPlane,
        drawn: Drawn,
        (caller, callee): (IpAddr, IpAddr),
        rtp_base: u16,
        clock: Clock,
        by: JudgedBy,
        srtp: &SrtpEnds,
    ) -> Result<Self, String> {
        let document = section::document(&drawn);
        let ips = BTreeMap::from([(CALLER.to_owned(), caller), (CALLEE.to_owned(), callee)]);
        let mut plans = plan::legs(&document);
        for (plan, said) in plans.iter_mut().zip(&drawn.parties) {
            plan.opening = Some(said.opening);
            plan.seed = Some(drawn.seed);
            plan.srtp = srtp.end(plan.leg == CALLEE).map(|end| LegSrtp {
                suites: end.suites(),
                nonce: format!("{:#x}/{}", drawn.seed, drawn.number),
            });
        }
        let (booked, taping) = (BTreeMap::new(), !by.is_packets());
        let director =
            Director::bind(plane, plans, &ips, rtp_base, &booked, clock.clone(), taping).await;
        let director = director.map_err(|refused| format!("{refused:?}"))?;
        let mut judging = MediaJudging { by, ..MediaJudging::default() };
        let jitter_ms = drawn.parties.iter().map(Said::jitter_ms).max().unwrap_or(0);
        judging.playout_depth += Duration::from_millis(jitter_ms);
        let moving = drawn.moves.and_then(|moves| {
            let party = [Party::Caller, Party::Callee][moves.party];
            let role = moves.roles()[0];
            let (own, to) = (director.local(role)?, director.socket(role, MOVED_TO)?);
            Some((party, moves.addresses(own, to)))
        });
        let steps = Arc::new(Mutex::new(Steps::of(moving)));
        let tap = Tap { legs: director.tap(), steps, clock };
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

    /// What writes the profile and the keys of the media of the party `role`
    /// into its descriptions, for
    /// [`Agent::described_by`](scenario_harness::Agent::described_by);
    /// `None` where its media is RTP.
    pub fn describes(&self, role: &str) -> Option<Arc<dyn Describes>> {
        self.director.describes(role)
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
        let not_its_peers = |(requester, method, status, _): &Refusal| {
            let party = match requester {
                Requester::Callee => Party::Callee,
                Requester::Caller | Requester::Either => Party::Caller,
            };
            steps.refused_by_the_system(party, method, *status)
        };
        let refused = drawn.refusals().filter(not_its_peers).collect();
        let turns = steps.signalled().turns().to_vec();
        drop(steps);
        let stalls = Stalls::default();
        Ended { runs, drawn, document, judging, talked, referred, refused, turns, stalls }
    }

    /// [`stop`](Self::stop), and what the parties heard off `plane`.
    pub async fn finish(self, plane: &dyn MediaPlane) -> Heard {
        self.stop().await.judged(&plane.media_trace(), plane.negotiated_media())
    }
}

impl Ended {
    /// This, recorded by a generator that did not run at `stalls`.
    pub fn stalled(self, stalls: Stalls) -> Self {
        Self { stalls, ..self }
    }

    /// What the call's parties heard, by the plane's media `trace` and what
    /// its SIP `negotiated`.
    pub fn judged(self, trace: &MediaTrace, negotiated: Option<(Signalling, Formats)>) -> Heard {
        let Self { runs, drawn, document, judging, talked, referred, refused, turns, stalls } =
            self;
        if !talked {
            return Heard::default();
        }
        let charged = match judging.by {
            JudgedBy::Packets => system::charged(trace, &runs, negotiated.clone(), &document),
            JudgedBy::Audio => Vec::new(),
        };
        let (report, mut failures) =
            report::judge(MediaReplay::Shape, judging, trace, &runs, negotiated, &document);
        failures.retain(|failure| !cut_off(failure, &runs, &document));
        let talked_ms = talked_ms(&runs);
        let held = drawn.held(talked_ms, |when| match when {
            When::Referred => referred,
            When::Moved => started(MOVED, &runs, &document) || started(KEPT, &runs, &document),
            _ => started(ANNOUNCED, &runs, &document),
        });
        let streams = report.figures.streams.iter();
        let unverified = streams.filter_map(|stream| {
            Some(format!("from {}: {}", stream.from_leg, stream.unverified.as_ref()?))
        });
        let unverified = unverified.collect();
        let carried = carried(&report.figures, trace, &runs, &turns);
        let mut findings = findings(&failures);
        findings.extend(misdeeds(&charged));
        findings.extend(taken_on_itself(&refused));
        let too_short = u128::from(talked_ms) <= ListenerQuality::DEFAULT.fails_past.as_millis();
        let charged = match judging.by {
            JudgedBy::Packets => by_kind(&report, &charged),
            JudgedBy::Audio => BTreeMap::new(),
        };
        let call =
            Measured { drawn: &drawn, turns: &turns, runs: &runs, ended_ms: ended_ms(&runs) };
        let (changes, unmeasured_ms) = match judging.by {
            JudgedBy::Packets => (call.changes(trace, &stalls), call.unmeasured_ms()),
            JudgedBy::Audio => Default::default(),
        };
        let generator_late_ms = stalls.worst_ms();
        let report = Some(report);
        Heard {
            talked,
            too_short,
            held,
            carried,
            charged,
            findings,
            unverified,
            changes,
            unmeasured_ms,
            within_ms: None,
            generator_late_ms,
            report,
        }
    }
}

/// What an [`Audio`] is told of its call.
#[derive(Clone)]
pub struct Tap {
    legs: Arc<dyn LegTap>,
    steps: Arc<Mutex<Steps>>,
    clock: Clock,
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
        let now_ms = u64::try_from(self.clock.now_ms()).unwrap_or(0);
        let read = self.steps().datagram(party, sent, wire, now_ms);
        if read != Read::Beside {
            self.legs.datagram(role, if sent { Dir::Out } else { Dir::In }, wire);
        }
        if let Read::Meets(step) = read {
            self.legs.step(role, step);
        }
    }

    /// Whether the call was answered.
    pub fn answered(&self) -> bool {
        self.steps().answered()
    }

    /// Whether the move of a party was accepted.
    pub fn moved(&self) -> bool {
        self.steps().met(MOVED)
    }

    fn steps(&self) -> std::sync::MutexGuard<'_, Steps> {
        self.steps.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What each party of `runs` took by `figures`, and by `trace` what it sent from
/// its own ports, no stranger's, and of that what left from another than the one
/// its `turns` had last moved it to.
fn carried(
    figures: &Figures,
    trace: &MediaTrace,
    runs: &[LegRun],
    turns: &[Turn],
) -> Option<[Carried; 2]> {
    let of = |role: &str| {
        let leg = figures.legs.iter().find(|leg| leg.leg == role)?;
        let run = runs.iter().find(|run| run.plan.leg == role)?;
        let own = |at: SocketAddr, port: SocketAddr| {
            at.ip() == port.ip() && [port.port(), port.port() + 1].contains(&at.port())
        };
        let nth = usize::from(role == CALLEE);
        let moves = turns.iter().filter(|turn| turn.kind == "move");
        let moves: Vec<_> =
            moves.filter_map(|turn| Some((turn.from_ms, turn.stated[nth]?.at))).collect();
        let (mut sent, mut left) = (0, 0);
        for record in trace.records() {
            let mut ports = leg.further.iter().chain([&leg.local]);
            if !ports.any(|port| own(record.from, *port)) {
                continue;
            }
            let moved = moves.iter().rfind(|(from_ms, _)| *from_ms <= record.at_ms);
            sent += 1;
            left += u64::from(moved.is_some_and(|(_, at)| !own(record.from, *at)));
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

/// What a party says of `document` from a step of a move that is not owed
/// ([`Steps::is_unowed`]) may be missed.
fn owe_one_outcome(document: &mut PivotV3, steps: &Steps) {
    let streams = document.media.iter_mut().flat_map(|media| &mut media.streams);
    for stream in streams.filter(|stream| steps.is_unowed(&stream.start.step)) {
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
    by_clause(failures.iter().map(|failure| (kind(failure), failure.to_string())))
}

/// How many packets each `<rule>/<kind>` charges to the system: those of the
/// `report`, and those `charged` to it, a kind of both counted once.
fn by_kind(report: &MediaReport, charged: &[system::Charged]) -> BTreeMap<String, u64> {
    let system = report.findings.iter().filter(|kind| kind.gates && kind.charged == "system");
    let counts = system.map(|kind| (format!("{}/{}", kind.rule, kind.kind), kind.count));
    let mut counts: BTreeMap<String, u64> = counts.collect();
    let mut misdeeds: BTreeMap<String, u64> = BTreeMap::new();
    for one in charged.iter().flat_map(|charged| &charged.misdeeds) {
        let kind = format!("{}/{}", one.kind.rule().token(), one.kind.name());
        *misdeeds.entry(kind).or_default() += one.packets;
    }
    for (kind, packets) in misdeeds {
        let count = counts.entry(kind).or_default();
        *count = packets.max(*count);
    }
    counts
}

/// One finding per kind of what is `charged` to the system toward a party
/// whose kinds hold together more than the listener's failing threshold.
fn misdeeds(charged: &[system::Charged]) -> Vec<Finding> {
    let fails_past = ListenerQuality::DEFAULT.fails_past.as_millis();
    let failing = charged.iter().filter(|toward| u128::from(toward.audio_ms) > fails_past);
    by_clause(failing.flat_map(|toward| {
        let system::Charged { leg, packets: all, audio_ms, misdeeds } = toward;
        misdeeds.iter().map(move |system::Misdeed { kind, packets, first }| {
            let observed =
                format!("{packets} of {all} packets, {audio_ms} ms, at leg {leg}: {first}");
            (format!("media-{}", kind.name()), observed)
        })
    }))
}

/// The finding of the refusals `refused` drawn of a party that was never asked.
fn taken_on_itself(refused: &[Refusal]) -> Vec<Finding> {
    let said = |(requester, method, status, _): &Refusal| {
        let observed =
            format!("{status} to the {method} of the {requester:?}, whose peer gave none");
        (NOT_ITS_PEERS.to_owned(), observed)
    };
    by_clause(refused.iter().map(said))
}

/// One finding per clause among `observed`, stating each of that clause.
fn by_clause(observed: impl Iterator<Item = (String, String)>) -> Vec<Finding> {
    let mut by_kind: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (clause, observed) in observed {
        by_kind.entry(clause).or_default().push(observed);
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
#[path = "audio/changes_tests.rs"]
mod changes_tests;

#[cfg(test)]
#[path = "audio/held_tests.rs"]
mod held_tests;

#[cfg(test)]
#[path = "audio/deaf_tests.rs"]
mod deaf_tests;

#[cfg(test)]
#[path = "audio/seeded_tests.rs"]
mod seeded_tests;

#[cfg(test)]
#[path = "audio/keyed_tests.rs"]
mod keyed_tests;
