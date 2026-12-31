//! A property of a forked callee's early dialogs (I1, I2, I3): drawn
//! sequences on three forks of reliable and unreliable provisionals, with
//! and without a description, each `P-Early-Media` value or none, on an
//! 18x, on the 200 to the caller's PRACK, on the 200 to her UPDATE and on
//! the callee's own early UPDATE; a fork's unreliable preview at another
//! address before its reliable answer; 199s; an optional crowd of six more described dialogs, which
//! fills the table; then a 2xx from a live fork, with its description, with
//! none after a reliable answer, or stating a hold, or the leg's failure,
//! its consult letting it stand or, on the first attempt, routing the call
//! again to a callee that forks the same way: a second attempt of its own
//! three forks. The test keeps its own table of what it sent ([`model`]) and
//! asserts after every step, from the INVITE to the call's end, the failure
//! and its pending consult included, that each relay side was last told what
//! the table expects, in address and direction, that it was told once per
//! change and never else, and that the dialogs the table drops and each
//! closing of the callee side are counted. The parties speak as their
//! directions allow while one of the forks is attached, so the media rules
//! judge the relay's decisions, and the players' own records judge what
//! crossed where the rules cannot see it ([`streams`], [`faults`]). Each
//! case runs a full call, terminated and reaped, the RFC audit on.
//!
//! `FORKED_PROPERTY_SEED=n` runs case `n` alone; else the cases
//! `0..FORKED_PROPERTY_CASES` (default [`CASES`]) run in turn.

mod faults;
mod model;
mod seeds;
mod streams;

use std::net::SocketAddr;
use std::sync::Arc;

use b2bua::anchor::{AnchorSideId, Direction};
use media_harness::player::Player;
use media_harness::{reference_clip, ClipName};
use scenario_harness::ListenerQuality;
use sip_message::generators::InDialogMethod;
use sip_net::SignalingNetwork;

use crate::forked::{answer, Forked, FORK_A, FORK_B};
use crate::scene::{ALICE_MEDIA, HOP, SIDE_A, SIDE_B};
use model::{narrowed, toward_caller, Held, Model};
use streams::Streams;

/// The cases one run draws by default.
const CASES: u64 = 48;

/// Fork C's media address (RFC 5737).
const FORK_C: &str = "198.51.100.22:5008";

/// One fork of an attempt: its tag, and its two media addresses (RFC 5737)
/// with the media party at each.
type Planned = (&'static str, [&'static str; 2], [&'static str; 2]);

/// Each attempt's three forks.
const ATTEMPTS: [[Planned; 3]; 2] = [
    [
        ("fork-a", [FORK_A, "198.51.100.20:5040"], ["fork-a-media", "fork-a2-media"]),
        ("fork-b", [FORK_B, "198.51.100.21:5042"], ["fork-b-media", "fork-b2-media"]),
        ("fork-c", [FORK_C, "198.51.100.22:5044"], ["fork-c-media", "fork-c2-media"]),
    ],
    [
        ("fork-d", ["198.51.100.23:5010", "198.51.100.23:5046"], ["fork-d-media", "fork-d2-media"]),
        ("fork-e", ["198.51.100.24:5012", "198.51.100.24:5048"], ["fork-e-media", "fork-e2-media"]),
        ("fork-f", ["198.51.100.25:5014", "198.51.100.25:5050"], ["fork-f-media", "fork-f2-media"]),
    ],
];

/// The version of a fork's first description (RFC 4566 §5.2).
const FIRST_VERSION: u32 = 2808844564;

/// The dialogs of the crowd: with two described forks they fill the table.
const CROWD: usize = 6;

/// The most early steps a case draws before its final.
const EARLY_STEPS: u64 = 9;

/// A splitmix64 stream: the same seed draws the same case.
pub struct Draw(u64);

impl Draw {
    pub fn seeded(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    pub fn chance(&mut self, in_: u64, of: u64) -> bool {
        self.below(of) < in_
    }

    fn early_media(&mut self) -> Option<Direction> {
        match self.below(6) {
            0 => Some(Direction::SendRecv),
            1 => Some(Direction::SendOnly),
            2 => Some(Direction::RecvOnly),
            3 => Some(Direction::Inactive),
            _ => None,
        }
    }

    fn direction(&mut self) -> Direction {
        self.early_media().unwrap_or(Direction::Inactive)
    }
}

/// One drawn message, or the call's final.
#[derive(Clone, Debug)]
enum Step {
    Reliable {
        fork: usize,
        described: bool,
        early_media: Option<Direction>,
        on_prack: Option<Direction>,
    },
    /// An unreliable provisional; where `moves`, its description states the
    /// fork's other address.
    Unreliable {
        fork: usize,
        described: bool,
        early_media: Option<Direction>,
        moves: bool,
    },
    CallerUpdate {
        fork: usize,
        early_media: Direction,
    },
    CalleeUpdate {
        fork: usize,
        early_media: Direction,
    },
    Ends {
        fork: usize,
    },
    Crowd,
    Answers {
        fork: usize,
        sdp: Answer,
    },
    Fails {
        rerouted: bool,
    },
}

/// The description a 2xx carries.
#[derive(Clone, Copy, Debug)]
enum Answer {
    Own,
    Repeated,
    Hold,
}

/// One fork as the test drives it.
#[derive(Clone, Debug)]
struct Fork {
    tag: &'static str,
    at: [&'static str; 2],
    party: [&'static str; 2],
    /// Which of its two addresses it describes.
    slot: usize,
    version: u32,
    rseq: u32,
    a_tag: Option<String>,
    reliable_answer: bool,
    previewed: bool,
    updated: bool,
    live: bool,
}

impl Fork {
    fn new((tag, at, party): Planned) -> Self {
        Self {
            tag,
            at,
            party,
            slot: 0,
            version: FIRST_VERSION,
            rseq: 0,
            a_tag: None,
            reliable_answer: false,
            previewed: false,
            updated: false,
            live: true,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.at.get(self.slot).copied().unwrap_or(FORK_A).parse().unwrap()
    }

    /// Its description as it stands, with `extra`.
    fn description(&self, extra: &str) -> String {
        described(self.tag, &self.addr().to_string(), self.version, extra)
    }

    /// It describes its other address, in a new version of its description.
    fn moves(&mut self) {
        self.slot = 1 - self.slot;
        self.version += 1;
    }
}

/// A case's draws: the next step given the forks as they stand. A case
/// that plans the crowd (`planned`) has fork C state no description before
/// its 2xx, so the described dialogs never pass the cap; `crowd` is whether
/// the crowd is still to come. A failure of the `first` attempt alone may be
/// routed again. A fork previews another address only before its reliable
/// answer: a description in a later response to the INVITE repeats that
/// answer (RFC 3261 §13.2.1).
fn draw_step(
    draw: &mut Draw,
    forks: &[Fork],
    (planned, crowd): (bool, &mut bool),
    (step, first): (u64, bool),
) -> Step {
    let live: Vec<usize> =
        (0..forks.len().min(3)).filter(|&i| forks.get(i).is_some_and(|f| f.live)).collect();
    let pick =
        |draw: &mut Draw| live.get(draw.below(live.len() as u64) as usize).copied().unwrap_or(0);
    if step >= EARLY_STEPS || draw.chance(1, 12) {
        if draw.chance(1, 10) {
            return Step::Fails { rerouted: first && draw.chance(1, 2) };
        }
        let fork = pick(draw);
        let reliable = forks.get(fork).is_some_and(|f| f.reliable_answer);
        let sdp = match (reliable, draw.below(3)) {
            (true, 0) => Answer::Repeated,
            (false, 0) => Answer::Hold,
            _ => Answer::Own,
        };
        return Step::Answers { fork, sdp };
    }
    if *crowd && draw.chance(1, 6) {
        *crowd = false;
        return Step::Crowd;
    }
    let fork = pick(draw);
    let Some(f) = forks.get(fork) else { return Step::Fails { rerouted: false } };
    let may_describe = !(fork == 2 && planned);
    match draw.below(10) {
        0..=3 => Step::Reliable {
            fork,
            described: may_describe && draw.chance(1, 2),
            early_media: draw.early_media(),
            on_prack: if draw.chance(1, 4) { Some(draw.direction()) } else { None },
        },
        4 | 5 => {
            let described = may_describe && draw.chance(2, 3);
            Step::Unreliable {
                fork,
                described,
                early_media: draw.early_media(),
                moves: described && !f.reliable_answer && draw.chance(1, 2),
            }
        }
        6 if f.a_tag.is_some() => Step::CallerUpdate { fork, early_media: draw.direction() },
        7 if f.a_tag.is_some() && !f.updated => {
            Step::CalleeUpdate { fork, early_media: draw.direction() }
        }
        8 if live.len() > 1 => Step::Ends { fork },
        _ => Step::Reliable {
            fork,
            described: false,
            early_media: draw.early_media(),
            on_prack: None,
        },
    }
}

fn pem(early_media: Option<Direction>) -> Vec<(&'static str, &'static str)> {
    let value = match early_media {
        Some(Direction::SendRecv) => "sendrecv",
        Some(Direction::SendOnly) => "sendonly",
        Some(Direction::RecvOnly) => "recvonly",
        Some(Direction::Inactive) => "inactive",
        None => return Vec::new(),
    };
    vec![("P-Early-Media", value)]
}

/// Fork `tag`'s description at `at`, its version `version`, with `extra`.
fn described(tag: &str, at: &str, version: u32, extra: &str) -> String {
    let first = format!("{FIRST_VERSION} {FIRST_VERSION}");
    answer(tag, at).replace(&first, &format!("{FIRST_VERSION} {version}")) + extra
}

fn sends(direction: Direction) -> bool {
    matches!(direction, Direction::SendRecv | Direction::SendOnly)
}

/// What a side was told, as the table names it.
fn as_held(rtp: SocketAddr, direction: Direction) -> Held {
    if rtp.ip().is_unspecified() && direction == Direction::Inactive {
        Held::Closed
    } else {
        Held::At(rtp, direction)
    }
}

fn told(forked: &Forked, side: AnchorSideId) -> Vec<Held> {
    forked.told().into_iter().filter(|t| t.0 == side).map(|t| as_held(t.1, t.2)).collect()
}

/// Where a case's steps come from: drawn from a seed's stream, or written
/// out.
enum Steps {
    /// `planned` and `crowd` as [`draw_step`] reads them.
    Drawn {
        draw: Draw,
        planned: bool,
        crowd: bool,
    },
    Written(std::vec::IntoIter<Step>),
}

impl Steps {
    /// The steps seed `seed` draws: its first draw plans the crowd or not.
    fn drawn(seed: u64) -> Self {
        let mut draw = Draw(seed);
        let planned = draw.chance(1, 3);
        Self::Drawn { draw, planned, crowd: planned }
    }

    /// The steps `steps`, played in turn; the last is the call's final.
    fn written(steps: Vec<Step>) -> Self {
        Self::Written(steps.into_iter())
    }

    /// The next step given the forks as they stand, the step's number in its
    /// attempt and whether the attempt is the first.
    fn next(&mut self, forks: &[Fork], at: (u64, bool)) -> Option<Step> {
        match self {
            Self::Drawn { draw, planned, crowd } => {
                Some(draw_step(draw, forks, (*planned, crowd), at))
            }
            Self::Written(steps) => steps.next(),
        }
    }

    /// The call dials again: a drawn attempt after the first plans no crowd.
    fn dials(&mut self) {
        if let Self::Drawn { planned, crowd, .. } = self {
            (*planned, *crowd) = (false, false);
        }
    }
}

/// The case's record, printed with every failure.
struct Case {
    label: String,
    steps: Vec<Step>,
}

impl Case {
    fn fail(&self, what: &str) -> String {
        format!(
            "forked property {} after step {} {:?}: {what}; steps {:?}",
            self.label,
            self.steps.len(),
            self.steps.last(),
            self.steps
        )
    }
}

/// The checks at a point of the call: what each side was last told is the
/// table's, each side was told once per change of what it holds and never
/// else, and the dialogs the table drops and each closing of the callee side
/// are counted.
fn check(forked: &Forked, model: &Model, case: &Case, at: &str) {
    let what = |check: &str| case.fail(&format!("{at}: {check}"));
    let callee = told(forked, AnchorSideId::Callee);
    let caller = told(forked, AnchorSideId::Caller);
    assert_eq!(callee.last().copied(), model.callee.held, "{}", what("the callee side's last"));
    assert_eq!(callee.len(), model.callee.changes, "{}", what("the callee side once per change"));
    assert_eq!(caller.last().copied(), model.caller.held, "{}", what("the caller side's last"));
    assert_eq!(caller.len(), model.caller.changes, "{}", what("the caller side once per change"));
    let metrics = forked.anchored.scene.b2bua.metrics();
    assert_eq!(metrics.early_dialogs_untracked_total(), model.untracked, "{}", what("untracked"));
    assert_eq!(
        metrics.early_answers_closed_total(),
        model.closed_at_answer,
        "{}",
        what("closed answers")
    );
    assert_eq!(metrics.anchor_sides_closed_total(), model.closings, "{}", what("closings"));
}

/// The players of one attempt's forks, two to a fork: one at each of its
/// addresses.
struct Voices(Vec<Player>);

impl Voices {
    /// Fork `i`'s player at the address it describes, and its index.
    fn of(&self, i: usize, fork: &Fork) -> Option<(usize, &Player)> {
        let index = i * 2 + fork.slot;
        self.0.get(index).map(|p| (index, p))
    }
}

/// The parties speak for 2 s as their directions allow, while one of the
/// attempt's three forks is attached or answered: the media rules judge
/// what the relay forwards. `voices` are the players of the attempt's
/// forks, whose streams are counted from `base`. A fork's stream is new at
/// each change of its attachment and once it is a dialog the cap dropped
/// earlier, and the caller's at each change of the dialog attached and at
/// the answer ([`Streams`]).
async fn speak(
    forked: &Forked,
    (model, forks): (&Model, &[Fork]),
    (alice, voices): (&Player, &Voices),
    streams: &mut Streams,
    base: usize,
) {
    let Some(Held::At(at, callee_direction)) = model.callee.held else { return };
    let Some(attached) = forks.iter().take(3).position(|f| f.addr() == at) else { return };
    let clips = [ClipName::Bob, ClipName::Charlie, ClipName::Bob];
    let h = &forked.anchored.scene.h;
    let mut plays = Vec::new();
    if sends(toward_caller(Some(callee_direction))) {
        let said = (reference_clip(ClipName::Alice), forked.anchored.at(SIDE_A));
        plays.push(streams.caller(alice, (at, model.answered), said));
    }
    for (i, fork) in forks.iter().take(3).enumerate() {
        let own = model.dialog(fork.tag).map(|d| d.early_media);
        let may = if model.answered {
            i == attached && sends(callee_direction)
        } else {
            fork.live
                && model.dialog(fork.tag).is_some_and(|d| d.described)
                && own.is_some_and(|em| sends(narrowed(em)))
        };
        if let (true, Some((index, player)), Some(clip)) = (may, voices.of(i, fork), clips.get(i)) {
            let said = (reference_clip(*clip), forked.anchored.at(SIDE_B));
            let fork_returned =
                !model.answered && model.dialog(fork.tag).is_some_and(|d| d.returned);
            let under = (i == attached, fork_returned);
            let party = fork.party.get(fork.slot).copied().unwrap_or_default();
            plays.push(streams.play(h, (base + index, party), player, under, said));
        }
    }
    forked.anchored.scene.h.advance(std::time::Duration::from_secs(2)).await;
    for (play, ssrc) in plays {
        streams.sent(ssrc, play.await.unwrap());
    }
    forked.anchored.scene.h.advance(HOP * 2).await;
}

/// The callee's early UPDATE from fork `f`, carrying `early_media`, which
/// the table takes as the UPDATE is relayed, checked then and once the
/// caller's 200 crossed.
async fn callee_updates(
    (forked, model, case): (&mut Forked, &mut Model, &Case),
    f: &mut Fork,
    early_media: Direction,
) {
    f.updated = true;
    forked.uas.adopt_to_tag(f.tag);
    let mut bobs = forked.uas.dialog();
    let (name, value) = pem(Some(early_media)).into_iter().next().unwrap_or_default();
    let mut update =
        bobs.send_request(InDialogMethod::Update).with_header(name, value).send().await;
    let mut hers = forked.anchored.scene.alice.receive("UPDATE").await;
    model.states_inside(f.tag, f.addr(), false, Some(early_media));
    check(forked, model, case, "at the UPDATE relayed");
    hers.respond(200, "OK").await;
    update.expect(200).await;
    forked.anchored.scene.h.advance(HOP).await;
}

/// Plays step `step`, the last of `case`, on the wire and in the table.
async fn play(
    (forked, model): (&mut Forked, &mut Model),
    forks: &mut Vec<Fork>,
    (step, case): (&Step, &Case),
) -> Option<scenario_harness::Dialog> {
    match step.clone() {
        Step::Reliable { fork, described: with, early_media, on_prack } => {
            let f = forks.get_mut(fork)?;
            f.rseq += 1;
            let sdp = with.then(|| f.description(""));
            let code = if with { 183 } else { 180 };
            let a_tag = forked
                .says_pracked(
                    code,
                    f.tag,
                    f.rseq,
                    sdp.as_deref(),
                    &pem(early_media),
                    &pem(on_prack),
                )
                .await;
            f.a_tag = Some(a_tag);
            f.reliable_answer |= with;
            let (tag, at) = (f.tag, f.addr());
            model.states(tag, at, with, early_media);
            if let Some(on_prack) = on_prack {
                model.states_inside(tag, at, false, Some(on_prack));
            }
        }
        Step::Unreliable { fork, described: with, early_media, moves } => {
            let f = forks.get_mut(fork)?;
            if moves {
                f.moves();
            }
            let mut said = forked
                .uas
                .respond(if with { 183 } else { 180 }, "Session Progress")
                .with_to_tag(f.tag);
            for (name, value) in pem(early_media) {
                said = said.with_header(name, value);
            }
            match with {
                true => said.with_sdp(&f.description("")).await,
                false => said.await,
            }
            forked.call.expect(if with { 183 } else { 180 }).await;
            forked.anchored.scene.h.advance(HOP).await;
            f.previewed |= with;
            model.states(f.tag, f.addr(), with, early_media);
        }
        Step::CallerUpdate { fork, early_media } => {
            let f = forks.get(fork)?;
            forked.updates(f.a_tag.as_deref()?, &pem(Some(early_media))).await;
            model.states_inside(f.tag, f.addr(), false, Some(early_media));
        }
        Step::CalleeUpdate { fork, early_media } => {
            let f = forks.get_mut(fork)?;
            callee_updates((forked, model, case), f, early_media).await;
        }
        Step::Ends { fork } => {
            let f = forks.get_mut(fork)?;
            f.live = false;
            forked.ends(f.tag).await;
            model.ends(f.tag);
        }
        Step::Crowd => {
            for n in 0..CROWD {
                let tag: &'static str =
                    ["crowd-1", "crowd-2", "crowd-3", "crowd-4", "crowd-5", "crowd-6"].get(n)?;
                let at: &'static str = [
                    "198.51.100.41:5004",
                    "198.51.100.42:5004",
                    "198.51.100.43:5004",
                    "198.51.100.44:5004",
                    "198.51.100.45:5004",
                    "198.51.100.46:5004",
                ]
                .get(n)?;
                let mut fork = Fork::new((tag, [at, at], [tag, tag]));
                fork.rseq = 1;
                forked.says(183, tag, 1, Some(&answer(tag, at)), &[]).await;
                model.states(tag, fork.addr(), true, None);
                forks.push(fork);
            }
        }
        Step::Answers { fork, sdp } => {
            let f = forks.get(fork)?;
            let (body, direction) = match sdp {
                Answer::Own => (Some(f.description("")), Some(Direction::SendRecv)),
                Answer::Repeated => (None, None),
                Answer::Hold => {
                    let mut held = f.clone();
                    held.version += 1;
                    (Some(held.description("a=sendonly\r\n")), Some(Direction::SendOnly))
                }
            };
            let dialog = forked.answers(f.tag, body.as_deref()).await;
            model.answers(f.tag, f.addr(), direction);
            return Some(dialog);
        }
        Step::Fails { rerouted: false } => {
            forked.fails(false).await;
            model.fails();
        }
        Step::Fails { rerouted: true } => {
            forked.fails_consulted().await;
            model.fails();
        }
    }
    None
}

/// Case `seed`: its draws, played and checked step by step, then the call
/// ended, checked once more, and the run's verdicts.
async fn run_case(seed: u64) {
    let name = format!("anchored-forked-property-{seed}");
    run((&name, &format!("seed {seed}")), Steps::drawn(seed), |recorded| recorded).await;
}

/// The case `label` of `steps`, its harness named `name` and its relay
/// binding its ports through the network `network` makes of the recorded
/// one: played and checked step by step, then the call ended, checked once
/// more, and the run's verdicts; the gating findings the returned dialogs'
/// waivers covered. Its subject is that the relay loses nothing it owes:
/// the media measure accepts no packet kept.
async fn run(
    (name, label): (&str, &str),
    mut steps: Steps,
    network: impl FnOnce(Arc<dyn SignalingNetwork>) -> Arc<dyn SignalingNetwork>,
) -> u64 {
    let mut forked = Forked::consulting_on(name, network).await;
    forked.anchored.scene.h.listener_quality(ListenerQuality::NOTHING_LOST);
    forked.anchored.scene.h.measure_quality(ListenerQuality::NOTHING_LOST);
    let alice = forked.anchored.player("alice-media", ALICE_MEDIA).await;
    let (mut forks, mut voices) = attempt(&forked, 0).await;
    let mut retired = Vec::new();
    let mut model = Model::new(ALICE_MEDIA.parse().unwrap());
    let mut case = Case { label: label.to_string(), steps: Vec::new() };
    check(&forked, &model, &case, "at the INVITE");
    let mut streams = Streams::default();
    let mut answered;
    let (mut n, mut tried) = (0, 0);
    loop {
        let step = steps.next(&forks, (n, tried == 0)).expect("a written case ends on its final");
        case.steps.push(step.clone());
        answered = play((&mut forked, &mut model), &mut forks, (&step, &case)).await;
        check(&forked, &model, &case, "after the step");
        match step {
            Step::Fails { rerouted: false } => break,
            Step::Fails { rerouted: true } => {
                forked.dials().await;
                model.dials();
                check(&forked, &model, &case, "at the next dial");
                tried += 1;
                n = 0;
                steps.dials();
                let (next, spoken) = attempt(&forked, tried).await;
                forks = next;
                retired.extend(std::mem::replace(&mut voices, spoken).0);
                continue;
            }
            _ => {}
        }
        let base = tried * 6;
        speak(&forked, (&model, &forks), (&alice, &voices), &mut streams, base).await;
        if matches!(step, Step::Answers { .. }) {
            break;
        }
        n += 1;
    }
    eprintln!("forked property {label}: {:?}", case.steps);
    streams.assert_apart();
    let by_alice = alice.stop().await;
    let mut by_forks = Vec::new();
    for player in retired.into_iter().chain(voices.0) {
        let at = player.local_addr();
        by_forks.push((at, player.stop().await));
    }
    if let Some(mut dialog) = answered {
        forked.anchored.scene.hangup(&mut dialog).await;
    }
    forked.anchored.scene.h.advance(HOP).await;
    check(&forked, &model, &case, "at the call's end");
    streams.assert_heard(&by_alice, &by_forks);
    let report = forked.anchored.finish().await;
    let returned = streams.waived(&report);
    eprintln!("forked property {label}: waived returned {returned}");
    returned
}

/// Attempt `tried`'s three forks and their players.
async fn attempt(forked: &Forked, tried: usize) -> (Vec<Fork>, Voices) {
    let mut forks = Vec::new();
    let mut voices = Vec::new();
    for planned in ATTEMPTS.get(tried).copied().unwrap_or_default() {
        let (_, at, party) = planned;
        for (party, at) in party.into_iter().zip(at) {
            voices.push(forked.anchored.player(party, at).await);
        }
        forks.push(Fork::new(planned));
    }
    (forks, Voices(voices))
}

#[tokio::test(start_paused = true)]
async fn a_forked_callees_side_holds_the_attached_dialog_the_winner_or_is_closed() {
    let one = std::env::var("FORKED_PROPERTY_SEED").ok().and_then(|s| s.parse::<u64>().ok());
    let cases =
        std::env::var("FORKED_PROPERTY_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(CASES);
    let seeds: Vec<u64> = one.map_or_else(|| (0..cases).collect(), |seed| vec![seed]);
    for seed in seeds {
        run_case(seed).await;
    }
}
