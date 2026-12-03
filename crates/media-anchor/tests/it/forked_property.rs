//! A property of a forked callee's early dialogs (I1, I2, I3): drawn
//! sequences on three forks of reliable and unreliable provisionals, with
//! and without a description, each `P-Early-Media` value or none, on an
//! 18x, on the 200 to the caller's PRACK, on the 200 to her UPDATE and on
//! the callee's own early UPDATE; 199s; an optional crowd of six more
//! described dialogs, which fills the table; then a 2xx from a live fork,
//! with its description, with none after a reliable answer, or stating a
//! hold, or the leg's failure, its consult letting it stand or, on the first
//! attempt, routing the call again to a callee that forks the same way: a
//! second attempt of its own three forks. The test keeps its own table of
//! what it sent ([`model`]) and asserts after every step that the relay's
//! callee side was last told what the table expects, that a side is told
//! only when what it holds changes, and that the dialogs the table drops are
//! counted. The parties speak as their directions allow while one of the
//! forks is attached, so the media rules judge every relay decision. Each
//! case runs a full call, terminated and reaped, the RFC audit on.
//!
//! `FORKED_PROPERTY_SEED=n` runs case `n` alone; else the cases
//! `0..FORKED_PROPERTY_CASES` (default [`CASES`]) run in turn.

mod model;
mod streams;

use std::net::SocketAddr;

use b2bua::anchor::{AnchorSideId, Direction};
use media_harness::player::Player;
use media_harness::{reference_clip, ClipName};
use scenario_harness::WaiverScope;
use sip_message::generators::InDialogMethod;

use crate::forked::{answer, Forked, FORK_A, FORK_B};
use crate::scene::{ALICE_MEDIA, HOP, SIDE_A, SIDE_B};
use model::{narrowed, Held, Model};
use streams::{CallerUnder, Streams, Waived};

/// The cases one run draws by default.
const CASES: u64 = 48;

/// Fork C's media address (RFC 5737).
const FORK_C: &str = "198.51.100.22:5008";

/// Each attempt's three forks: tag, media address (RFC 5737) and media party.
const ATTEMPTS: [[(&str, &str, &str); 3]; 2] = [
    [
        ("fork-a", FORK_A, "fork-a-media"),
        ("fork-b", FORK_B, "fork-b-media"),
        ("fork-c", FORK_C, "fork-c-media"),
    ],
    [
        ("fork-d", "198.51.100.23:5010", "fork-d-media"),
        ("fork-e", "198.51.100.24:5012", "fork-e-media"),
        ("fork-f", "198.51.100.25:5014", "fork-f-media"),
    ],
];

/// The dialogs of the crowd: with two described forks they fill the table.
const CROWD: usize = 6;

/// The most early steps a case draws before its final.
const EARLY_STEPS: u64 = 9;

/// A splitmix64 stream: the same seed draws the same case.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn chance(&mut self, in_: u64, of: u64) -> bool {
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
    Unreliable {
        fork: usize,
        described: bool,
        early_media: Option<Direction>,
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
    at: &'static str,
    party: &'static str,
    rseq: u32,
    a_tag: Option<String>,
    reliable_answer: bool,
    previewed: bool,
    updated: bool,
    live: bool,
}

impl Fork {
    fn new(tag: &'static str, at: &'static str, party: &'static str) -> Self {
        Self {
            tag,
            at,
            party,
            rseq: 0,
            a_tag: None,
            reliable_answer: false,
            previewed: false,
            updated: false,
            live: true,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.at.parse().unwrap()
    }
}

/// A case's draws: the next step given the forks as they stand. A case
/// that plans the crowd (`planned`) has fork C state no description before
/// its 2xx, so the described dialogs never pass the cap; `crowd` is whether
/// the crowd is still to come. A failure of the `first` attempt alone may be
/// routed again.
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
        4 | 5 => Step::Unreliable {
            fork,
            described: may_describe && draw.chance(2, 3),
            early_media: draw.early_media(),
        },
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
    answer(tag, at).replace("2808844564 2808844564", &format!("2808844564 {version}")) + extra
}

/// The caller's direction under the attached dialog's early media.
fn reversed(direction: Direction) -> Direction {
    match direction {
        Direction::SendOnly => Direction::RecvOnly,
        Direction::RecvOnly => Direction::SendOnly,
        other => other,
    }
}

fn sends(direction: Direction) -> bool {
    matches!(direction, Direction::SendRecv | Direction::SendOnly)
}

/// What the callee side was told, as the table names it.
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

/// The case's record, printed with every failure.
struct Case {
    seed: u64,
    steps: Vec<Step>,
}

impl Case {
    fn fail(&self, what: &str) -> String {
        format!(
            "forked property seed {} after step {} {:?}: {what}; steps {:?}",
            self.seed,
            self.steps.len(),
            self.steps.last(),
            self.steps
        )
    }
}

/// The checks after a step: what the callee side was last told is the
/// table's, a side is told again only when what it holds changes, and the
/// dialogs the table drops and each closing of the callee side are counted.
fn check(forked: &Forked, model: &Model, case: &Case, told_before: (usize, usize)) {
    let callee = told(forked, AnchorSideId::Callee);
    let caller = told(forked, AnchorSideId::Caller);
    assert_eq!(
        callee.last().copied(),
        model.held,
        "{}",
        case.fail("the callee side's last statement")
    );
    assert_eq!(
        callee.len(),
        model.changes,
        "{}",
        case.fail("the callee side told once per change")
    );
    for pair in caller.get(told_before.1.saturating_sub(1)..).unwrap_or_default().windows(2) {
        assert_ne!(
            pair.first(),
            pair.get(1),
            "{}",
            case.fail("the caller side told again unchanged")
        );
    }
    if let (Some(attached), false) = (model.attached(), model.answered) {
        let expected =
            Held::At(ALICE_MEDIA.parse().unwrap(), reversed(narrowed(attached.early_media)));
        assert_eq!(
            caller.last().copied(),
            Some(expected),
            "{}",
            case.fail("the caller side's direction")
        );
    }
    let metrics = forked.anchored.scene.b2bua.metrics();
    assert_eq!(
        metrics.early_dialogs_untracked_total(),
        model.untracked,
        "{}",
        case.fail("untracked dialogs")
    );
    assert_eq!(
        metrics.early_answers_closed_total(),
        model.closed_at_answer,
        "{}",
        case.fail("closed answers")
    );
    assert_eq!(metrics.anchor_sides_closed_total(), model.closings, "{}", case.fail("closings"));
}

/// The parties speak for 2 s as their directions allow, while one of the
/// attempt's three forks is attached or answered: the media rules judge
/// what the relay forwards. `voices` are alice's player and those of the
/// attempt's forks, whose streams are counted from `base`. A fork's stream
/// is new at each change of its attachment, and the caller's and the
/// attached fork's while a dialog the cap dropped earlier is attached; the
/// caller's also from a re-route past a narrowing to the answer
/// ([`Streams`]).
async fn speak(
    forked: &Forked,
    (model, forks): (&Model, &[Fork]),
    (alice, voices): (&Player, &[Player]),
    streams: &mut Streams,
    base: usize,
) {
    let Some(Held::At(at, callee_direction)) = model.held else { return };
    let Some(attached) = forks.iter().take(3).position(|f| f.addr() == at) else { return };
    let returned = !model.answered
        && forks.get(attached).and_then(|f| model.dialog(f.tag)).is_some_and(|d| d.returned);
    let clips = [ClipName::Bob, ClipName::Charlie, ClipName::Bob];
    let h = &forked.anchored.scene.h;
    let mut plays = Vec::new();
    if sends(reversed(callee_direction)) {
        let said = (reference_clip(ClipName::Alice), forked.anchored.at(SIDE_A));
        let under = CallerUnder::of(returned, model.rerouted_past_narrowing && !model.answered);
        plays.push(streams.caller(h, alice, under, said));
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
        if let (true, Some(player), Some(clip)) = (may, voices.get(i), clips.get(i)) {
            let said = (reference_clip(*clip), forked.anchored.at(SIDE_B));
            let under = (i == attached, returned);
            plays.push(streams.play(h, (base + i, fork.party), player, under, said));
        }
    }
    forked.anchored.scene.h.advance(std::time::Duration::from_secs(2)).await;
    for play in plays {
        play.await.unwrap();
    }
    forked.anchored.scene.h.advance(HOP * 2).await;
}

/// Plays step `step` on the wire and in the table.
async fn play(
    forked: &mut Forked,
    model: &mut Model,
    forks: &mut Vec<Fork>,
    step: &Step,
) -> Option<scenario_harness::Dialog> {
    match step.clone() {
        Step::Reliable { fork, described: with, early_media, on_prack } => {
            let f = forks.get_mut(fork)?;
            f.rseq += 1;
            let sdp = with.then(|| answer(f.tag, f.at));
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
                model.states_inside(tag, at, on_prack);
            }
        }
        Step::Unreliable { fork, described: with, early_media } => {
            let f = forks.get_mut(fork)?;
            let mut said = forked
                .uas
                .respond(if with { 183 } else { 180 }, "Session Progress")
                .with_to_tag(f.tag);
            for (name, value) in pem(early_media) {
                said = said.with_header(name, value);
            }
            match with {
                true => said.with_sdp(&answer(f.tag, f.at)).await,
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
            model.states_inside(f.tag, f.addr(), early_media);
        }
        Step::CalleeUpdate { fork, early_media } => {
            let f = forks.get_mut(fork)?;
            f.updated = true;
            forked.uas.adopt_to_tag(f.tag);
            let mut bobs = forked.uas.dialog();
            let (name, value) = pem(Some(early_media)).into_iter().next()?;
            let mut update =
                bobs.send_request(InDialogMethod::Update).with_header(name, value).send().await;
            forked.anchored.scene.alice.receive("UPDATE").await.respond(200, "OK").await;
            update.expect(200).await;
            forked.anchored.scene.h.advance(HOP).await;
            model.states_inside(f.tag, f.addr(), early_media);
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
                let mut fork = Fork::new(tag, at, tag);
                fork.rseq = 1;
                forked.says(183, tag, 1, Some(&answer(tag, at)), &[]).await;
                model.states(tag, fork.addr(), true, None);
                forks.push(fork);
            }
        }
        Step::Answers { fork, sdp } => {
            let f = forks.get(fork)?;
            let (body, direction) = match sdp {
                Answer::Own => (Some(answer(f.tag, f.at)), Some(Direction::SendRecv)),
                Answer::Repeated => (None, None),
                Answer::Hold => (
                    Some(described(f.tag, f.at, 2808844565, "a=sendonly\r\n")),
                    Some(Direction::SendOnly),
                ),
            };
            let dialog = forked.answers(f.tag, body.as_deref()).await;
            model.answers(f.tag, f.addr(), direction);
            return Some(dialog);
        }
        Step::Fails { rerouted } => {
            forked.fails(rerouted).await;
            model.fails(rerouted);
        }
    }
    None
}

/// Case `seed`: its draws, played and checked step by step, then the call
/// ended and the run's verdicts.
async fn run_case(seed: u64) {
    let mut draw = Draw(seed);
    let mut forked = Forked::consulting(&format!("anchored-forked-property-{seed}")).await;
    let why = "the relay's callee side is attached to one early dialog at a time";
    forked
        .anchored
        .scene
        .h
        .waive(WaiverScope::rule("media-sequence", why).on_party("relay").conditional());
    let alice = forked.anchored.player("alice-media", ALICE_MEDIA).await;
    let (mut forks, mut voices) = attempt(&forked, 0).await;
    let mut retired = Vec::new();
    let mut model = Model::default();
    let mut planned = draw.chance(1, 3);
    let mut crowd = planned;
    let mut case = Case { seed, steps: Vec::new() };
    let mut streams = Streams::default();
    let mut answered;
    let (mut n, mut tried) = (0, 0);
    loop {
        let step = draw_step(&mut draw, &forks, (planned, &mut crowd), (n, tried == 0));
        let told_before =
            (told(&forked, AnchorSideId::Callee).len(), told(&forked, AnchorSideId::Caller).len());
        case.steps.push(step.clone());
        answered = play(&mut forked, &mut model, &mut forks, &step).await;
        check(&forked, &model, &case, told_before);
        match step {
            Step::Fails { rerouted: false } => break,
            Step::Fails { rerouted: true } => {
                tried += 1;
                (n, planned, crowd) = (0, false, false);
                let (next, spoken) = attempt(&forked, tried).await;
                forks = next;
                retired.extend(std::mem::replace(&mut voices, spoken));
                continue;
            }
            _ => {}
        }
        let base = tried * 3;
        speak(&forked, (&model, &forks), (&alice, &voices), &mut streams, base).await;
        if matches!(step, Step::Answers { .. }) {
            break;
        }
        n += 1;
    }
    eprintln!("forked property seed {seed}: {:?}", case.steps);
    streams.assert_apart();
    for player in std::iter::once(alice).chain(retired).chain(voices) {
        player.stop().await;
    }
    if let Some(mut dialog) = answered {
        forked.anchored.scene.hangup(&mut dialog).await;
    }
    let report = forked.anchored.finish().await;
    let Waived { fork, relay, returned, rerouted } = streams.waived(&report);
    let armed = model.rerouted_past_narrowing;
    eprintln!(
        "forked property seed {seed}: waived fork-charged {fork}, relay-charged {relay}, \
         returned {returned}, rerouted {rerouted}; re-routed past a narrowing {armed}"
    );
}

/// Attempt `tried`'s three forks and their players.
async fn attempt(forked: &Forked, tried: usize) -> (Vec<Fork>, Vec<Player>) {
    let mut forks = Vec::new();
    let mut voices = Vec::new();
    for (tag, at, party) in ATTEMPTS.get(tried).copied().unwrap_or_default() {
        voices.push(forked.anchored.player(party, at).await);
        forks.push(Fork::new(tag, at, party));
    }
    (forks, voices)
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
