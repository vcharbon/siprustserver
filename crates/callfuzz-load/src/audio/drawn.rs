//! What the parties of a call say, drawn: one dimension of the draw each
//! ([`callfuzz::dims`], those of the audio), from a stream of its own forked
//! off the call's seed, so none moves a message or another's values. A party
//! talks from the answer to the end; what is drawn on it changes that talk at
//! instants a drawn gap apart ([`callfuzz::Gap`]). Pure.

use std::time::Duration;

use callfuzz::{dims, Dim, FuzzConfig, Gap, Refusal, Requester, Rng};
use pivot_schema::media::{Continues, StreamStart};
use pivot_schema::path::PathHop;
use rtp_player_core::Opening;

use super::moves::Move;
use super::section::{CALLEE, CALLER};
use super::steps::ANSWERED;

/// How long the parties talk past the last thing drawn, at least: past the
/// judgement's failing threshold, whatever the gap.
const LAST_MS: u64 = 700;

/// The changes of one party's talk that its dimensions draw, at most, and those
/// it holds where the gap is short.
const MAX_CHANGES: usize = 3;
const MAX_CHANGES_IN_A_ROW: u64 = 6;

/// The least talk before and after a leap, in ms: a receiver follows one once
/// two packets in a row are numbered after it (RFC 3550 §A.1).
const BESIDE_A_LEAP_MS: u64 = 3 * PTIME_MS;

/// The most talk on either side of a digit, in ms.
const BESIDE_DIGITS_MS: u64 = 200;

/// How long the end of a digit is said beside its own length, what follows it in
/// its talk as much later: the packets that end it (RFC 4733 §2.5.1.4).
const DIGIT_ENDS_MS: u64 = 3 * PTIME_MS;

/// The packet time of what a party says.
pub(super) const PTIME_MS: u64 = 20;

/// The end packets of a telephone event (RFC 4733 §2.5.1.4).
const EVENT_ENDS: u64 = 3;

/// The callee's place among a call's parties.
const SECOND: usize = 1;

/// The legs of a call's parties.
const NAMES: [&str; 2] = [CALLER, CALLEE];

/// The audio of one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drawn {
    /// The caller's, then the callee's.
    pub(super) parties: [Said; 2],
    /// Whether the callee talks from its first description on, before the
    /// answer.
    pub(super) before_answer: Option<Announced>,
    /// The party that asks the other to call elsewhere, and is refused.
    pub(crate) refers: Option<usize>,
    /// The move of one party's audio, past all else.
    pub(crate) moves: Option<Move>,
    /// The call's: what its parties' numbers, paths and voices are drawn from.
    pub(super) seed: u64,
    /// The call's among those of its run, whose keys are then its own.
    pub(super) number: u64,
    notes: Vec<Note>,
    lasts_ms: u64,
    change_gap: Gap,
    last_ms: u64,
}

/// Who the callee is before the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Announced {
    /// The source that talks after it.
    Itself,
    /// A source of its own.
    Another,
}

/// What one party says from the answer on, and the path it crosses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Said {
    pub(super) opening: Opening,
    /// One after another, the last to the end of the call.
    pub(super) talks: Vec<Talk>,
    pub(super) hops: Vec<PathHop>,
    pub(super) stranger: Option<Visit>,
}

/// One talk without a pause, its instants after the answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Talk {
    pub(super) from_ms: u64,
    /// `None` to the end of the call.
    pub(super) until_ms: Option<u64>,
    pub(super) source: u32,
    /// What it changes of the talk before it.
    pub(super) opened_by: Option<Dim>,
    /// How far it leaps in the numbering its source left; `None` for a source
    /// not heard before.
    pub(super) continues: Option<Continues>,
    pub(super) marker: Option<bool>,
    pub(super) digits: Vec<Digit>,
}

/// A telephone event, `at_ms` into its talk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Digit {
    pub(super) at_ms: u64,
    pub(super) code: u8,
    pub(super) lasts_ms: u64,
}

impl Digit {
    pub(super) fn packets(self) -> u64 {
        self.lasts_ms / PTIME_MS + EVENT_ENDS
    }
}

/// The RTP of a socket that is no party's, sent where a party's goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Visit {
    pub(super) from_ms: u64,
    pub(super) lasts_ms: u64,
}

/// One thing drawn, and when it comes to pass.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Note {
    dim: Dim,
    party: usize,
    when: When,
    text: String,
}

/// When a thing drawn comes to pass, the earlier first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum When {
    BeforeAnswer,
    /// So many ms after the answer.
    After(u64),
    /// Once the REFER of a party is refused.
    Referred,
    /// Once the re-INVITE that moves a party is answered.
    Moved,
}

/// What a call's signalling lets be drawn on its audio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admits {
    /// The descriptions of both parties bind telephone events (RFC 3264
    /// §5.1).
    pub digits: bool,
    /// A REFER, then a re-INVITE, may be its last acts before its BYE.
    pub acts: bool,
}

/// A change of a party's talk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Source { back: bool, gap_ms: u64 },
    Leap { timestamp_ms: i64, sequence: i16, marker: Option<bool> },
    Silence { ms: u64, counted: bool },
    Marker { set: bool },
}

impl Change {
    fn dim(self) -> Dim {
        match self {
            Change::Source { .. } => Dim::Source,
            Change::Leap { .. } => Dim::Leap,
            Change::Silence { .. } => Dim::Silence,
            Change::Marker { .. } => Dim::Marker,
        }
    }

    /// The silence before the talk it opens.
    fn gap_ms(self) -> u64 {
        match self {
            Change::Source { gap_ms, .. } => gap_ms,
            Change::Silence { ms, .. } => ms,
            Change::Marker { set: false } => 400,
            Change::Leap { .. } | Change::Marker { set: true } => 0,
        }
    }

    fn text(self) -> String {
        match self {
            Change::Source { back, gap_ms } => {
                format!("{}+{gap_ms}ms", if back { "back" } else { "new" })
            }
            Change::Leap { timestamp_ms, sequence, marker } => {
                let marked = marker.map_or("", |set| if set { ",marked" } else { ",unmarked" });
                format!("ts{timestamp_ms:+}ms,seq{sequence:+}{marked}")
            }
            Change::Silence { ms, counted } => {
                format!("{ms}ms{}", if counted { "" } else { ",uncounted" })
            }
            Change::Marker { set } => if set { "amid" } else { "missing" }.to_owned(),
        }
    }
}

impl Said {
    /// Whether its numbering follows the time under each of its sources.
    pub(super) fn numbers_cleanly(&self) -> bool {
        let leaps = self.talks.iter().filter_map(|talk| talk.continues);
        leaps.into_iter().all(|leap| leap == Continues::default())
    }

    /// The most two of its packets may come apart on its path, in ms.
    pub(super) fn jitter_ms(&self) -> u64 {
        let jitter = |hop: &PathHop| match hop {
            PathHop::Delay { jitter_us, .. } => jitter_us / 1000,
            _ => 0,
        };
        self.hops.iter().map(jitter).sum()
    }
}

/// The changes of a party before they are placed.
#[derive(Default)]
struct Changes {
    list: Vec<Change>,
    /// Each digit with the talk it falls in, counted from the first.
    digits: Vec<(u64, u8, u64)>,
    starts_ms: u64,
}

impl Drawn {
    /// The audio of the call of `seed`, which `admits` some of it, at the
    /// rates of `config`.
    pub fn of(seed: u64, config: &FuzzConfig, admits: Admits) -> Self {
        let mut draw = Draw { seed: Rng::new(seed), config, notes: Vec::new(), lasts_ms: 0 };
        let mut changes: [Changes; 2] = Default::default();
        let before_answer = draw.early_talk(&mut changes);
        draw.changes(&mut changes);
        if admits.digits {
            draw.digits(&mut changes);
        }
        draw.more_changes(&mut changes);
        let openings = draw.openings();
        let hops = draw.hops();
        let strangers = draw.strangers();
        let [caller, callee] = changes;
        let talks = [draw.placed(0, caller), draw.placed(SECOND, callee)];
        let mut said = talks.into_iter().zip(openings).zip(hops).zip(strangers);
        let parties = std::array::from_fn(|_| {
            let (((talks, opening), hops), stranger) = said.next().expect("two parties");
            Said { opening, talks, hops, stranger }
        });
        let refers = if admits.acts { draw.refers() } else { None };
        let moves = if admits.acts { draw.moves() } else { None };
        let last_ms = draw.last_ms();
        let Draw { mut notes, lasts_ms, .. } = draw;
        notes.sort_by_key(|note| (note.when, note.party));
        Self {
            parties,
            before_answer,
            refers,
            moves,
            seed,
            number: 0,
            notes,
            lasts_ms,
            change_gap: config.change_gap,
            last_ms,
        }
    }

    /// This, of the call `number` of its run: of two drawn from one seed, each
    /// states keys of its own.
    pub fn numbered(self, number: u64) -> Self {
        Self { number, ..self }
    }

    /// The party that moves its audio, by its role, and whether the port it
    /// leaves may talk on.
    pub fn moves(&self) -> Option<(&'static str, bool)> {
        self.moves.map(|moves| (moves.roles()[0], moves.old_port_goes_on()))
    }

    /// Whether a party that moves its audio comes back to a port it left.
    pub fn comes_back(&self) -> bool {
        self.moves.is_some_and(|moves| moves.comes_back())
    }

    /// The refusals drawn of its parties' acts.
    pub(crate) fn refusals(&self) -> impl Iterator<Item = Refusal> {
        let refer =
            |party: usize| ([Requester::Caller, Requester::Callee][party], "REFER", 405, None);
        self.refers.map(refer).into_iter().chain(self.moves.and_then(|moves| moves.refusal()))
    }

    /// How long a call must go on after its answer for all of it but a move to
    /// come to pass, each change with a stretch of talk after it.
    pub fn lasts_ms(&self) -> u64 {
        self.lasts_ms
    }

    /// How long after one change of the session the parties signal the next one,
    /// drawn for each.
    pub(crate) fn signalled_gaps(&self) -> impl FnMut() -> Duration {
        let (gap, mut rng) = (self.change_gap, Rng::new(self.seed).fork("signalled-gap"));
        move || Duration::from_millis(gap.draw(&mut rng))
    }

    /// How long a call must go on after the move of it, where one is drawn.
    pub(crate) fn lasts_past_its_move_ms(&self) -> Option<u64> {
        Some(self.moves?.lasts_ms(self.last_ms))
    }

    /// Each dimension drawn, with the leg of the party it is drawn on.
    pub fn dims(&self) -> impl Iterator<Item = (&'static str, Dim)> + '_ {
        self.notes.iter().map(|note| (NAMES[note.party], note.dim))
    }

    /// The words of what came to pass before `ended_ms` after the answer, in a
    /// call that `met` the steps before it and of a move.
    pub(super) fn held(&self, ended_ms: u64, met: impl Fn(When) -> bool) -> Vec<String> {
        let held = |note: &&Note| match note.when {
            When::After(at_ms) => at_ms < ended_ms,
            step => met(step),
        };
        let mut words: Vec<_> = self.notes.iter().filter(held).map(|n| n.dim.row().word).collect();
        words.sort_unstable();
        words.dedup();
        words.into_iter().map(str::to_owned).collect()
    }
}

impl std::fmt::Display for Drawn {
    /// Each thing drawn in the order it comes to pass, `<party>:<word>
    /// (<values>)@<ms after the answer>`, no instant for what the answer or a
    /// re-INVITE times; `audio plain` where nothing is.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("audio")?;
        if self.notes.is_empty() {
            f.write_str(" plain")?;
        }
        for Note { dim, party, when, text } in &self.notes {
            write!(f, " {}:{}({text})", NAMES[*party], dim.row().word)?;
            if let When::After(at_ms) = when {
                write!(f, "@{at_ms}ms")?;
            }
        }
        Ok(())
    }
}

struct Draw<'c> {
    seed: Rng,
    config: &'c FuzzConfig,
    notes: Vec<Note>,
    lasts_ms: u64,
}

impl Draw<'_> {
    /// The stream `dim` draws from, and its rate.
    fn stream(&self, dim: Dim) -> (Rng, u64) {
        (self.seed.fork(dim.row().word), self.config.pct(dim))
    }

    fn note(&mut self, dim: Dim, party: usize, when: When, text: String) {
        self.notes.push(Note { dim, party, when, text });
    }

    /// The call lasts until `ms` after its answer, at least.
    fn lasts(&mut self, ms: u64) {
        self.lasts_ms = self.lasts_ms.max(ms);
    }

    /// Who starts, and when: the callee before the answer, or one party after
    /// the other.
    fn early_talk(&mut self, changes: &mut [Changes; 2]) -> Option<Announced> {
        let (mut rng, pct) = self.stream(Dim::EarlyTalk);
        if !rng.chance(pct) {
            return None;
        }
        if rng.chance(50) {
            let announced = *rng.pick(&[Announced::Itself, Announced::Another]);
            let text = format!("before the answer,{announced:?}").to_lowercase();
            self.note(Dim::EarlyTalk, SECOND, When::BeforeAnswer, text);
            return Some(announced);
        }
        let party = rng.below(2) as usize;
        let late_ms = *rng.pick(&[200, 600, 1000, 2500]);
        changes[party].starts_ms = late_ms;
        self.note(Dim::EarlyTalk, party, When::After(late_ms), format!("last+{late_ms}ms"));
        None
    }

    fn changes(&mut self, changes: &mut [Changes; 2]) {
        for dim in [Dim::Source, Dim::Leap, Dim::Silence, Dim::Marker] {
            let (mut rng, pct) = self.stream(dim);
            for party in changes.iter_mut() {
                if rng.chance(pct) {
                    let times = if dim == Dim::Source { 1 + rng.below(3) } else { 1 };
                    party.list.extend((0..times).map(|nth| change(dim, nth, &mut rng)));
                }
            }
        }
        let mut order = self.seed.fork("audio-order");
        for party in changes.iter_mut() {
            party.list.truncate(MAX_CHANGES);
            for at in (1..party.list.len()).rev() {
                party.list.swap(at, order.below(at as u64 + 1) as usize);
            }
        }
    }

    /// Where the gap is short, more changes of the kinds drawn on a party, after
    /// those: each leaves nearly no silence, so that a row of them lasts its gaps.
    fn more_changes(&mut self, changes: &mut [Changes; 2]) {
        if !self.config.change_gap.is_short() {
            return;
        }
        let mut rng = self.seed.fork("audio-more-changes");
        for party in changes.iter_mut().filter(|party| !party.list.is_empty()) {
            let kinds: Vec<Dim> = party.list.iter().map(|change| change.dim()).collect();
            let room = MAX_CHANGES_IN_A_ROW - kinds.len() as u64;
            let more = 1 + rng.below(room);
            party.list.extend((0..more).map(|_| quick(*rng.pick(&kinds), &mut rng)));
        }
    }

    fn digits(&mut self, changes: &mut [Changes; 2]) {
        let (mut rng, pct) = self.stream(Dim::Digits);
        for party in changes.iter_mut() {
            if rng.chance(pct) {
                let talks = party.list.len() as u64 + 1;
                let digit = |_| {
                    let lasts_ms = *rng.pick(&[40, 60, 100, 100, 240, 1000, 1500]);
                    (rng.below(talks), rng.below(16) as u8, lasts_ms)
                };
                party.digits = (0..4).map(digit).collect();
                party.digits.truncate(1 + rng.below(4) as usize);
                party.digits.sort_by_key(|(talk, ..)| *talk);
            }
        }
    }

    /// Where each party's first numbering starts, a wrap of either field a few
    /// packets away on a part of what [`Dim::Leap`] draws.
    fn openings(&mut self) -> [Opening; 2] {
        let mut free = self.seed.fork("audio-opening");
        let mut wraps = self.seed.fork("audio-wrap");
        let pct = self.config.pct(Dim::Leap);
        std::array::from_fn(|party| {
            let (seq, timestamp) = (free.next_u64() as u16, free.next_u64() as u32);
            let mut opening = Opening { seq, timestamp };
            if wraps.chance(pct) {
                let packets = 5 + wraps.below(45);
                let fields = wraps.below(3);
                if fields != 1 {
                    opening.seq = u16::MAX - packets as u16;
                }
                if fields != 0 {
                    opening.timestamp = u32::MAX - packets as u32 * 160;
                }
                let text = ["seq wraps", "ts wraps", "seq,ts wrap"][fields as usize];
                self.note(Dim::Leap, party, When::After(packets * PTIME_MS), text.to_owned());
            }
            opening
        })
    }

    fn hops(&mut self) -> [Vec<PathHop>; 2] {
        let mut hops: [Vec<PathHop>; 2] = Default::default();
        for dim in [Dim::Loss, Dim::Outage, Dim::Late, Dim::Twice] {
            let (mut rng, pct) = self.stream(dim);
            for (party, hops) in hops.iter_mut().enumerate() {
                if !rng.chance(pct) {
                    continue;
                }
                let (hop, at_ms, text) = hop(dim, &mut rng);
                if let PathHop::Outage { lasts_us, .. } = hop {
                    self.lasts(at_ms + lasts_us / 1000 + self.last_ms());
                }
                hops.push(hop);
                self.note(dim, party, When::After(at_ms), text);
            }
        }
        hops
    }

    fn refers(&mut self) -> Option<usize> {
        let (mut rng, pct) = self.stream(Dim::Refer);
        let party = rng.chance(pct).then(|| rng.below(2) as usize)?;
        self.note(Dim::Refer, party, When::Referred, "refused".into());
        Some(party)
    }

    fn moves(&mut self) -> Option<Move> {
        let (mut rng, pct) = self.stream(Dim::Move);
        let moves = rng.chance(pct).then(|| Move::drawn(&mut rng))?;
        let mut row = self.seed.fork("audio-moves-in-a-row");
        let moves = moves.in_a_row(self.config.change_gap, &mut row);
        self.note(Dim::Move, moves.party, When::Moved, moves.text());
        Some(moves)
    }

    fn strangers(&mut self) -> [Option<Visit>; 2] {
        let (mut rng, pct) = self.stream(Dim::Stranger);
        std::array::from_fn(|party| {
            rng.chance(pct).then(|| {
                let from_ms = *rng.pick(&[0, 20, 600, 1500]);
                let visit = Visit { from_ms, lasts_ms: 800 + rng.below(1500) };
                self.lasts(visit.from_ms + visit.lasts_ms + PTIME_MS);
                self.note(
                    Dim::Stranger,
                    party,
                    When::After(from_ms),
                    format!("{}ms", visit.lasts_ms),
                );
                visit
            })
        })
    }

    /// How long the parties talk past the last thing drawn.
    fn last_ms(&self) -> u64 {
        self.config.change_gap.from_ms().max(LAST_MS)
    }

    /// The talks `changes` make of `party`'s, each change placed. A talk holds
    /// a packet, its digits and what a leap beside it needs, whatever the gap.
    fn placed(&mut self, party: usize, changes: Changes) -> Vec<Talk> {
        let mut rng = self.seed.fork(["audio-caller", "audio-callee"][party]);
        let gap = self.config.change_gap;
        let mut talks: Vec<Talk> = Vec::new();
        let mut talk = Talk { from_ms: changes.starts_ms, ..Talk::default() };
        let mut sources = 1;
        for nth in 0..=changes.list.len() {
            let beside_ms = gap.from_ms().clamp(PTIME_MS, BESIDE_DIGITS_MS);
            let mut at_ms = beside_ms;
            for (_, code, lasts_ms) in changes.digits.iter().filter(|d| d.0 == nth as u64) {
                talk.digits.push(Digit { at_ms, code: *code, lasts_ms: *lasts_ms });
                let text = format!("{code},{lasts_ms}ms");
                self.note(Dim::Digits, party, When::After(talk.from_ms + at_ms), text);
                at_ms += lasts_ms + 100 + rng.below(200).min(gap.from_ms());
            }
            let ends_ms = talk.digits.len() as u64 * DIGIT_ENDS_MS;
            let digits_ms =
                if talk.digits.is_empty() { PTIME_MS } else { at_ms + ends_ms + beside_ms };
            let mut beside = changes.list.iter().skip(nth.saturating_sub(1)).take(1 + nth.min(1));
            let leaps = beside.any(|change| change.dim() == Dim::Leap);
            let holds_ms = digits_ms.max(if leaps { BESIDE_A_LEAP_MS } else { 0 });
            let until_ms = talk.from_ms + gap.draw(&mut rng).max(holds_ms);
            let Some(change) = changes.list.get(nth).copied() else {
                self.lasts(until_ms.max(talk.from_ms + self.last_ms()));
                break;
            };
            let next_ms = until_ms + change.gap_ms();
            self.note(change.dim(), party, When::After(next_ms), change.text());
            let next = opened(change, &talk, &mut sources, next_ms);
            talk.until_ms = Some(until_ms);
            talks.push(std::mem::replace(&mut talk, next));
        }
        talks.push(talk);
        talks
    }
}

/// The talk `change` opens at `from_ms`, after `before`; `sources` how many
/// the party had.
fn opened(change: Change, before: &Talk, sources: &mut u32, from_ms: u64) -> Talk {
    let goes_on = Talk {
        from_ms,
        opened_by: Some(change.dim()),
        source: before.source,
        continues: Some(Continues::default()),
        ..Talk::default()
    };
    match change {
        Change::Source { back: true, .. } if *sources > 1 => {
            Talk { source: (before.source + 1) % *sources, ..goes_on }
        }
        Change::Source { .. } => {
            *sources += 1;
            Talk { source: *sources - 1, continues: None, ..goes_on }
        }
        Change::Leap { timestamp_ms, sequence, marker } => {
            let timestamp_leap_us = timestamp_ms * 1000;
            let leap = Continues { timestamp_leap_us, sequence_leap: sequence };
            Talk { continues: Some(leap), marker, ..goes_on }
        }
        Change::Silence { ms, counted: false } => {
            let timestamp_leap_us = -i64::try_from(ms).unwrap_or(0) * 1000;
            Talk { continues: Some(Continues { timestamp_leap_us, sequence_leap: 0 }), ..goes_on }
        }
        Change::Silence { counted: true, .. } => goes_on,
        Change::Marker { set } => Talk { marker: Some(set), ..goes_on },
    }
}

/// A party's `nth` change of `dim`.
fn change(dim: Dim, nth: u64, rng: &mut Rng) -> Change {
    match dim {
        Dim::Source => Change::Source {
            back: nth > 0 && rng.chance(50),
            gap_ms: *rng.pick(&[0, 0, 300, 1000]),
        },
        Dim::Leap => {
            let timestamps =
                [160, 1100, -1100, 5000, 60_000, -60_000, 3_600_000, -3_600_000, 100_000_000];
            let sequences = [1, 26, -26, 100, 3000, 3001, -101, 20_000, -20_000, i16::MAX];
            let fields = rng.below(3);
            let (timestamp_ms, sequence) = (*rng.pick(&timestamps), *rng.pick(&sequences));
            Change::Leap {
                timestamp_ms: if fields == 1 { 0 } else { timestamp_ms },
                sequence: if fields == 0 { 0 } else { sequence },
                marker: *rng.pick(&[None, Some(true), Some(false)]),
            }
        }
        Dim::Silence => Change::Silence {
            ms: *rng.pick(&[220, 500, 1000, 3000, 6000]),
            counted: rng.chance(60),
        },
        _ => Change::Marker { set: rng.chance(50) },
    }
}

/// A change of `dim` with the least silence before the talk it opens.
fn quick(dim: Dim, rng: &mut Rng) -> Change {
    match dim {
        Dim::Source => Change::Source { back: rng.chance(50), gap_ms: 0 },
        Dim::Silence => Change::Silence { ms: 220, counted: rng.chance(60) },
        Dim::Marker => Change::Marker { set: true },
        _ => change(dim, 0, rng),
    }
}

/// A hop of `dim`, the instant it is first met at, and its text.
fn hop(dim: Dim, rng: &mut Rng) -> (PathHop, u64, String) {
    match dim {
        Dim::Loss => {
            let (percent, burst) = (1 + rng.below(20) as u8, 1 + rng.below(6) as u8);
            (PathHop::Loss { percent, burst }, 0, format!("{percent}%,{burst} in a row"))
        }
        Dim::Outage => {
            let at_ms = 300 + rng.below(2000);
            let lasts_ms = *rng.pick(&[200, 450, 800, 2000, 4000]);
            let start = StreamStart { step: ANSWERED.into(), after_us: at_ms as i64 * 1000 };
            let hop = PathHop::Outage { start, lasts_us: lasts_ms * 1000 };
            (hop, at_ms, format!("{lasts_ms}ms"))
        }
        Dim::Late => {
            let (by_ms, jitter_ms) = (*rng.pick(&[20, 50, 100]), *rng.pick(&[0, 10, 30, 60]));
            let hop = PathHop::Delay { by_us: by_ms * 1000, jitter_us: jitter_ms * 1000 };
            (hop, 0, format!("{by_ms}ms,jitter {jitter_ms}ms"))
        }
        _ => {
            let percent = *rng.pick(&[2, 10, 30, 100]);
            (PathHop::Duplicate { percent }, 0, format!("{percent}%"))
        }
    }
}

/// Whether both parties of the call of `seed` bind telephone events, by what
/// [`Dim::Codecs`] draws on them and the call keeps.
pub(crate) fn binds_events(seed: u64, config: &FuzzConfig) -> bool {
    dims::falls_on::<2>(Dim::Codecs, seed, config) == [true; 2]
        && ["codecs(alice)", "codecs(bob)"].iter().all(|note| config.only.keeps(note))
}

#[cfg(test)]
#[path = "drawn_tests.rs"]
mod tests;
