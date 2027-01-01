//! What came out of a shape-mode cell, off its media trace: per stream an
//! endpoint played, the packets it sent, the listener that heard it (the
//! endpoint of a leg of its call, the caller's leg for an attempt's and an
//! attempt's for the caller's, that took the most of its packets, matched by
//! SSRC, sequence number and timestamp: a relay that does not touch RTP
//! keeps all three), the cut at the start (the packets sent before the
//! first one heard) and the loss after it, each in milliseconds at the
//! stream's packet time and banded by the listener quality's thresholds, the
//! longest run lost after the first heard, the payload types and the
//! telephone events it sent ([`super::events`]); per leg, what its endpoint
//! heard from the system, its telephone events included. Only what was sent up
//! to the listener's dialog end is counted: what the far side sent while
//! the BYE crossed is no loss. Pure.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use pivot_schema::media::Hears;
use pivot_schema::PivotV3;
use rtp_trace::{MediaRecord, MediaTrace};
use scenario_harness::ListenerQuality;
use serde::{Deserialize, Serialize};

use media_harness::player::Codec;

use super::director::LegRun;
use super::events::{self, HeardEventFigures, SentDigits, SentEvent, SentPacket};
use super::fold::{Shut, Start};
use super::keep::StreamAudio;
use super::plan::{Played, Reference};
use super::script::{self, Planned, EVENT_PAYLOAD_TYPE};
use super::secure::SrtpFigures;
pub(crate) use super::sent_records::{arrivals, sent_records};

/// Where a figure in milliseconds stands against the listener quality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Band {
    /// Up to `reported_up_to`: what a listener does not notice.
    Normal,
    /// Past it, up to `fails_past`: shown, and it fails nothing.
    Degraded,
    /// Past `fails_past`.
    Failing,
}

impl Band {
    /// The band of `ms` under `quality`.
    pub fn of(ms: u64, quality: ListenerQuality) -> Band {
        let ms = u128::from(ms);
        if ms > quality.fails_past.as_millis() {
            Band::Failing
        } else if ms > quality.reported_up_to.as_millis() {
            Band::Degraded
        } else {
            Band::Normal
        }
    }
}

/// One stream an endpoint played, as it came out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamFigures {
    /// Its index in the document's `media.streams`.
    pub stream: usize,
    pub from_leg: String,
    /// The leg whose endpoint heard it; `None` where none did.
    pub to_leg: Option<String>,
    /// Whether a leg of its call has an endpoint in the cell to hear it: a
    /// case cut with one side of its call has none.
    pub listened: bool,
    pub ptime_ms: u16,
    /// Whether its packets carried opaque frames (G.729's frame shape):
    /// its figures hold, its audio is not judged.
    #[serde(default)]
    pub opaque: bool,
    /// Whether it played: not where it waited for an address until its
    /// leg's media ended, or the run did.
    pub played: bool,
    /// Its RTP packets sent.
    pub sent: u64,
    /// Those sent up to the listener's dialog end: what the figures count.
    pub counted: u64,
    /// Those of the counted the listener heard.
    pub heard: u64,
    /// The packets due while its leg's direction was closed, withheld: no
    /// loss, and owed to no listener but for `shut_ms`.
    pub withheld: u64,
    /// How long its party refused it against its case, in ms, and, for a
    /// stream an authored case states is to be heard, the system's
    /// description alone kept it from being sent: missed as a loss is.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub shut_ms: u64,
    /// How long past its due instant it waited for the system to state an
    /// address on its leg; for a stream that never played, what it owed
    /// from its due instant to the end of what is counted, its own length
    /// at most.
    pub waited_ms: u64,
    /// The counted packets sent before the first one heard, in ms.
    pub cut_ms: u64,
    /// The band of what its listener missed at its start: the wait and the
    /// cut together; degraded at least where it is `unheard`.
    pub cut: Band,
    /// Whether it owed its listener something and its listener heard none
    /// of it: a stream of its call's legs only.
    pub unheard: bool,
    pub lost_ms: u64,
    pub lost: Band,
    /// The longest run of consecutive counted packets its listener did not
    /// hear after the first it heard, in ms; absent where none was lost.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub longest_lost_ms: u64,
    /// The payload types it sent, in the order each was first sent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payload_types: Vec<u8>,
    /// The telephone events it sent, in the order they began.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<SentEvent>,
    /// Its first packet sent, the earliest and the latest arrival at its
    /// listener of a counted packet (under the audio model, the instants its
    /// listener played the first and the last counted frame it heard), and
    /// its last sent, each in ms after its due instant: its start step met,
    /// plus the step's offset. Absent where there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_sent_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_heard_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_heard_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sent_ms: Option<u64>,
    /// Each stretch between the first and the last heard in which its
    /// listener heard none of it for longer than passes unnoticed
    /// ([`Band::Normal`]), whatever left it silent: a loss, a hold, a pause
    /// of the speaker. From the arrival before it to the one after it, each
    /// in ms after its due instant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub silences: Vec<(u64, u64)>,
    /// The file that keeps what its listener heard, where the cell kept it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio: Option<StreamAudio>,
    /// Why its model could not judge it, where it could not: its figures
    /// fail nothing. The packet model states none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unverified: Option<String>,
    /// How much of it its listener is to hear, and the socket of its
    /// listener's leg that counts where the case names one.
    #[serde(default, skip_serializing_if = "is_all")]
    pub expected: Hears,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_socket: Option<String>,
}

impl StreamFigures {
    /// What it was to say as it played, in ms: the packets counted, those
    /// the system's description kept from being sent, and the wait.
    pub fn owed_ms(&self) -> u64 {
        let counted_ms = self.counted.saturating_mul(u64::from(self.ptime_ms));
        counted_ms.saturating_add(self.shut_ms).saturating_add(self.waited_ms)
    }

    /// What its listener missed at its start, in ms: the wait and the cut.
    pub fn start_ms(&self) -> u64 {
        self.waited_ms.saturating_add(self.cut_ms)
    }

    /// What its listener missed beyond its start, in ms: the loss, and what
    /// the system's description kept from being sent.
    pub fn missed_ms(&self) -> u64 {
        self.lost_ms.saturating_add(self.shut_ms)
    }
}

/// What one leg's endpoint sent and heard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegFigures {
    pub leg: String,
    pub local: SocketAddr,
    /// The other addresses that are its party's: its further sockets', those
    /// its translator moved them to, and the private ones its descriptions
    /// state; no stranger's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub further: Vec<SocketAddr>,
    /// The RTP packets it sent toward the system.
    pub sent: u64,
    /// The RTP packets it took from the system, and from how many sources
    /// (SSRCs).
    pub heard: u64,
    pub heard_streams: u64,
    /// The sources it heard that no endpoint sent: the system's own media.
    pub heard_foreign: u64,
    /// The datagrams its RTCP port, the one above its RTP port, sent toward
    /// the system and took from it.
    #[serde(default)]
    pub rtcp_sent: u64,
    #[serde(default)]
    pub rtcp_heard: u64,
    /// The datagrams the system sent it that its path's translator kept out
    /// (§12.3).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub kept_out: u64,
    /// The RTP packets the system sent each stranger's socket of the leg that
    /// it sent any, by the socket's name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub strangers: BTreeMap<String, u64>,
    /// Each address the system stated on the leg.
    pub stated: Vec<SocketAddr>,
    /// What the capture shows the system sending on the leg.
    pub reference_streams: u64,
    pub reference_packets: u64,
    /// The streams of its actor it did not play, and why.
    pub unplayed: Vec<(usize, String)>,
    /// The streams whose leg ended before they were due.
    pub ended_before: Vec<usize>,
    /// Each stream it played that replaced one still playing: (the later,
    /// the earlier).
    pub replaced: Vec<(usize, usize)>,
    /// The telephone events its endpoint heard, in the order first heard.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heard_events: Vec<HeardEventFigures>,
    /// What its SRTP did; absent where its media is RTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srtp: Option<SrtpFigures>,
}

fn is_all(expected: &Hears) -> bool {
    *expected == Hears::All
}

fn is_zero(ms: &u64) -> bool {
    *ms == 0
}

/// The figures of a cell's media.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Figures {
    pub legs: Vec<LegFigures>,
    pub streams: Vec<StreamFigures>,
    /// Each stream an endpoint was to play that has not exactly one
    /// outcome: judged, not played for a stated reason, or ended before it
    /// was due.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unaccounted: Vec<Unaccounted>,
}

/// A stream an endpoint was to play, and how many outcomes it has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unaccounted {
    pub leg: String,
    pub stream: usize,
    pub outcomes: u64,
}

/// An RTP packet's numbering: what a relay that does not touch RTP keeps.
pub(crate) type Numbered = (u32, u16, u32);

/// The numbering of `record`'s RTP packet; `None` for any other datagram.
pub(crate) fn numbered(record: &MediaRecord) -> Option<Numbered> {
    let rtp = record.seen.rtp()?;
    Some((rtp.ssrc.get(), rtp.seq.get(), rtp.timestamp.get()))
}

/// Each leg of a call and the legs of that call that may hear it.
pub type Peers = BTreeMap<String, BTreeSet<String>>;

/// The peers of `document`'s legs: a call's caller leg and each of its
/// attempts' legs hear each other.
pub fn peers(document: &PivotV3) -> Peers {
    let mut peers = Peers::new();
    for call in &document.calls {
        for attempt in &call.attempts {
            let (caller, called) = (call.caller_leg.clone(), attempt.leg.clone());
            peers.entry(caller.clone()).or_default().insert(called.clone());
            peers.entry(called).or_default().insert(caller);
        }
    }
    peers
}

/// The figures of `runs` off `trace`, each stream's listener among its
/// leg's `peers`, banded under `quality`.
pub fn figures(
    trace: &MediaTrace,
    runs: &[LegRun],
    peers: &Peers,
    quality: ListenerQuality,
) -> Figures {
    let hearing: BTreeMap<SocketAddr, (&str, Option<&str>)> = runs
        .iter()
        .flat_map(|run| {
            run.hears_at(None).into_iter().map(|(name, at)| (at, (run.plan.leg.as_str(), name)))
        })
        .collect();
    let mut heard = HeardBy::new();
    for record in arrivals(trace, runs) {
        let (Some((leg, on)), Some(n)) = (hearing.get(&record.to), numbered(record)) else {
            continue;
        };
        for on in BTreeSet::from([None, *on]) {
            heard.entry((*leg, on)).or_default().entry(n).or_insert(record.at_ms);
        }
    }
    let mut sent_digits = SentDigits::new();
    let streams: Vec<StreamFigures> = runs
        .iter()
        .flat_map(|run| sent_streams(trace, run))
        .map(|sent| {
            let figures = judged(&sent, runs, peers, &heard, quality);
            if let Some((_, (ssrc, _, _), _)) = sent.packets.first() {
                let digits = figures.events.iter().filter_map(|event| event.digit);
                sent_digits.entry(*ssrc).or_default().extend(digits);
            }
            figures
        })
        .collect();
    let sending: BTreeSet<SocketAddr> = runs.iter().flat_map(LegRun::bound_at).collect();
    let sent_ssrcs: BTreeSet<u32> = trace
        .records()
        .iter()
        .filter(|r| sending.contains(&r.from))
        .filter_map(|r| numbered(r).map(|n| n.0))
        .collect();
    let legs = runs.iter().map(|run| leg_figures(trace, runs, run, &sent_ssrcs, &sent_digits));
    let legs = legs.collect();
    let unaccounted = runs.iter().flat_map(unaccounted).collect();
    Figures { legs, streams, unaccounted }
}

/// A stream an endpoint sent.
struct Sent<'r> {
    run: &'r LegRun,
    /// Its index in the document's `media.streams`.
    stream: usize,
    ptime_ms: u16,
    opaque: bool,
    start: Began,
    /// Its packets in send order, with the instant each left and its
    /// payload type.
    packets: Vec<SentPacket>,
    /// Each event its script played, in order, and the timestamp the script
    /// began at.
    planned: Vec<Planned>,
    first: Option<u32>,
}

/// The packets a leg's endpoint took, each with the instant it first
/// arrived.
type Heard = BTreeMap<Numbered, u64>;

/// What each leg's party took, on any socket (`None`) and on each named one.
type HeardBy<'r> = BTreeMap<(&'r str, Option<&'r str>), Heard>;

/// What `run`'s party took, on its socket `on` where one is named.
fn taken_by<'h>(heard: &'h HeardBy<'h>, run: &'h LegRun, on: Option<&'h str>) -> Option<&'h Heard> {
    heard.get(&(run.plan.leg.as_str(), on))
}

/// How a stream an endpoint was to send began.
#[derive(Clone, Copy)]
enum Began {
    /// It fell due at `due_ms` and played after waiting `waited_ms` for an
    /// address, withholding `withheld` packets.
    Played { due_ms: u64, waited_ms: u64, withheld: u64 },
    /// It fell due at `due_ms` and never played, owing `lasts_ms`.
    Waited { due_ms: u64, lasts_ms: u64 },
}

/// The streams `run`'s endpoint was to send and fell due: each play with
/// the packets of the source its player gave it ([`sent_records`]), each
/// stream that waited with none.
fn sent_streams<'r>(trace: &MediaTrace, run: &'r LegRun) -> Vec<Sent<'r>> {
    let sent = |index: usize, start: Began, packets: Vec<SentPacket>| {
        let played = run.plan.plays.iter().find(|p| p.index == index);
        let ptime_ms = played.map_or(super::plan::DEFAULT_PTIME_MS, |p| p.ptime_ms);
        let opaque = played.is_some_and(|p| p.codec == Codec::G729Opaque);
        let planned =
            played.map(|p| script::events(&p.stream, p.ptime_ms, p.codec)).unwrap_or_default();
        let first = run.begun.get(&index).map(|begun| begun.timestamp);
        Sent { run, stream: index, ptime_ms, opaque, start, packets, planned, first }
    };
    run.starts
        .iter()
        .zip(sent_records(trace, run))
        .filter_map(|(start, records)| match *start {
            Start::Played { index, due_ms, waited_ms, withheld, .. } => {
                let sent_packets = records
                    .iter()
                    .filter_map(|record| {
                        let payload_type = record.seen.rtp()?.payload_type.get();
                        numbered(record).map(|n| (record.at_ms, n, payload_type))
                    })
                    .collect();
                Some(sent(index, Began::Played { due_ms, waited_ms, withheld }, sent_packets))
            }
            Start::Waited { index, due_ms } => {
                let played = run.plan.plays.iter().find(|p| p.index == index);
                let lasts_ms = played.map_or(0, super::plan::Played::lasts_ms);
                Some(sent(index, Began::Waited { due_ms, lasts_ms }, Vec::new()))
            }
            Start::Unplayed { .. } | Start::Ended { .. } => None,
        })
        .collect()
}

/// The streams `run`'s endpoint was to play that have no outcome, or more
/// than one.
fn unaccounted(run: &LegRun) -> Vec<Unaccounted> {
    run.plan
        .plays
        .iter()
        .filter_map(|played| {
            let outcomes = run.starts.iter().filter(|s| s.index() == played.index).count();
            (outcomes != 1).then(|| Unaccounted {
                leg: run.plan.leg.clone(),
                stream: played.index,
                outcomes: count(outcomes),
            })
        })
        .collect()
}

/// The end of what a stream of `run` is counted to where no listener heard
/// it: the leg's own media end, or the latest of the call's other legs'
/// where that is earlier.
pub(crate) fn unheard_until(run: &LegRun, candidates: &[&LegRun]) -> u64 {
    let others = candidates.iter().map(|other| other.ended_ms).max();
    others.map_or(run.ended_ms, |others| others.min(run.ended_ms))
}

/// The figures of `sent`: its listener the peer leg that heard the most of
/// it.
fn judged(
    sent: &Sent<'_>,
    runs: &[LegRun],
    peers: &Peers,
    heard: &HeardBy<'_>,
    quality: ListenerQuality,
) -> StreamFigures {
    let Sent { run, stream, ptime_ms, opaque, start, packets: ref sent, ref planned, first } =
        *sent;
    let play =
        run.plan.plays.iter().find(|p| p.index == stream).and_then(|p| p.stream.play.as_ref());
    let expect = play.and_then(|play| play.expect.as_ref());
    let on_socket = expect.and_then(|expect| expect.on.clone());
    let took = |other: &LegRun| {
        let got = taken_by(heard, other, on_socket.as_deref());
        sent.iter().filter(|(_, n, _)| got.is_some_and(|got| got.contains_key(n))).count()
    };
    let may_hear = peers.get(&run.plan.leg);
    let candidates: Vec<&LegRun> = runs
        .iter()
        .filter(|other| may_hear.is_some_and(|peers| peers.contains(&other.plan.leg)))
        .collect();
    let listener = candidates
        .iter()
        .map(|other| (took(other), *other))
        .filter(|(count, _)| *count > 0)
        .max_by_key(|(count, _)| *count)
        .map(|(_, other)| other);
    let until_ms = listener.map_or_else(|| unheard_until(run, &candidates), |l| l.ended_ms);
    let (played, due_ms, waited_ms, withheld) = match start {
        Began::Played { due_ms, waited_ms, withheld } => (true, due_ms, waited_ms, withheld),
        Began::Waited { due_ms, lasts_ms } => {
            let owed_ms = until_ms.min(due_ms.saturating_add(lasts_ms)).saturating_sub(due_ms);
            (false, due_ms, owed_ms, 0)
        }
    };
    let counted: Vec<(u64, &Numbered)> =
        sent.iter().filter(|(at, _, _)| *at <= until_ms).map(|(at, n, _)| (*at, n)).collect();
    let got = listener.and_then(|l| taken_by(heard, l, on_socket.as_deref()));
    let was_heard = |n: &Numbered| got.is_some_and(|got| got.contains_key(n));
    let after_due = |at_ms: u64| at_ms.saturating_sub(due_ms);
    let arrivals: Vec<u64> =
        counted.iter().filter_map(|(_, n)| got.and_then(|got| got.get(*n))).copied().collect();
    let first_heard_ms = arrivals.iter().min().map(|at_ms| after_due(*at_ms));
    let last_heard_ms = arrivals.iter().max().map(|at_ms| after_due(*at_ms));
    let silences = silences(arrivals.iter().map(|at_ms| after_due(*at_ms)), ptime_ms, quality);
    let Missed { cut: cut_packets, heard: heard_count, lost: lost_packets, longest_lost } =
        missed(&counted, ptime_ms, |n| was_heard(n));
    let ms = |packets: usize| count(packets).saturating_mul(u64::from(ptime_ms));
    let (cut_ms, lost_ms) = (ms(cut_packets), ms(lost_packets));
    let longest_lost_ms = ms(longest_lost);
    let taken = |at_ms: u64, n: &Numbered| at_ms <= until_ms && was_heard(n);
    let planned = (planned.as_slice(), first);
    let events = events::sent_events(sent, EVENT_PAYLOAD_TYPE, planned, due_ms, taken);
    let start_ms = waited_ms.saturating_add(cut_ms);
    let expected = expect.map_or(Hears::All, |expect| expect.heard);
    let shut_ms = if expected == Hears::All {
        let withheld_ms = withheld.saturating_mul(u64::from(ptime_ms));
        let began_ms = due_ms.saturating_add(waited_ms);
        let shut = if play.is_some() { shut_ms(run, &run.shut, stream, began_ms) } else { 0 };
        let declined = shut_ms(run, &run.declines, stream, began_ms);
        shut.saturating_add(declined).min(withheld_ms)
    } else {
        0
    };
    let owed_ms = start_ms.saturating_add(shut_ms);
    let unheard = !candidates.is_empty() && heard_count == 0 && owed_ms > 0;
    let cut = Band::of(start_ms, quality);
    StreamFigures {
        stream,
        from_leg: run.plan.leg.clone(),
        to_leg: listener.map(|l| l.plan.leg.clone()),
        listened: !candidates.is_empty(),
        ptime_ms,
        opaque,
        played,
        sent: count(sent.len()),
        counted: count(counted.len()),
        heard: count(heard_count),
        withheld,
        shut_ms,
        waited_ms,
        cut_ms,
        cut: if unheard { cut.max(Band::Degraded) } else { cut },
        unheard,
        lost_ms,
        lost: Band::of(lost_ms.saturating_add(shut_ms), quality),
        longest_lost_ms,
        payload_types: events::payload_types(sent),
        events,
        first_sent_ms: sent.first().map(|(at_ms, _, _)| after_due(*at_ms)),
        first_heard_ms,
        last_heard_ms,
        last_sent_ms: sent.last().map(|(at_ms, _, _)| after_due(*at_ms)),
        silences,
        audio: None,
        unverified: None,
        expected,
        on_socket,
    }
}

/// The [`StreamFigures::silences`] of what a listener heard at `heard_ms`,
/// each `ptime_ms` long.
pub(crate) fn silences(
    heard_ms: impl IntoIterator<Item = u64>,
    ptime_ms: u16,
    quality: ListenerQuality,
) -> Vec<(u64, u64)> {
    let mut heard: Vec<u64> = heard_ms.into_iter().collect();
    heard.sort_unstable();
    let silent = |&(last, next): &(u64, u64)| {
        let ms = next.saturating_sub(last).saturating_sub(u64::from(ptime_ms));
        Band::of(ms, quality) != Band::Normal
    };
    heard.iter().copied().zip(heard.iter().copied().skip(1)).filter(silent).collect()
}

/// How long `closed` kept `run`'s endpoint from sending while its stream
/// `index` played, from `began_ms`, in ms.
fn shut_ms(run: &LegRun, closed: &[Shut], index: usize, began_ms: u64) -> u64 {
    let ended_ms = run.play_ended_ms(index);
    let lasts_ms = run.plan.plays.iter().find(|p| p.index == index).map_or(0, Played::lasts_ms);
    let ended_ms = ended_ms.min(began_ms.saturating_add(lasts_ms));
    let overlap = |(from_ms, until_ms): &(u64, Option<u64>)| {
        let until_ms = until_ms.unwrap_or(ended_ms).min(ended_ms);
        until_ms.saturating_sub((*from_ms).max(began_ms))
    };
    closed.iter().map(overlap).fold(0, u64::saturating_add)
}

/// What a listener missed of a stream's counted packets, in packets: those
/// before the first it heard (the cut), those it heard, those it did not
/// hear after the cut (the loss), and the longest run of those.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Missed {
    pub(crate) cut: usize,
    pub(crate) heard: usize,
    pub(crate) lost: usize,
    pub(crate) longest_lost: usize,
}

/// What the listener missed of `counted`, each packet beside the instant
/// it was sent, in send order, at `ptime_ms`, `was_heard` telling which it
/// heard: by numbering in the packet model, by its audio in the audio one.
pub(crate) fn missed<T>(
    counted: &[(u64, T)],
    ptime_ms: u16,
    was_heard: impl Fn(&T) -> bool,
) -> Missed {
    let cut = counted.iter().position(|(_, n)| was_heard(n)).unwrap_or(counted.len());
    let heard = counted.iter().filter(|(_, n)| was_heard(n)).count();
    let lost = counted.len().saturating_sub(cut).saturating_sub(heard);
    let after_cut = counted.get(cut..).unwrap_or(&[]);
    let longest_lost = longest_unheard(after_cut, ptime_ms, was_heard);
    Missed { cut, heard, lost, longest_lost }
}

/// The longest run of consecutive packets of `counted` (each beside the
/// instant it was sent) that `was_heard` refuses, a run broken where the
/// sender itself paused: a send gap of more than two packet times of
/// `ptime_ms`, one left unsent beside a packet time's slack for the clock.
fn longest_unheard<T>(
    counted: &[(u64, T)],
    ptime_ms: u16,
    was_heard: impl Fn(&T) -> bool,
) -> usize {
    let pause_ms = u64::from(ptime_ms).saturating_mul(2);
    let mut longest = 0;
    let mut run = 0usize;
    let mut last_sent_ms = None;
    for (at_ms, n) in counted {
        let at_ms = *at_ms;
        let paused = last_sent_ms.is_some_and(|last: u64| at_ms.saturating_sub(last) > pause_ms);
        last_sent_ms = Some(at_ms);
        run = match (was_heard(n), paused) {
            (true, _) => 0,
            (false, true) => 1,
            (false, false) => run.saturating_add(1),
        };
        longest = longest.max(run);
    }
    longest
}

/// The streams of `run`'s actor its endpoint did not play, and why: those
/// its plan set aside, and those the run did, in index order.
fn unplayed(run: &LegRun) -> Vec<(usize, String)> {
    let planned = run.plan.unplayed.iter().map(|u| (u.index, u.why.clone()));
    let ran = run.starts.iter().filter_map(|start| match start {
        Start::Unplayed { index, why, .. } => Some((*index, why.clone())),
        Start::Played { .. } | Start::Waited { .. } | Start::Ended { .. } => None,
    });
    let mut unplayed: Vec<(usize, String)> = planned.chain(ran).collect();
    unplayed.sort_by_key(|(index, _)| *index);
    unplayed
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// What the endpoint of `run`, of `runs`, sent and heard; `sent_ssrcs` the sources every
/// endpoint sent, `sent_digits` the digits of the events they sent.
fn leg_figures(
    trace: &MediaTrace,
    runs: &[LegRun],
    run: &LegRun,
    sent_ssrcs: &BTreeSet<u32>,
    sent_digits: &SentDigits,
) -> LegFigures {
    let bound: BTreeSet<SocketAddr> = run.bound_at().into_iter().collect();
    let hearing: BTreeSet<SocketAddr> = run.hears_at(None).into_iter().map(|(_, at)| at).collect();
    let sent = trace.records().iter().filter(|r| bound.contains(&r.from) && r.seen.rtp().is_some());
    let taken: Vec<Numbered> =
        arrivals(trace, runs).filter(|r| hearing.contains(&r.to)).filter_map(numbered).collect();
    let sources: BTreeSet<u32> = taken.iter().map(|n| n.0).collect();
    let rtcp = SocketAddr::new(run.local.ip(), run.local.port().saturating_add(1));
    let rtcp_sent = trace.records().iter().filter(|r| r.from == rtcp).count();
    let rtcp_heard = arrivals(trace, runs).filter(|r| r.to == rtcp).count();
    let Reference { streams, packets } = run.plan.reference;
    LegFigures {
        leg: run.plan.leg.clone(),
        local: run.local,
        further: run.further_addresses(),
        sent: count(sent.count()),
        heard: count(taken.len()),
        heard_streams: count(sources.len()),
        heard_foreign: count(sources.difference(sent_ssrcs).count()),
        rtcp_sent: count(rtcp_sent),
        rtcp_heard: count(rtcp_heard),
        kept_out: 0,
        strangers: run.sent_strangers(trace),
        stated: run.stated.iter().map(|s| s.rtp).collect(),
        reference_streams: streams,
        reference_packets: packets,
        unplayed: unplayed(run),
        ended_before: run
            .starts
            .iter()
            .filter_map(|s| match s {
                Start::Ended { index } => Some(*index),
                Start::Played { .. } | Start::Unplayed { .. } | Start::Waited { .. } => None,
            })
            .collect(),
        replaced: run
            .starts
            .iter()
            .filter_map(|s| match s {
                Start::Played { index, replaced: Some(earlier), .. } => Some((*index, *earlier)),
                Start::Played { .. }
                | Start::Unplayed { .. }
                | Start::Waited { .. }
                | Start::Ended { .. } => None,
            })
            .collect(),
        heard_events: events::heard_events(&run.events_heard(None), sent_digits),
        srtp: run.srtp.clone(),
    }
}

#[cfg(test)]
#[path = "figures_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "audio_model_tests.rs"]
mod audio_model_tests;
