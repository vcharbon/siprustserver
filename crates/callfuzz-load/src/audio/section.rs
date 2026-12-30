//! What a call's parties say and must hear, as an authored case states it
//! (`docs/PCAP2TEST_PIVOT_V3.md` §12.2): a document of one call, whose legs
//! are its caller's and its callee's and whose flow is empty, the call being
//! played by its actors. What must be heard of each thing drawn is here:
//!
//! - all a party says from the answer on, whatever its numbering does and
//!   whoever starts, of which its path takes what is owed no one;
//! - any or nothing of what the callee says before the answer (RFC 3960 §3);
//! - nothing of a stranger, whose socket no description states, nor anything
//!   sent to it;
//! - each digit, in its order ([`super::Ended`] says which are not owed);
//! - no leap under one SSRC, where the party that talks made none (RFC 3550
//!   §5.1): a leap it made may be relayed as it is;
//! - once a party's audio moved, or its move was refused, what [`super::moves`]
//!   says.

use pivot_schema::call::{Attempt, Call, Callee};
use pivot_schema::case::{Case, Origin, Variant};
use pivot_schema::document::{Timing, PIVOT_VERSION};
use pivot_schema::media::{
    CaseMedia, Expect, Hears, LegMedia, LegSocket, MediaStream, StreamEvent, StreamPayload,
    StreamPlay, StreamStart, Talkspurt,
};
use pivot_schema::path::CasePath;
use pivot_schema::placement::{Direction, Leg, Side};
use pivot_schema::PivotV3;

use super::drawn::{Announced, Digit, Drawn, Said, Talk, PTIME_MS};
use super::steps::{ANNOUNCED, ANSWERED};

/// The role, and the leg, of the party that places the call.
pub const CALLER: &str = "alice";
/// The role, and the leg, of the party that answers it.
pub const CALLEE: &str = "bob";

/// How long a party would talk: past the end of any call, which cuts it.
pub(super) const TALK_MS: u64 = 90_000;

/// The payload type of what a party says: PCMU, which every list of codecs
/// a party states holds.
const PCMU: u8 = 0;

/// The name of the socket each party's stranger sends from. Each leg holds
/// one, whether it sends or not, so that only a move moves a party's port.
const STRANGER: &str = "stranger";

/// The document's sources of one leg are numbered from its base: its talks'
/// first, then these two and the one it moves with ([`super::moves`]).
pub(super) const LEG_SSRCS: u32 = 100;
const ANNOUNCEMENT_SSRC: u32 = 90;
const STRANGER_SSRC: u32 = 91;

/// The document of a call whose audio is `drawn`.
pub(super) fn document(drawn: &Drawn) -> PivotV3 {
    let leg = |id: &str, dir| Leg { id: id.into(), actor: id.into(), dir, media: None };
    let [caller, callee] = &drawn.parties;
    let streams = [
        said(CALLER, 0, caller, None),
        said(CALLEE, 1, callee, drawn.before_answer),
        drawn.moves.map(|moves| moves.streams(drawn)).unwrap_or_default(),
    ];
    let hears = |id: &str, nth: usize, far: &Said| LegMedia {
        leg: id.into(),
        sockets: std::iter::once(LegSocket { name: STRANGER.into(), stranger: true })
            .chain(drawn.moves.and_then(|moves| moves.socket(nth)))
            .collect(),
        clean_numbering: far.numbers_cleanly(),
    };
    let path = |(id, said): (&str, &Said)| {
        (!said.hops.is_empty()).then(|| CasePath { legs: vec![id.into()], hops: said.hops.clone() })
    };
    PivotV3 {
        pivot_version: PIVOT_VERSION,
        case: Case {
            id: "fuzzed-call".into(),
            title: "a fuzzed call".into(),
            family: "fuzzed".into(),
            variant: Variant::Target,
            origin: Origin::Authored,
            source: None,
            defect: None,
            requires: Vec::new(),
            origin_lane: None,
            lanes: Default::default(),
            annotations: None,
        },
        identities: Vec::new(),
        calls: vec![Call {
            id: "call".into(),
            caller_leg: CALLER.into(),
            attempts: vec![Attempt {
                branch: 0,
                position: 0,
                leg: CALLEE.into(),
                callee: Callee { identity: CALLEE.into() },
                r#final: None,
                cause: None,
                joined_by: None,
                cause_evidence: Vec::new(),
                join_evidence: None,
                no_answer_ms: None,
            }],
            refused: None,
            abandoned: None,
            relay18x: None,
        }],
        endpoints: Vec::new(),
        actors: Vec::new(),
        legs: vec![leg(CALLER, Direction::Out), leg(CALLEE, Direction::In)],
        flow: Vec::new(),
        deviations: Vec::new(),
        rfc_violations: Vec::new(),
        postconditions: None,
        media: Some(CaseMedia {
            streams: streams.into_iter().flatten().collect(),
            legs: vec![hears(CALLER, 0, callee), hears(CALLEE, 1, caller)],
        }),
        paths: [(CALLER, caller), (CALLEE, callee)].into_iter().filter_map(path).collect(),
        timing: Timing { expect_budget_ms: 0, settle_budget_ms: 0, capture_span_ms: None },
    }
}

/// What the party of `leg`, the call's `nth`, says, and its stranger.
fn said(leg: &str, nth: u32, said: &Said, announced: Option<Announced>) -> Vec<MediaStream> {
    let base = nth * LEG_SSRCS + 1;
    let mut streams = Vec::new();
    let same = announced == Some(Announced::Itself);
    if announced.is_some() {
        let ssrc = if same { base } else { base + ANNOUNCEMENT_SSRC };
        let play = StreamPlay { expect: hears(Hears::Any), ..StreamPlay::default() };
        streams.push(stream(leg, ssrc, (ANNOUNCED, 0, TALK_MS), &[], play));
    }
    for (at, talk) in said.talks.iter().enumerate() {
        let Talk { from_ms, until_ms, source, continues, marker, digits, .. } = talk;
        let continues = continues.or((at == 0 && same).then(Default::default));
        let play = StreamPlay { continues, marker: *marker, ..StreamPlay::default() };
        let lasts_ms = until_ms.map_or(TALK_MS, |until_ms| until_ms - from_ms);
        streams.push(stream(leg, base + source, (ANSWERED, *from_ms, lasts_ms), digits, play));
    }
    if let Some(visit) = said.stranger {
        let play = StreamPlay {
            socket: Some(STRANGER.into()),
            expect: hears(Hears::Nothing),
            ..StreamPlay::default()
        };
        let when = (ANSWERED, visit.from_ms, visit.lasts_ms);
        streams.push(stream(leg, base + STRANGER_SSRC, when, &[], play));
    }
    streams
}

fn hears(heard: Hears) -> Option<Expect> {
    Some(Expect { heard, on: None })
}

/// A stream of `leg` that starts so long after a step and lasts so long, in
/// ms.
pub(super) fn stream(
    leg: &str,
    ssrc: u32,
    (step, after_ms, lasts_ms): (&str, u64, u64),
    digits: &[Digit],
    play: StreamPlay,
) -> MediaStream {
    let packets = lasts_ms / PTIME_MS;
    let span_us = packets.saturating_sub(1) * PTIME_MS * 1000;
    let event = |digit: &Digit| StreamEvent {
        at_us: digit.at_ms * 1000,
        packets: digit.packets(),
        digit: Some(digit.code),
    };
    MediaStream {
        leg: leg.into(),
        sender: Side::Peer,
        observed: None,
        ssrc,
        replaces_ssrc: None,
        start: StreamStart { step: step.into(), after_us: (after_ms * 1000).cast_signed() },
        span_us,
        packets,
        payload_types: vec![StreamPayload { pt: PCMU, packets, from_us: 0, until_us: span_us }],
        interval_us_p50: Some(PTIME_MS * 1000),
        timestamp_step: None,
        talkspurts: vec![Talkspurt { from_us: 0, until_us: span_us }],
        markers_us: Vec::new(),
        telephone_events: digits.iter().map(event).collect(),
        rtcp: None,
        play: Some(play),
    }
}
