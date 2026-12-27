//! What a call's parties say and must hear, as an authored case states it
//! (`docs/PCAP2TEST_PIVOT_V3.md` §12.2): a document of one call, whose legs
//! are its caller's and its callee's and whose flow is empty, the call being
//! played by its actors.

use pivot_schema::call::{Attempt, Call, Callee};
use pivot_schema::case::{Case, Origin, Variant};
use pivot_schema::document::{Timing, PIVOT_VERSION};
use pivot_schema::media::{
    CaseMedia, MediaStream, StreamPayload, StreamPlay, StreamStart, Talkspurt,
};
use pivot_schema::placement::{Direction, Leg, Side};
use pivot_schema::PivotV3;

use super::steps::ANSWERED;

/// The role, and the leg, of the party that places the call.
pub const CALLER: &str = "alice";
/// The role, and the leg, of the party that answers it.
pub const CALLEE: &str = "bob";

/// How long a party would talk: past the end of any call, which cuts it.
const TALK_MS: u64 = 90_000;

/// The packet time of what a party says.
const PTIME_MS: u64 = 20;

/// The payload type of what a party says: PCMU, which every list of codecs
/// a party states holds.
const PCMU: u8 = 0;

/// The call's document: each party talks from the answer on.
pub(super) fn document() -> PivotV3 {
    let leg = |id: &str, dir| Leg { id: id.into(), actor: id.into(), dir, media: None };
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
            streams: vec![talk(CALLER, 1), talk(CALLEE, 2)],
            legs: Vec::new(),
        }),
        paths: Vec::new(),
        timing: Timing { expect_budget_ms: 0, settle_budget_ms: 0, capture_span_ms: None },
    }
}

/// The party of `leg` talking from the answer on, all of it to be heard.
fn talk(leg: &str, ssrc: u32) -> MediaStream {
    let span_us = (TALK_MS - PTIME_MS) * 1000;
    let packets = TALK_MS / PTIME_MS;
    MediaStream {
        leg: leg.into(),
        sender: Side::Peer,
        observed: None,
        ssrc,
        replaces_ssrc: None,
        start: StreamStart { step: ANSWERED.into(), after_us: 0 },
        span_us,
        packets,
        payload_types: vec![StreamPayload { pt: PCMU, packets, from_us: 0, until_us: span_us }],
        interval_us_p50: Some(PTIME_MS * 1000),
        timestamp_step: None,
        talkspurts: vec![Talkspurt { from_us: 0, until_us: span_us }],
        markers_us: Vec::new(),
        telephone_events: Vec::new(),
        rtcp: None,
        play: Some(StreamPlay::default()),
    }
}
