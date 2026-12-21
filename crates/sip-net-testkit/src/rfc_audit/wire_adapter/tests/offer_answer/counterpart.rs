//! A description-borne rule that judges a description against a counterpart
//! (the leg's offer, or the sender's earlier descriptions) words that
//! counterpart in its finding: one answer judged against two counterparts
//! reads as two offences.

use super::*;
use crate::rfc_audit::wire_adapter::offer_answer::LIVE;
use rfc_rules::verdict::{
    AnswerFormatsDisjoint, AnswerMLineCountDiffers, AnswerMediaTypeMismatched, AnswerStreamRetyped,
    AnswerTLineDiffers, DirectionPairInvalid, PayloadTypeRemapped, ReOfferStreamsDropped,
    SdpOriginDiverged,
};
use rfc_rules::{Decision, Evidence, RuleId, StreamsRevived};

/// The description-borne rules whose decision reads the anchor description
/// alone.
const ANCHOR_ONLY: &[RuleId] =
    &[RuleId::RejectedStreamMinimalAnswer, RuleId::SdpBodyParseable, RuleId::C0PortNonZero];

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

fn retyped(offered: &str) -> Evidence {
    Evidence::AnswerStreamRetyped(AnswerStreamRetyped {
        answer_stream_msg: 1,
        answer_stream_hop: 0,
        answer_stream_ts_us: 0,
        offer_msg: 0,
        stream_indexes: vec![0],
        offered: strings(&[offered]),
        answered: strings(&["image udptl"]),
    })
}

fn disjoint(offered: &str) -> Evidence {
    Evidence::AnswerFormatsDisjoint(AnswerFormatsDisjoint {
        disjoint_answer_msg: 1,
        disjoint_answer_hop: 0,
        disjoint_answer_ts_us: 0,
        offer_msg: 0,
        stream_indexes: vec![0],
        offered_formats: strings(&[offered]),
        answered_formats: strings(&["9"]),
    })
}

fn origin(prior_origin_line: &str, prior_session_version: u64) -> Evidence {
    Evidence::SdpOriginDiverged(SdpOriginDiverged {
        origin_msg: 1,
        origin_hop: 0,
        origin_ts_us: 0,
        prior_origin_msg: 0,
        origin_line: "o=bob 2808844564 4 IN IP4 192.0.2.20".into(),
        prior_origin_line: prior_origin_line.into(),
        same_session: true,
        body_changed: true,
        session_version: 4,
        prior_session_version,
    })
}

fn m_count(offered: &[&str]) -> Evidence {
    Evidence::AnswerMLineCountDiffers(AnswerMLineCountDiffers {
        m_count_msg: 1,
        m_count_hop: 0,
        m_count_ts_us: 0,
        offer_msg: 0,
        offer_m_lines: offered.len(),
        answer_m_lines: 1,
        offered_streams: strings(offered),
        answered_streams: strings(&["audio 49172"]),
    })
}

fn t_line(offer_t_line: &str) -> Evidence {
    Evidence::AnswerTLineDiffers(AnswerTLineDiffers {
        t_line_msg: 1,
        t_line_hop: 0,
        t_line_ts_us: 0,
        offer_msg: 0,
        offer_t_line: offer_t_line.into(),
        answer_t_line: "t=1 2".into(),
    })
}

fn media_type(offered: &str) -> Evidence {
    Evidence::AnswerMediaTypeMismatched(AnswerMediaTypeMismatched {
        media_type_msg: 1,
        media_type_hop: 0,
        media_type_ts_us: 0,
        offer_msg: 0,
        stream_indexes: vec![0],
        offered_types: strings(&[offered]),
        answered_types: strings(&["video"]),
    })
}

fn direction(offered: &str) -> Evidence {
    Evidence::DirectionPairInvalid(DirectionPairInvalid {
        direction_msg: 1,
        direction_hop: 0,
        direction_ts_us: 0,
        offer_msg: 0,
        stream_indexes: vec![0],
        offered_directions: strings(&[offered]),
        answered_directions: strings(&["sendrecv"]),
    })
}

fn dropped(prior_m_lines: usize) -> Evidence {
    Evidence::ReOfferStreamsDropped(ReOfferStreamsDropped {
        re_offer_msg: 1,
        re_offer_hop: 0,
        re_offer_ts_us: 0,
        prior_offer_msg: 0,
        m_lines: 1,
        prior_m_lines,
    })
}

fn revived(offered_zero_port: usize) -> Evidence {
    Evidence::ZeroPortResurrected(StreamsRevived {
        zero_port_msg: 1,
        zero_port_hop: 0,
        zero_port_ts_us: 0,
        offer_msg: 0,
        stream_indexes: vec![offered_zero_port],
        answered_ports: vec![49172],
    })
}

fn remapped(prior: &str) -> Evidence {
    Evidence::PayloadTypeRemapped(PayloadTypeRemapped {
        payload_type_msg: 1,
        payload_type_hop: 0,
        payload_type_ts_us: 0,
        payload_types: strings(&["0"]),
        prior_encodings: strings(&[prior]),
        encodings: strings(&["PCMA/8000"]),
    })
}

/// Each counterpart-reading rule with one offence judged against two
/// counterparts.
fn judged_twice() -> Vec<(RuleId, Evidence, Evidence)> {
    vec![
        (RuleId::AnswerStreamMatchesOffer, retyped("audio RTP/AVP"), retyped("video RTP/AVP")),
        (RuleId::AnswerSharesAFormat, disjoint("0 8"), disjoint("18")),
        (
            RuleId::SdpOriginContinuity,
            origin("o=bob 2808844564 2 IN IP4 192.0.2.20", 2),
            origin("o=bob 2808844564 1 IN IP4 192.0.2.20", 1),
        ),
        (
            RuleId::AnswerMLineCountMatchesOffer,
            m_count(&["audio 49170", "video 51372"]),
            m_count(&["audio 49170", "audio 0", "video 51372"]),
        ),
        (RuleId::AnswerTLineEqualsOffer, t_line("t=0 0"), t_line("t=3034423619 0")),
        (RuleId::AnswerMediaTypeMatchesOffer, media_type("audio"), media_type("image")),
        (RuleId::DirectionPairValid, direction("sendonly"), direction("inactive")),
        (RuleId::ReOfferMLineCountMonotonic, dropped(2), dropped(3)),
        (RuleId::ZeroPortPropagation, revived(0), revived(1)),
        (RuleId::PayloadTypeMappingStable, remapped("PCMU/8000"), remapped("GSM/8000")),
    ]
}

fn rendered(id: RuleId, evidence: Evidence) -> String {
    let row = LIVE.iter().find(|row| row.id == id).expect("a live offer/answer row");
    let finding = rfc_rules::Finding {
        rule: id,
        emitter: "192.0.2.20:5060".into(),
        taker: "192.0.2.1:5060".into(),
        cseq: 2,
        relayed: false,
        anchor: 1,
        decision: Decision::Violated(evidence),
    };
    (row.detail)(&finding, "x")
}

/// Every description-borne rule but the anchor-only ones words its
/// counterpart: the same answer against another counterpart reads otherwise.
#[test]
fn a_description_borne_rule_words_its_counterpart() {
    let cases = judged_twice();
    let borne: Vec<RuleId> = RuleId::ALL
        .iter()
        .copied()
        .filter(|id| id.rule().description_borne && !ANCHOR_ONLY.contains(id))
        .collect();
    let covered: Vec<RuleId> = cases.iter().map(|(id, _, _)| *id).collect();
    assert!(
        covered.len() == borne.len() && borne.iter().all(|id| covered.contains(id)),
        "one case per counterpart-reading rule: {covered:?} against {borne:?}"
    );
    for (id, one, other) in cases {
        let (one, other) = (rendered(id, one), rendered(id, other));
        assert!(!one.is_empty(), "{id:?} renders its evidence");
        assert_ne!(one, other, "{id:?} words its counterpart");
    }
}
