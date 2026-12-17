//! The live surfacing of the CSeq family rules.

use super::*;

/// The CSeq family is surfaced at the TAKER: the lane that RECEIVED the
/// stream reports it, the finding names the far UAC as the offender, and
/// the wire position pins the reusing request — which is what keeps a
/// party-scoped waiver resolving to the sender, not to the reporting lane.
#[test]
fn a_cseq_reuse_is_reported_on_the_lane_that_took_it() {
    let evs = vec![
        recv(SUT, req("OPTIONS", "z9hG4bK-o", 2, Some("bt")), ALICE, 0),
        recv(SUT, req("BYE", "z9hG4bK-b", 2, Some("bt")), ALICE, 1),
    ];
    let out = live(RuleId::CseqInDialogOrder).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, SUT, "reported on the lane that took the stream");
    assert!(out[0].1.contains("reuses a prior request's CSeq"), "{}", out[0].1);
    assert!(out[0].1.contains("to-tag=bt"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2), "offending points at the reusing BYE");
}

/// A request no reading accepts (a single-valued header stated twice) still
/// moves its dialog's CSeq: the next request follows it (RFC 3261 §12.2.1.1),
/// and a byte-identical copy of it is its repeat.
#[test]
fn a_request_no_reading_accepts_still_moves_the_dialog_cseq() {
    let refused = String::from_utf8(req("INFO", "z9hG4bK-n", 2, Some("bt")))
        .expect("text")
        .replace("Content-Length:", "Subject: a\r\nSubject: b\r\nContent-Length:")
        .into_bytes();
    let evs = vec![
        recv(SUT, req("OPTIONS", "z9hG4bK-o", 1, Some("bt")), ALICE, 0),
        recv(SUT, refused.clone(), ALICE, 1),
        recv(SUT, refused, ALICE, 2),
        recv(SUT, req("BYE", "z9hG4bK-b", 3, Some("bt")), ALICE, 3),
    ];
    let out = live(RuleId::CseqInDialogOrder).check_positioned(&evs);
    assert!(out.is_empty(), "{out:?}");
}

/// A fully recorded fabric carries every datagram twice — the sender's
/// `SendCalled` and the taker's `RecvItem`. The taker vantage reports it
/// ONCE: the sender's own view judges the same stream but is not its taker.
#[test]
fn a_recorded_sender_does_not_double_report_the_taker_finding() {
    let evs = vec![
        sent(ALICE, req("OPTIONS", "z9hG4bK-o", 2, Some("bt")), SUT, 0),
        recv(SUT, req("OPTIONS", "z9hG4bK-o", 2, Some("bt")), ALICE, 1),
        sent(ALICE, req("BYE", "z9hG4bK-b", 2, Some("bt")), SUT, 2),
        recv(SUT, req("BYE", "z9hG4bK-b", 2, Some("bt")), ALICE, 3),
    ];
    let out = live(RuleId::CseqInDialogOrder).check_positioned(&evs);
    assert_eq!(out.len(), 1, "one report, at the taker: {out:?}");
    assert_eq!(out[0].0, SUT);
}

/// §8.1.3.5 at the taker: the SUT opened the transaction, so its OWN send
/// is what the response is judged against — a `200 (INVITE)` carrying a
/// number no request on that branch used is charged to the callee and
/// reported on the lane that took it.
#[test]
fn a_response_cseq_off_its_transaction_is_reported_at_the_taker() {
    let evs = vec![
        sent(SUT, req("INVITE", "z9hG4bK-i", 1, None), BOB, 0),
        recv(SUT, resp(200, 2, "INVITE", "bt", "z9hG4bK-i"), BOB, 1),
    ];
    let out = live(RuleId::ResponseCseqMatchesTransaction).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, SUT);
    assert!(out[0].1.contains("does not match its transaction"), "{}", out[0].1);
    assert!(out[0].1.contains("z9hG4bK-i"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2), "offending points at the response");

    // The response the transaction did open for settles it.
    let matched = vec![
        sent(SUT, req("INVITE", "z9hG4bK-i", 1, None), BOB, 0),
        recv(SUT, resp(200, 1, "INVITE", "bt", "z9hG4bK-i"), BOB, 1),
    ];
    assert!(live(RuleId::ResponseCseqMatchesTransaction).check_positioned(&matched).is_empty());
}

/// §13.2.2.4 at the taker: the UAS that cannot match the ACK to its INVITE
/// server transaction is the lane that reports it.
#[test]
fn an_ack_on_an_unknown_cseq_is_reported_at_the_taker() {
    let evs = vec![
        recv(SUT, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0),
        recv(SUT, req("ACK", "z9hG4bK-a", 3, Some("bt")), ALICE, 1),
    ];
    let out = live(RuleId::AckCseqMatchesInvite).check_positioned(&evs);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, SUT);
    assert!(out[0].1.contains("acknowledges no INVITE"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(2), "offending points at the ACK");

    // The ACK that reuses its INVITE's CSeq is silent.
    let matched = vec![
        recv(SUT, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0),
        recv(SUT, req("ACK", "z9hG4bK-a", 1, Some("bt")), ALICE, 1),
    ];
    assert!(live(RuleId::AckCseqMatchesInvite).check_positioned(&matched).is_empty());
}

/// At the taker's lane, a CSeq gap over a request the loss model dropped on
/// its way in is not reported: the sender sent it. The same gap on a call
/// that dropped nothing is.
#[test]
fn a_cseq_gap_over_a_request_the_loss_model_dropped_is_not_reported() {
    use crate::types::RecvDisposition::{Delivered, LossModel};
    let call = |info: Option<crate::types::RecvDisposition>| {
        let mut evs = vec![arrival(
            SUT,
            req("OPTIONS", "z9hG4bK-o", 1, Some("bt")),
            ALICE,
            0,
            Delivered,
            None,
        )];
        if let Some(disposition) = info {
            evs.push(arrival(
                SUT,
                req("INFO", "z9hG4bK-i", 2, Some("bt")),
                ALICE,
                1,
                disposition,
                None,
            ));
        }
        evs.push(arrival(SUT, req("BYE", "z9hG4bK-b", 3, Some("bt")), ALICE, 2, Delivered, None));
        live(RuleId::CseqInDialogOrder).check(&evs)
    };
    assert!(call(Some(LossModel)).is_empty(), "{:?}", call(Some(LossModel)));
    assert_eq!(call(None).len(), 1, "{:?}", call(None));
}

/// Both ends recorded, the loss model dropping the emitter's sends: a gap at
/// the taker is not reported where every number in it is a request the
/// emitter's lane shows lost on send, and is where one number is not.
#[test]
fn a_cseq_gap_over_requests_the_emitter_s_lane_lost_on_send_is_not_reported() {
    let sent_and_taken = |raw: Vec<u8>, seq: u64| {
        [sent(ALICE, raw.clone(), SUT, seq), recv(SUT, raw, ALICE, seq + 1)]
    };
    let lost = |raw: Vec<u8>, seq: u64| {
        [sent(ALICE, raw.clone(), SUT, seq), lost_send(ALICE, raw, SUT, seq + 1)]
    };
    let call = |lost_infos: &[u32], bye: u32| {
        let mut evs = sent_and_taken(req("OPTIONS", "z9hG4bK-o", 1, Some("bt")), 0).to_vec();
        for &cseq in lost_infos {
            evs.extend(lost(
                req("INFO", &format!("z9hG4bK-{cseq}"), cseq, Some("bt")),
                10 * u64::from(cseq),
            ));
        }
        evs.extend(sent_and_taken(req("BYE", "z9hG4bK-b", bye, Some("bt")), 100));
        live(RuleId::CseqInDialogOrder).check(&evs)
    };
    assert!(call(&[2], 3).is_empty(), "{:?}", call(&[2], 3));
    assert!(call(&[2, 3], 4).is_empty(), "{:?}", call(&[2, 3], 4));
    let one_of_two = call(&[2], 4);
    assert_eq!(one_of_two.len(), 1, "{one_of_two:?}");
    assert_eq!(one_of_two[0].0, SUT);
}

/// The CSeq gap between the emitter's OPTIONS 1 and BYE 3 at the taker's
/// lane, `lost` dropped between them: the rule's reports.
fn gap_over(lost: Stamped<SignalingNetworkEvent>) -> Vec<(LaneKey, String)> {
    use crate::types::RecvDisposition::Delivered;
    let evs = vec![
        arrival(SUT, req("OPTIONS", "z9hG4bK-o", 1, Some("bt")), ALICE, 0, Delivered, None),
        lost,
        arrival(SUT, req("BYE", "z9hG4bK-b", 3, Some("bt")), ALICE, 2, Delivered, None),
    ];
    live(RuleId::CseqInDialogOrder).check(&evs)
}

/// A drop that carried no request inside the gap explains none: the
/// emitter's request of a CSeq past the gap lost on arrival leaves the skip
/// reported.
#[test]
fn a_cseq_gap_no_dropped_request_fills_is_reported() {
    use crate::types::RecvDisposition::LossModel;
    let past = arrival(SUT, req("INFO", "z9hG4bK-i", 4, Some("bt")), ALICE, 1, LossModel, None);
    assert_eq!(gap_over(past).len(), 1);
}

/// A request the taker itself sent, numbered inside the emitter's gap and
/// lost on send, travelled away from the taker: it explains no request the
/// emitter sent, and the skip stays reported.
#[test]
fn the_taker_s_own_request_lost_on_send_fills_no_gap() {
    let own_info = Stamped {
        event: SignalingNetworkEvent::SendLost {
            bind_key: SUT.to_string(),
            to: ALICE.parse().unwrap(),
            msg: req("INFO", "z9hG4bK-s", 2, Some("bt")),
        },
        seq: 1,
        at_ms: 1,
    };
    assert_eq!(gap_over(own_info).len(), 1);
}

/// An ACK reuses its INVITE's CSeq number (RFC 3261 §17.1.1.3): one the
/// emitter sent numbered inside the gap and lost on arrival fills no number
/// of the dialog's sequence, and the skip stays reported.
#[test]
fn a_lost_ack_numbered_inside_the_gap_fills_none() {
    use crate::types::RecvDisposition::LossModel;
    let ack = arrival(SUT, req("ACK", "z9hG4bK-a", 2, Some("bt")), ALICE, 1, LossModel, None);
    assert_eq!(gap_over(ack).len(), 1);
}
