//! The live surfacing of the RFC 3262 family rules.
//!
//! `prack-after-invite-failure` gates from the emitter's own ACK of the failure
//! on: a PRACK before it may have crossed the final, and a lane forwarding a
//! PRACK never ACKed that final itself.

use super::*;

pub(super) const LIVE: &[Live] = &[
    Live::emitter_unless(
        RuleId::UnackedReliableProvisional,
        prack_lost,
        unacked_reliable_provisional,
    )
    .admits(owed_on_a_live_invite),
    Live::emitter_unless(
        RuleId::UnackedReliableProvisional,
        prack_lost,
        unacked_reliable_provisional,
    )
    .advisory()
    .admits(met_a_cancelled_invite),
    Live::emitter(RuleId::RackWithoutKnownInvite, rack_without_known_invite),
    Live::emitter(RuleId::NoOverlappingReliableProvisionals, no_overlapping_reliable_provisionals),
    Live::emitter(RuleId::NonContiguousRseq, non_contiguous_rseq),
    Live::emitter(RuleId::NoPrackOfOutOfOrderRseq, no_prack_of_out_of_order_rseq),
    Live::emitter(RuleId::RequireReliable1xxOnRequire, require_reliable_1xx_on_require)
        .skip(Skip::RelayLanes),
    // Gates: §3 binds each INVITE transaction on its own, whatever another leg's
    // INVITE offered.
    Live::emitter(RuleId::ReliableNeedsClientOptIn, reliable_needs_client_opt_in)
        .roles(&[UaRole::Uas])
        .skip(Skip::RelayLanes),
    Live::emitter(RuleId::NoReliable1xxOnNonInvite, no_reliable_1xx_on_non_invite)
        .skip(Skip::RelayLanes),
    Live::emitter_unless(RuleId::Prack2xxOr481, prack_held_behind_by_loss, prack_2xx_or_481)
        .skip(Skip::RelayLanes),
    Live::emitter(
        RuleId::Delay2xxOnUnackedReliable1xxWithSdp,
        delay_2xx_on_unacked_reliable_1xx_with_sdp,
    )
    .skip(Skip::RelayLanes),
    Live::emitter_unless(
        RuleId::NoNewReliable1xxAfterFinal,
        retransmitted_over_a_loss,
        no_new_reliable_1xx_after_final,
    )
    .skip(Skip::RelayLanes),
    Live::emitter(RuleId::NoPrackOf100Trying, no_prack_of_100_trying).skip(Skip::RelayLanes),
    Live::emitter_unless(
        RuleId::PrackAfterInviteFailure,
        opened_before_the_ack,
        prack_after_invite_failure,
    )
    .skip(Skip::RelayLanes),
    // Gates: each offer is read within its own call and early dialog, so a B2BUA's two legs never
    // meet in it.
    Live::either_end(RuleId::PrackAnswers1xxOffer, prack_answers_1xx_offer)
        .roles(&[UaRole::Uac, UaRole::Uas])
        .skip(Skip::RelayLanes),
];

/// A missing PRACK the loss facts explain
/// ([`rfc_rules::loss::prack_missing`]), off the reliable provisional the lane
/// sent.
fn prack_lost(facts: &LossFacts, view: &view::BindView, f: &rfc_rules::Finding) -> Explanation {
    let Decision::Violated(rfc_rules::Evidence::Unacked(rfc_rules::Unacked {
        provisional_msg,
        rseq,
        ..
    })) = &f.decision
    else {
        return Explanation::NotExplained;
    };
    let Some(provisional) = view.ident(*provisional_msg) else {
        return Explanation::NotExplained;
    };
    rfc_rules::loss::prack_missing(facts, &provisional, *rseq)
}

/// An unPRACKed reliable provisional that reached the UAC after its own CANCEL
/// left, on an INVITE then ended by a non-2xx final within 64·T1 of that
/// CANCEL: RFC 3262 §4 still asks the PRACK, but RFC 3261 §9.1 had the
/// CANCEL end the INVITE and the final shows it did, so this arm advises. A
/// 2xx winning over the CANCEL, or no final in time, gates.
fn met_a_cancelled_invite(f: &rfc_rules::Finding) -> bool {
    let Decision::Violated(rfc_rules::Evidence::Unacked(rfc_rules::Unacked {
        cancel_ts_us: Some(cancel),
        final_status: Some(status),
        final_ts_us: Some(final_at),
        ..
    })) = &f.decision
    else {
        return false;
    };
    *status >= 300 && final_at.saturating_sub(*cancel) <= rfc_rules::rules::T1_64_US
}

/// Every other unPRACKed reliable provisional: it gates.
fn owed_on_a_live_invite(f: &rfc_rules::Finding) -> bool {
    !met_a_cancelled_invite(f)
}

fn unacked_reliable_provisional(f: &rfc_rules::Finding, cid: &str) -> String {
    let (rseq, status) = match &f.decision {
        Decision::Violated(rfc_rules::Evidence::Unacked(rfc_rules::Unacked {
            rseq,
            status,
            ..
        })) => (*rseq, *status),
        _ => (0, 0),
    };
    format!(
        "Received reliable 1xx (status {status}, RSeq={rseq}, callId {cid}, CSeq \
         {cseq}) — UAC did not send a matching PRACK (RFC 3262 §4 / RFC3262-MUST-021)",
        cseq = f.cseq,
    )
}

fn rack_without_known_invite(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::UnknownRack {
        rack_rseq,
        rack_cseq,
        known_cseqs,
        ..
    }) = &f.decision
    else {
        return String::new();
    };
    // One INVITE opened ⇒ the correct header is unambiguous: name it,
    // so the reader repairs the sender instead of re-deriving the rule.
    let expected = match known_cseqs.as_slice() {
        [only] => format!(", expected \"RAck: {rack_rseq} {only} INVITE\""),
        _ => String::new(),
    };
    let seen = known_cseqs.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    format!(
        "Sent \"RAck: {rack_rseq} {rack_cseq} INVITE\" (callId {cid}) — its CSeq-num \
         field ({rack_cseq}) names no INVITE it opened (opened INVITE CSeq: \
         {seen}){expected} — RFC 3262 §7.2 (the RAck CSeq-num+method are copied from \
         the acknowledged 1xx's CSeq, NOT from the PRACK's own CSeq; this PRACK \
         matches no reliable provisional and settles nothing, so the 1xx keeps \
         retransmitting)",
    )
}

fn no_overlapping_reliable_provisionals(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::Overlapping { rseq, status, unacked_rseq, .. }) =
        &f.decision
    else {
        return String::new();
    };
    format!(
        "Sent second reliable 1xx (status {status}, RSeq={rseq}, callId {cid}) before \
         prior RSeq {unacked_rseq} PRACKed — RFC 3262 §3 / RFC3262-MUST-012",
    )
}

fn non_contiguous_rseq(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::RseqGap { rseq, prior_rseq, .. }) = &f.decision
    else {
        return String::new();
    };
    format!(
        "Sent reliable 1xx RSeq={rseq} not contiguous with prior RSeq={prior_rseq} \
         (callId {cid}) — RFC 3262 §3 / RFC3262-MUST-013",
    )
}

fn no_prack_of_out_of_order_rseq(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::OutOfOrderRack {
        rack_rseq, expected_rseq, ..
    }) = &f.decision
    else {
        return String::new();
    };
    format!(
        "Sent PRACK for out-of-order RSeq={rack_rseq} (expected {expected_rseq}, callId \
         {cid}) — UAC must PRACK in order (RFC 3262 §4 / RFC3262-MUST-024)",
    )
}

fn require_reliable_1xx_on_require(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::Unreliable1xx { status, branch, .. }) = &f.decision
    else {
        return String::new();
    };
    format!(
        "INVITE required 100rel (callId {cid}, branch {branch}) but sent 1xx response \
         {status} lacks Require:100rel/RSeq and no 420 Unsupported:100rel was sent — RFC \
         3262 §3 / RFC3262-MUST-001/-002",
    )
}

fn reliable_needs_client_opt_in(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::UnsolicitedReliable1xx { status, branch, .. }) =
        &f.decision
    else {
        return String::new();
    };
    format!(
        "Sent reliable 1xx (status {status}, callId {cid}, branch {branch}) — matching \
         INVITE neither Supported:100rel nor Require:100rel (RFC 3262 §3 / \
         RFC3262-MUST-004)",
    )
}

fn no_reliable_1xx_on_non_invite(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::NonInviteReliable1xx {
        status,
        method,
        branch,
        ..
    }) = &f.decision
    else {
        return String::new();
    };
    format!(
        "Sent reliable 1xx on a non-INVITE request (status {status}, callId {cid}, \
         branch {branch}, method {method}) — forbidden per RFC 3262 §3 / \
         RFC3262-MUST-005",
    )
}

/// A refusal of a PRACK the loss facts explain
/// ([`rfc_rules::loss::refused_out_of_order`]): the PRACK the lane sent, and
/// the requests it holds before the refusal arrived, any of which the emitter
/// may have held first. For a 500, those of a higher CSeq the lane sent on the
/// dialog (RFC 3261 §12.2.2); for a 481 or a 487 to a PRACK whose `RAck` names
/// a provisional, the BYEs of the dialog, sent or taken (§15.1.2).
fn prack_held_behind_by_loss(
    facts: &LossFacts,
    view: &view::BindView,
    f: &rfc_rules::Finding,
) -> Explanation {
    let Decision::Violated(rfc_rules::Evidence::PrackAnsweredWrongly {
        status,
        rack_matched,
        answered_prack_msg,
        prack_answer_ts_us,
        ..
    }) = &f.decision
    else {
        return Explanation::NotExplained;
    };
    let Some(prack) = view.msgs.get(*answered_prack_msg) else {
        return Explanation::NotExplained;
    };
    let overtakes: fn(&Msg, &Msg) -> bool = match (status, rack_matched) {
        (500, _) => sent_of_a_higher_cseq,
        (481 | 487, true) => ends_the_dialog,
        _ => return Explanation::NotExplained,
    };
    let overtakers: Vec<_> = (0..view.msgs.len())
        .filter(|&at| {
            view.msgs
                .get(at)
                .is_some_and(|m| !m.repeat && m.at_us < *prack_answer_ts_us && overtakes(m, prack))
        })
        .filter_map(|at| Some((view.ident(at)?, view.order(at)?)))
        .collect();
    rfc_rules::loss::refused_out_of_order(facts, &rfc_rules::loss::Ident::of(prack), &overtakers)
}

/// Whether `m` is a request of a higher CSeq than `prack` on its dialog, from
/// the same side.
fn sent_of_a_higher_cseq(m: &Msg, prack: &Msg) -> bool {
    matches!(&m.kind, rfc_rules::Kind::Request { method } if method != "ACK" && method != "CANCEL")
        && (&m.src, &m.dst) == (&prack.src, &prack.dst)
        && m.call_id == prack.call_id
        && m.to_tag == prack.to_tag
        && m.cseq > prack.cseq
}

/// Whether `m` is a BYE of `prack`'s dialog, from either side.
fn ends_the_dialog(m: &Msg, prack: &Msg) -> bool {
    m.is_request("BYE") && capability::dialog(m) == capability::dialog(prack)
}

fn prack_2xx_or_481(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::PrackAnsweredWrongly {
        status,
        rack_rseq,
        rack_matched,
        ..
    }) = &f.decision
    else {
        return String::new();
    };
    match rack_matched {
        true => format!(
            "Received PRACK with RAck.response-num {rack_rseq} names a reliable 1xx this \
             agent sent (RSeq, INVITE CSeq and method all match), but agent responded \
             {status} instead of 2xx (callId {cid}) — RFC 3262 §3 / RFC3262-MUST-009",
        ),
        false => format!(
            "Received PRACK with RAck.response-num {rack_rseq} names NO reliable 1xx this \
             agent sent (RSeq, INVITE CSeq or method differ), but agent responded \
             {status} instead of 481 (callId {cid}) — RFC 3262 §3 / RFC3262-MUST-010",
        ),
    }
}

fn delay_2xx_on_unacked_reliable_1xx_with_sdp(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::AnsweredOverUnackedOffer {
        unacked_rseqs,
        branch,
        ..
    }) = &f.decision
    else {
        return String::new();
    };
    let rseqs = unacked_rseqs.iter().map(u64::to_string).collect::<Vec<_>>().join(", ");
    format!(
        "Sent 2xx INVITE response while reliable 1xx (RSeq={rseqs}) with SDP still \
             unacked (callId {cid}, branch {branch}) — RFC 3262 §3 / RFC3262-MUST-014",
    )
}

/// A reliable provisional first held after the final that the loss facts
/// explain ([`rfc_rules::loss::reliable_1xx_retransmitted_over_a_loss`]): an
/// earlier copy of its RSeq was lost on its way to the lane.
fn retransmitted_over_a_loss(
    facts: &LossFacts,
    view: &view::BindView,
    f: &rfc_rules::Finding,
) -> Explanation {
    let Decision::Violated(rfc_rules::Evidence::Reliable1xxAfterFinal {
        stray_1xx_msg, rseq, ..
    }) = &f.decision
    else {
        return Explanation::NotExplained;
    };
    let Some(stray) = view.ident(*stray_1xx_msg) else {
        return Explanation::NotExplained;
    };
    rfc_rules::loss::reliable_1xx_retransmitted_over_a_loss(facts, &stray, *rseq)
}

fn no_new_reliable_1xx_after_final(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::Reliable1xxAfterFinal { rseq, .. }) = &f.decision
    else {
        return String::new();
    };
    format!(
        "Sent new reliable 1xx (RSeq={rseq}, callId {cid}) after final INVITE response — \
         forbidden per RFC 3262 §3 / RFC3262-MUST-016",
    )
}

fn no_prack_of_100_trying(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::PrackedTrying { rseq, .. }) = &f.decision else {
        return String::new();
    };
    format!(
        "Sent PRACK references RSeq {rseq} from a received 100 Trying carrying \
         Require:100rel (callId {cid}) — UAC MUST ignore 100rel on 100 Trying (RFC 3262 \
         §4 / RFC3262-MUST-019)",
    )
}

/// A PRACK first held after the ACK of its INVITE's failure that the loss
/// facts explain ([`rfc_rules::loss::sent_before_over_a_loss`]): a copy of its
/// transaction was lost on its way to the lane before that ACK, so the one
/// held is a retransmission (RFC 3261 §17.1.2.2).
fn opened_before_the_ack(
    facts: &LossFacts,
    view: &view::BindView,
    f: &rfc_rules::Finding,
) -> Explanation {
    let Decision::Violated(rfc_rules::Evidence::PrackAfterFailure(late)) = &f.decision else {
        return Explanation::NotExplained;
    };
    let (Some(prack), Some(acked_at)) =
        (view.ident(late.late_prack_msg), view.order(late.failure_ack_msg))
    else {
        return Explanation::NotExplained;
    };
    rfc_rules::loss::sent_before_over_a_loss(facts, &prack, acked_at)
}

fn prack_after_invite_failure(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::PrackAfterFailure(late)) = &f.decision else {
        return String::new();
    };
    format!(
        "Sent PRACK (RAck RSeq={rseq}, callId {cid}, INVITE CSeq {cseq}) {ms} ms after ACKing \
         the {status} final of that INVITE — the final ended the early dialog the PRACK names \
         (RFC 3261 §13.2.2.3, RFC 3262 §4)",
        rseq = late.rack_rseq,
        cseq = f.cseq,
        ms = late.since_ack_us / 1_000,
        status = late.final_status,
    )
}

fn prack_answers_1xx_offer(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::PrackWithoutAnswer { rack_rseq, .. }) = &f.decision
    else {
        return String::new();
    };
    format!(
        "PRACK for reliable-1xx-with-offer (RSeq={rack_rseq}, callId {cid}) carries no \
         body — RFC 3262 §5 / RFC3262-MUST-025"
    )
}
