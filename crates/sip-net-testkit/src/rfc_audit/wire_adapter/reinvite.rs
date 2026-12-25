//! The live surfacing of the re-INVITE family rules.
//!
//! `update-491-without-a-body` answers no MUST: a peer's 491 is reported, the
//! stack's own gates. `retry-after-491-backs-off` is a SHOULD: a peer's early
//! retry is reported, the stack's own gates; a relayed retry is undecided in
//! the rule.

use super::*;

pub(super) const LIVE: &[Live] = &[
    // No relay skip: a face passing two racing re-INVITEs on is the UAS of two server transactions
    // it never serialised.
    Live::emitter(RuleId::ConcurrentReInvite500Or491, concurrent_re_invite_500_or_491),
    // No relay skip: the ordered dialog key spares a lane relaying both parties' crossing re-
    // INVITEs (glare).
    Live::emitter_unless(
        RuleId::NoReInviteWhileInviteInProgress,
        ack_lost_before_the_re_invite,
        no_re_invite_while_invite_in_progress,
    ),
    // No relay skip: a relaying lane opens its own client transaction on its own branch.
    Live::emitter(RuleId::FailedReinviteTearsDownDialog, failed_reinvite_tears_down_dialog),
    Live::emitter(RuleId::Update491WithoutABody, update_491_without_a_body)
        .advisory()
        .gating_the_sut()
        .skip(Skip::RelayLanes),
    Live::emitter(RuleId::RetryAfter491BacksOff, retry_after_491_backs_off)
        .advisory()
        .gating_the_sut(),
];

fn retry_after_491_backs_off(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::RetryInsideBackoff(early)) = &f.decision else {
        return String::new();
    };
    format!(
        "Retried (callId {cid}, CSeq {cseq}) {ms} ms after the 491 to its previous request, \
         as the UAC that owns the Call-ID — its back-off runs 2.1 to 4 s (RFC 3261 §14.1, \
         RFC 3311 §5.3)",
        cseq = f.cseq,
        ms = early.gap_us / 1_000,
    )
}

fn update_491_without_a_body(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::PendinglessRefusal(_)) = &f.decision else {
        return String::new();
    };
    format!(
        "Answered 491 to a bodyless UPDATE (callId {cid}, CSeq {cseq}) with no request of its \
         own pending within the dialog — an UPDATE with no offer crosses nothing, and 491 names \
         a pending request (RFC 3261 §21.4.27, RFC 3311 §5.2)",
        cseq = f.cseq,
    )
}

fn concurrent_re_invite_500_or_491(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::ConcurrentReInvite {
        branch,
        pending_invite_branch,
        answered_status,
        retry_after,
        ..
    }) = &f.decision
    else {
        return String::new();
    };
    format!(
        "Took a concurrent re-INVITE (callId {cid}, branch {branch}) while a prior \
         INVITE (branch {pending_invite_branch}) was still in progress — {{Uas}} must \
         respond 500+Retry-After when the same sender sent both, 491 when they cross; \
         got {answered_status}/RetryAfter={retry_after} (RFC 3261 §14.2)",
    )
}

/// A re-INVITE over an accepted INVITE the loss facts explain
/// ([`rfc_rules::loss::re_invite_over_a_lost_ack`]), off the prior INVITE and
/// the re-INVITE the lane took. A prior INVITE that drew no final owes no
/// ACK, so no loss explains the overlap.
fn ack_lost_before_the_re_invite(
    facts: &LossFacts,
    view: &view::BindView,
    f: &rfc_rules::Finding,
) -> Explanation {
    let Decision::Violated(rfc_rules::Evidence::OverlappingReInvite {
        overtaking_invite_msg,
        prior_msg,
        prior_accepted: true,
        ..
    }) = &f.decision
    else {
        return Explanation::NotExplained;
    };
    let (Some(prior), Some(arrived_at)) =
        (view.ident(*prior_msg), view.order(*overtaking_invite_msg))
    else {
        return Explanation::NotExplained;
    };
    rfc_rules::loss::re_invite_over_a_lost_ack(facts, &prior, arrived_at)
}

fn no_re_invite_while_invite_in_progress(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::OverlappingReInvite {
        branch,
        prior_branch,
        prior_accepted,
        ..
    }) = &f.decision
    else {
        return String::new();
    };
    let phase = if *prior_accepted {
        "still Accepted — its 2xx not yet ACKed (RFC 6026)"
    } else {
        "still in progress"
    };
    format!(
        "Sent re-INVITE (callId {cid}, branch {branch}) while prior INVITE (branch \
             {prior_branch}) {phase} — {{Uac}} RFC 3261 §14.1 / RFC3261-MUST-083",
    )
}

fn failed_reinvite_tears_down_dialog(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::AbandonedReInvite {
        branch,
        provisional_status,
        ..
    }) = &f.decision
    else {
        return String::new();
    };
    format!(
        "re-INVITE (in-dialog INVITE, callId {cid}, branch {branch}) received a \
         {provisional_status} provisional but never a final response, and the dialog was \
         never BYE'd — the prior dialog state was silently torn down on a failed \
         re-INVITE; RFC 3261 §14.1 requires a failed re-INVITE to leave the dialog in \
         its prior state (and §17.1.1.2 a final response)"
    )
}
