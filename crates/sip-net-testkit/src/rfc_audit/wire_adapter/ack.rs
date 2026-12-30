//! The live surfacing of the ACK family rules.

use super::*;
use rfc_rules::verdict::{AckRequireNotSubset, AckRouteDiverged, NoAck, UnackedReject};

pub(super) const LIVE: &[Live] = &[
    Live::emitter_unless(RuleId::NoAckToDialogCreating2xx, ack_lost, no_ack_to_dialog_creating_2xx),
    Live::emitter_unless(RuleId::NoAckToReinvite2xx, ack_lost, no_ack_to_reinvite_2xx),
    Live::emitter(RuleId::Unacked2xxNotCleared, unacked_2xx_not_cleared),
    Live::emitter(RuleId::AckRequireSubsetOfInvite, ack_require_subset_of_invite)
        .skip(Skip::RelayLanes),
    Live::emitter(RuleId::AckPreservesInviteRoute, ack_preserves_invite_route)
        .skip(Skip::RelayLanes),
    Live::taker_else_emitter_unless(
        RuleId::UnackedInviteNon2xxFinal,
        ack_lost,
        unacked_invite_non_2xx_final,
    )
    .informative_inside_sut(),
];

/// The To tag a violated ACK-family finding names, off its evidence.
fn evidence_to_tag(f: &rfc_rules::Finding) -> &str {
    match &f.decision {
        Decision::Violated(
            rfc_rules::Evidence::NoAck(NoAck { to_tag, .. })
            | rfc_rules::Evidence::Uncleared(rfc_rules::verdict::Uncleared { to_tag, .. }),
        ) => to_tag,
        _ => "",
    }
}

/// A missing ACK the loss facts explain ([`rfc_rules::loss::ack_missing`]),
/// off the final the lane sent.
fn ack_lost(facts: &LossFacts, view: &view::BindView, f: &rfc_rules::Finding) -> Explanation {
    let final_msg = match &f.decision {
        Decision::Violated(rfc_rules::Evidence::NoAck(NoAck { final_msg, .. })) => *final_msg,
        Decision::Violated(rfc_rules::Evidence::UnackedReject(UnackedReject {
            reject_msg,
            ack_sent_to: None,
            ..
        })) => *reject_msg,
        _ => return Explanation::NotExplained,
    };
    let Some(sent) = view.ident(final_msg) else { return Explanation::NotExplained };
    rfc_rules::loss::ack_missing(facts, &sent)
}

fn no_ack_to_dialog_creating_2xx(f: &rfc_rules::Finding, cid: &str) -> String {
    format!(
        "Took a 2xx confirming the dialog (callId {cid}, To-tag {tt}) to its own \
         INVITE (CSeq {cseq}) and never ACKed it; RFC 3261 §13.2.2.4 has the UAC \
         core ACK every 2xx received",
        tt = evidence_to_tag(f),
        cseq = f.cseq,
    )
}

fn no_ack_to_reinvite_2xx(f: &rfc_rules::Finding, cid: &str) -> String {
    format!(
        "Took a 2xx (callId {cid}, To-tag {tt}) to its own re-INVITE (CSeq {cseq}) \
         and never ACKed it; RFC 3261 §13.2.2.4 has the UAC core ACK every 2xx \
         received, a re-INVITE's included (§14.1)",
        tt = evidence_to_tag(f),
        cseq = f.cseq,
    )
}

fn unacked_2xx_not_cleared(f: &rfc_rules::Finding, cid: &str) -> String {
    format!(
        "Sent a 2xx to an INVITE (callId {cid}, To-tag {tt}) that was never ACKed \
         and the dialog was never BYE'd — the answered call leaks; RFC 3261 \
         §13.3.1.4 requires retransmitting the 2xx and, on no ACK, BYE-ing the \
         dialog",
        tt = evidence_to_tag(f),
    )
}

fn ack_require_subset_of_invite(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::AckRequireNotSubset(AckRequireNotSubset {
        ack_tags,
        invite_tags,
        branch,
        ..
    })) = &f.decision
    else {
        return String::new();
    };
    format!(
        "Sent ACK Require=[{}] not a subset of INVITE Require=[{}] (callId {cid}, branch \
         {branch}) — RFC 3261 §13.2.2.4 / RFC3261-MUST-035",
        ack_tags.join(", "),
        invite_tags.join(", "),
    )
}

fn ack_preserves_invite_route(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::AckRouteDiverged(AckRouteDiverged {
        ack_routes,
        invite_routes,
        branch,
        ..
    })) = &f.decision
    else {
        return String::new();
    };
    format!(
        "Sent ACK Route values [{}] differ from INVITE Route values [{}] (callId {cid}, \
         branch {branch}) — RFC 3261 §17.1.1.3 / RFC3261-MUST-145",
        ack_routes.join(", "),
        invite_routes.join(", "),
    )
}

fn unacked_invite_non_2xx_final(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::UnackedReject(UnackedReject {
        status,
        branch,
        ack_sent_to,
        ..
    })) = &f.decision
    else {
        return String::new();
    };
    match ack_sent_to {
        Some(to) => format!(
            "Took a non-2xx final {status} to an INVITE (callId {cid}, branch {branch}) and \
             ACKed it at {to}, not at {}, where the INVITE went — RFC 3261 §17.1.1.3 sends \
             the ACK to the INVITE's own address, port and transport",
            f.taker,
        ),
        None => format!(
            "Took a non-2xx final {status} to an INVITE (callId {cid}, branch {branch}) and \
             never ACKed it at {}, where the INVITE went — the INVITE transaction never \
             completes and the reject retransmits to Timer H; RFC 3261 §17.1.1.3 makes \
             the ACK mandatory (hop-by-hop, so a proxy in the path owes the UAS its own \
             synthesized ACK)",
            f.taker,
        ),
    }
}
