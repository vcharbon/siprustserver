//! The live surfacing of the capability family rules.

use super::*;

pub(super) const LIVE: &[Live] = &[
    // Advisory: both clauses are SHOULDs.
    Live::taker(RuleId::AllowSupportedOnInvite, allow_supported_on_invite)
        .advisory()
        .skip(Skip::RelayLanes),
    Live::emitter_unless(RuleId::UnknownMethodRefused, refusal_lost, unknown_method_refused),
    Live::emitter_unless(
        RuleId::UnsupportedExtension420,
        rejection_420_lost,
        unsupported_extension_420,
    ),
    Live::emitter(RuleId::Unsupported415Accepts, unsupported_415_accepts),
    Live::emitter(RuleId::UnsupportedExtension421, unsupported_extension_421),
    Live::emitter(RuleId::ChallengeCarriesAuthenticate, challenge_carries_authenticate),
    Live::emitter(RuleId::OptionsResponseEchoes, options_response_echoes),
    Live::emitter(RuleId::NoRequireOnCancelOrAck, no_require_on_cancel_or_ack),
];

/// Its row gates no one, the system under test included: a B2BUA states on a
/// request it relays only what its peer stated (ADR-0083).
fn allow_supported_on_invite(f: &rfc_rules::Finding, _cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::CapabilitiesNotAdvertised {
        missing, status, ..
    }) = &f.decision
    else {
        return String::new();
    };
    let label = if *status == 0 { "re-INVITE".to_string() } else { format!("{status} OK INVITE") };
    missing
        .iter()
        .map(|h| match h.as_str() {
            "Allow" => format!(
                "{label} missing Allow: header — RFC 3261 §13.2.1 (SHOULD list accepted \
             methods)"
            ),
            _ => format!(
                "{label} missing Supported: header — RFC 3261 §20.37 (SHOULD list \
             extensions for Require negotiation)"
            ),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// A refusal of an unrecognised method the loss facts explain, a 501 or a
/// 405 with `Allow` ([`rejection_explained`]).
fn refusal_lost(facts: &LossFacts, view: &view::BindView, f: &rfc_rules::Finding) -> Explanation {
    let explained = |owed| rejection_explained(facts, view, f, owed);
    match explained((501, rfc_rules::loss::Owed::Nothing)) {
        Explanation::NotExplained => explained((405, rfc_rules::loss::Owed::Allow)),
        told => told,
    }
}

/// A 420 with `Unsupported` the loss facts explain ([`rejection_explained`]).
fn rejection_420_lost(
    facts: &LossFacts,
    view: &view::BindView,
    f: &rfc_rules::Finding,
) -> Explanation {
    rejection_explained(facts, view, f, (420, rfc_rules::loss::Owed::Unsupported))
}

/// The explanation of the rejection the taker misses, off the request it
/// sent: with no final in its view, the owed final lost
/// ([`rfc_rules::loss::owed_final_lost`]); with a 481, a copy of the request
/// that reached the emitter on an ended dialog
/// ([`rfc_rules::loss::owed_final_answered_481`]). Any other final in view is
/// never excused.
fn rejection_explained(
    facts: &LossFacts,
    view: &view::BindView,
    f: &rfc_rules::Finding,
    owed: (u16, rfc_rules::loss::Owed),
) -> Explanation {
    let Decision::Violated(rfc_rules::Evidence::RejectionNotIssued {
        rejection_msg,
        answered_status,
        ..
    }) = &f.decision
    else {
        return Explanation::NotExplained;
    };
    let Some(request) = view.ident(*rejection_msg) else { return Explanation::NotExplained };
    match answered_status {
        0 => rfc_rules::loss::owed_final_lost(facts, &request, owed),
        481 => {
            let end = view.msgs.get(*rejection_msg).and_then(|m| ended_before_481(view, m));
            let ended_by = end.and_then(|at| Some((view.ident(at)?, view.order(at)?)));
            rfc_rules::loss::owed_final_answered_481(facts, &request, ended_by.as_ref())
        }
        _ => Explanation::NotExplained,
    }
}

/// The view's index of the BYE that ended `request`'s dialog, when a 2xx to it
/// came before the 481 its taker answered `request` with: the BYE, sent or
/// taken, else the 2xx where the view holds no BYE.
fn ended_before_481(view: &view::BindView, request: &Msg) -> Option<usize> {
    let msgs = &view.msgs;
    let answered_at = msgs.iter().find_map(|m| {
        let answers = m.status() == Some(481)
            && m.call_id == request.call_id
            && m.cseq == request.cseq
            && m.cseq_method == request.cseq_method
            && m.via_branch == request.via_branch;
        answers.then_some(m.at_us)
    })?;
    let bye_ok = msgs.iter().position(|m| {
        m.at_us < answered_at
            && m.cseq_method.eq_ignore_ascii_case("BYE")
            && m.status().is_some_and(|s| (200..300).contains(&s))
            && dialog(m) == dialog(request)
    })?;
    let ok = msgs.get(bye_ok)?;
    let bye = msgs.iter().position(|m| {
        m.is_request("BYE")
            && m.call_id == ok.call_id
            && m.cseq == ok.cseq
            && dialog(m) == dialog(ok)
    });
    Some(bye.unwrap_or(bye_ok))
}

/// The dialog `m` names: its Call-ID and its two tags in a fixed order, so
/// both directions of the dialog name it alike.
pub(super) fn dialog(m: &Msg) -> (&str, [Option<&str>; 2]) {
    let mut tags = [m.from_tag.as_deref(), m.to_tag.as_deref()];
    tags.sort_unstable();
    (m.call_id.as_str(), tags)
}

fn unknown_method_refused(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::RejectionNotIssued {
        method,
        branch,
        answered_status,
        listed_rows,
        ..
    }) = &f.decision
    else {
        return String::new();
    };
    format!(
        "Received unrecognised method {method} (Call-ID {cid}, branch {branch}) — \
         {{Uas}} must refuse it, 501 or 405 with an Allow header omitting it (RFC 3261 \
         §8.2.1 / §21.5.2 / RFC3261-MUST-030); got {answered_status} / Allow={listed_rows}",
    )
}

fn unsupported_extension_420(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::RejectionNotIssued {
        method,
        branch,
        unsupported_tags,
        answered_status,
        listed_rows,
        ..
    }) = &f.decision
    else {
        return String::new();
    };
    format!(
        "Received request {method} requires unsupported option tag(s) [{tags}] (callId \
         {cid}, branch {branch}) — {{Uas}} must respond 420 with Unsupported header; got \
         {answered_status} / Unsupported={listed_rows}",
        tags = unsupported_tags.join(", "),
    )
}

fn unsupported_415_accepts(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::ResponseHeadersMissing { branch, .. }) =
        &f.decision
    else {
        return String::new();
    };
    format!(
        "Sent 415 response (callId {cid}, branch {branch}) carries no Accept / \
         Accept-Encoding / Accept-Language header — {{Uas}} RFC 3261 §8.2.3 / \
         RFC3261-MUST-036",
    )
}

fn unsupported_extension_421(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::ResponseHeadersMissing { branch, .. }) =
        &f.decision
    else {
        return String::new();
    };
    format!(
        "Sent 421 response (callId {cid}, branch {branch}) lacks Require header listing \
         required extensions — {{Uas}} RFC 3261 §21.4.15 / RFC3261-MUST-182",
    )
}

fn challenge_carries_authenticate(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::ResponseHeadersMissing {
        status,
        missing,
        branch,
        ..
    }) = &f.decision
    else {
        return String::new();
    };
    format!(
        "Sent in-dialog {status} response (callId {cid}, branch {branch}) carries no {} \
         challenge — {{Uas}} RFC 3261 §21.4.2 / §21.4.8 (MUST)",
        missing.join(" / "),
    )
}

fn options_response_echoes(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::ResponseHeadersMissing { branch, .. }) =
        &f.decision
    else {
        return String::new();
    };
    format!(
        "Sent 2xx OPTIONS response (callId {cid}, branch {branch}) lacks \
         Allow/Supported/Accept headers — {{Uas}} RFC 3261 §11.2 / RFC3261-MUST-059",
    )
}

fn no_require_on_cancel_or_ack(f: &rfc_rules::Finding, _cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::ForbiddenHeaderPresent {
        on, header, value, ..
    }) = &f.decision
    else {
        return String::new();
    };
    let what = if on.eq_ignore_ascii_case("ACK") {
        "ACK for a non-2xx response".to_string()
    } else {
        format!("{on} request")
    };
    format!(
        "{what} carries {header}: {value} — forbidden by RFC 3261 §8.2.2.3 (a \
         transaction-management request imposes no extension)"
    )
}
