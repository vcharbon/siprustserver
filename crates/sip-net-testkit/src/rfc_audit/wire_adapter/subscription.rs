//! The live surfacing of the REFER and subscription family rules.

use super::*;

/// A hop that forwards a REFER or a NOTIFY on its Call-ID relays what its
/// upstream wrote, which is flagged on the upstream lane; a B2BUA's copy of a
/// NOTIFY on its other leg is marked relayed by the rule.
pub(super) const LIVE: &[Live] = &[
    Live::emitter(RuleId::ReferOneReferTo, refer_one_refer_to).skip(Skip::RelayLanes),
    Live::emitter(RuleId::NotifyEventAndState, notify_event_and_state).skip(Skip::RelayLanes),
    Live::emitter(RuleId::SubscriptionStateExpires, subscription_state_expires)
        .skip(Skip::RelayLanes),
    Live::emitter(RuleId::ReferTerminatedReason, refer_terminated_reason).skip(Skip::RelayLanes),
    Live::emitter(RuleId::ReferNotifySipfrag, refer_notify_sipfrag).skip(Skip::RelayLanes),
];

fn refer_one_refer_to(f: &rfc_rules::Finding, _cid: &str) -> String {
    match &f.decision {
        Decision::Violated(rfc_rules::Evidence::RequiredHeaderAbsent { .. }) => {
            "REFER carries no Refer-To — RFC 3515 §2.4.1 requires exactly one Refer-To value \
             (the recipient has no resource to contact)"
                .to_string()
        }
        Decision::Violated(rfc_rules::Evidence::HeaderValueRejected { value, .. }) => format!(
            "REFER carries several Refer-To values ({value}) — RFC 3515 §2.4.1 requires exactly \
             one"
        ),
        _ => String::new(),
    }
}

fn notify_event_and_state(f: &rfc_rules::Finding, _cid: &str) -> String {
    match &f.decision {
        Decision::Violated(rfc_rules::Evidence::RequiredHeaderAbsent { header, .. }) => format!(
            "NOTIFY carries no {header} — RFC 6665 §3.2.1 and §4.2.2 require an Event and a \
             Subscription-State on every NOTIFY (the subscriber cannot match or settle it)"
        ),
        Decision::Violated(rfc_rules::Evidence::HeaderValueRejected {
            header,
            value,
            expected,
            ..
        }) => format!("NOTIFY {header} \"{value}\" is not {expected} — RFC 6665 §3.2.1 and §4.2.2"),
        _ => String::new(),
    }
}

fn subscription_state_expires(f: &rfc_rules::Finding, _cid: &str) -> String {
    match &f.decision {
        Decision::Violated(rfc_rules::Evidence::RequiredHeaderAbsent { .. }) => {
            "NOTIFY states an active or pending Subscription-State with no expires parameter — \
             RFC 6665 §4.2.2 (the subscriber cannot tell when the subscription lapses)"
                .to_string()
        }
        Decision::Violated(rfc_rules::Evidence::HeaderValueRejected { value, .. }) => format!(
            "NOTIFY Subscription-State expires \"{value}\" is no delta-seconds — RFC 6665 §4.2.2"
        ),
        _ => String::new(),
    }
}

fn refer_terminated_reason(f: &rfc_rules::Finding, _cid: &str) -> String {
    if !f.violated() {
        return String::new();
    }
    "refer NOTIFY states Subscription-State terminated with no reason — RFC 3515 §2.4.7 \
     requires the final NOTIFY to state reason=noresource"
        .to_string()
}

fn refer_notify_sipfrag(f: &rfc_rules::Finding, _cid: &str) -> String {
    match &f.decision {
        Decision::Violated(rfc_rules::Evidence::RequiredHeaderAbsent { .. }) => {
            "refer NOTIFY carries no Content-Type — RFC 3515 §2.4.5 requires a message/sipfrag \
             body"
                .to_string()
        }
        Decision::Violated(rfc_rules::Evidence::HeaderValueRejected { header, value, .. })
            if header == "Content-Type" =>
        {
            format!("refer NOTIFY body is {value}, not message/sipfrag — RFC 3515 §2.4.5")
        }
        Decision::Violated(rfc_rules::Evidence::HeaderValueRejected { value, .. }) => format!(
            "refer NOTIFY sipfrag \"{value}\" does not begin with a Status-Line closed by CRLF — \
             RFC 3515 §2.4.5, RFC 3261 §7.2"
        ),
        _ => String::new(),
    }
}
