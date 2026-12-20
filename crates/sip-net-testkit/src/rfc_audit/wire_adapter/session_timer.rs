//! The live surfacing of the session-timer family rule.

use super::*;

pub(super) const LIVE: &[Live] =
    &[Live::emitter(RuleId::SessionExpiresAtLeastMinSe, session_expires_at_least_min_se)
        .skip(Skip::RelayLanes)];

fn session_expires_at_least_min_se(f: &rfc_rules::Finding, cid: &str) -> String {
    match &f.decision {
        Decision::Violated(rfc_rules::Evidence::HeaderValueRejected {
            on,
            header,
            value,
            expected,
            ..
        }) => format!(
            "Sent {on} (callId {cid}) states {header}: {value}, below the floor — {expected} \
             (RFC 4028 §5 / §7.1 / §9)",
        ),
        Decision::Violated(rfc_rules::Evidence::RequiredHeaderAbsent { on, header, .. }) => {
            format!("Sent {on} (callId {cid}) carries no {header} — RFC 4028 §6 (MUST)")
        }
        _ => String::new(),
    }
}
