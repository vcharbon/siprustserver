//! The live surfacing of the INFO family rules.

use rfc_rules::verdict::InfoPackageUnlisted;

use super::*;

/// A hop that forwards an INFO or its 469 on its Call-ID relays what its
/// upstream wrote, which is flagged on the upstream lane; a B2BUA's copy of a
/// 469 on its other leg is marked relayed by the rule.
///
/// The 469 an INFO for an unlisted package draws is judged on the whole call:
/// a party that relayed the INFO and passed its answer back is told by both
/// of its legs, which no one bind's view holds.
pub(super) const LIVE: &[Live] = &[
    Live::emitter(RuleId::InfoInsideDialog, info_inside_dialog).skip(Skip::RelayLanes),
    Live::emitter(RuleId::BadInfoPackageRecvInfo, bad_info_package_recv_info)
        .skip(Skip::RelayLanes),
    Live::emitter(RuleId::UndeclaredInfoPackage469, undeclared_info_package_469).whole_call(),
];

fn info_inside_dialog(f: &rfc_rules::Finding, cid: &str) -> String {
    if !f.violated() {
        return String::new();
    }
    format!(
        "sent an INFO (callId {cid}) with no To tag — RFC 6086 §4.2.1 sends INFO only inside an \
         invite dialog usage"
    )
}

fn bad_info_package_recv_info(f: &rfc_rules::Finding, cid: &str) -> String {
    if !f.violated() {
        return String::new();
    }
    format!(
        "answered an INFO (callId {cid}) 469 with no Recv-Info — RFC 6086 §4.2.2 has the 469 \
         state the packages its sender takes, an empty Recv-Info for none"
    )
}

fn undeclared_info_package_469(f: &rfc_rules::Finding, cid: &str) -> String {
    let Decision::Violated(rfc_rules::Evidence::InfoPackageUnlisted(InfoPackageUnlisted {
        package,
        answered_status,
        ..
    })) = &f.decision
    else {
        return String::new();
    };
    format!(
        "answered {answered_status} to an INFO (callId {cid}) for the package \"{package}\" its \
         Recv-Info does not list — RFC 6086 §4.2.2 requires a 469"
    )
}
