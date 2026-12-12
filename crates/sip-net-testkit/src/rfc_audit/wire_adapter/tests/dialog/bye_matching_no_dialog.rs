//! §15.1.2 on the live surface: a BYE with no To tag matches no dialog, and
//! the answer its UAS sends instead of the 481 gates.

use super::*;

/// Whether each `unknown-dialog-481` finding over `events` advises, with its
/// detail, in report order.
fn findings(events: &[Stamped<SignalingNetworkEvent>]) -> Vec<(bool, String)> {
    evaluate_rfc_findings(events)
        .into_iter()
        .filter(|f| f.rule == "unknown-dialog-481")
        .map(|f| (f.advisory, f.detail))
        .collect()
}

/// The SUT accepts alice's call, then takes her BYE with no To tag and
/// answers it `bye_status`.
fn tagless_bye_answered(bye_status: u16) -> Vec<Stamped<SignalingNetworkEvent>> {
    vec![
        recv(SUT, req("INVITE", "z9hG4bK-i", 1, None), ALICE, 0),
        sent(SUT, resp(200, 1, "INVITE", "bt", "z9hG4bK-i"), ALICE, 1),
        recv(SUT, req("ACK", "z9hG4bK-i", 1, Some("bt")), ALICE, 2),
        recv(SUT, req("BYE", "z9hG4bK-b", 2, None), ALICE, 3),
        sent(SUT, resp(bye_status, 2, "BYE", "bt", "z9hG4bK-b"), ALICE, 4),
    ]
}

/// A 200 gates as on a BYE naming a To tag no dialog carries, its detail
/// naming §15.1.2, and the 481 discharges it.
#[test]
fn a_2xx_to_a_bye_without_a_to_tag_gates() {
    let f = findings(&tagless_bye_answered(200));
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(!f[0].0, "gating: {}", f[0].1);
    assert!(f[0].1.contains("§15.1.2") && f[0].1.contains("answered 200"), "{}", f[0].1);
    assert!(findings(&tagless_bye_answered(481)).is_empty());
}
