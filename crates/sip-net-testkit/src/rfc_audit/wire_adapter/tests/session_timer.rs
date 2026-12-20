//! The live surfacing of the session-timer family rule.

use super::*;

/// RFC 4028 §7.1 at the sender: a request asking an interval below its
/// floor is flagged on the lane that sent it; one at the floor is clean.
#[test]
fn a_sub_floor_interval_is_flagged_on_the_lane_that_sent_it() {
    let rule = RuleId::SessionExpiresAtLeastMinSe;
    let low = vec![sent(SUT, req_with("INVITE", "z9hG4bK-s", "Session-Expires: 60\r\n"), BOB, 0)];
    let out = live(rule).check_positioned(&low);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, SUT);
    assert!(out[0].1.contains("Session-Expires: 60"), "{}", out[0].1);
    assert_eq!(out[0].2, Some(1), "offending points at the INVITE");

    let floor = req_with("INVITE", "z9hG4bK-s", "Session-Expires: 90\r\nMin-SE: 90\r\n");
    assert!(live(rule).check_positioned(&[sent(SUT, floor, BOB, 0)].to_vec()).is_empty());
}

/// RFC 4028 §6 at the sender: a 422 that states no floor is flagged.
#[test]
fn a_422_without_min_se_is_flagged_on_the_lane_that_sent_it() {
    let rule = RuleId::SessionExpiresAtLeastMinSe;
    let asked = req_with("INVITE", "z9hG4bK-s", "Supported: timer\r\nSession-Expires: 60\r\n");
    let bare = vec![
        recv(SUT, asked.clone(), ALICE, 0),
        sent(SUT, resp_with(422, 1, "INVITE", "z9hG4bK-s", ""), ALICE, 1),
    ];
    let refusals = |evs: &Vec<Stamped<SignalingNetworkEvent>>| -> Vec<_> {
        let out = live(rule).check_positioned(evs);
        out.into_iter().filter(|f| f.2 == Some(2)).collect()
    };
    let out = refusals(&bare);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, SUT);
    assert!(out[0].1.contains("carries no Min-SE"), "{}", out[0].1);

    let stated = vec![
        recv(SUT, asked, ALICE, 0),
        sent(SUT, resp_with(422, 1, "INVITE", "z9hG4bK-s", "Min-SE: 90\r\n"), ALICE, 1),
    ];
    assert!(refusals(&stated).is_empty(), "the 422 states its floor");
}
