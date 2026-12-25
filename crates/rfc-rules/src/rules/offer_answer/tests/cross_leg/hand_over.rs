//! A rest a new outbound leg's confirmation ends: a hand-over within T1 of
//! the rest's start, a settled rest past it.

use super::*;

const MEDIA: &str = "10.0.0.4:5090";

/// Bob hangs up while the relay rings Carol and a media resource. Carol
/// answers a plan Alice's leg does not hold, the media resource answers
/// `ring_us` after her and the relay releases it, then the relay re-offers
/// Carol's plan to Alice. Alice hangs up.
fn handed_over_after(ring_us: u64) -> Vec<Msg> {
    let mut msgs = relayed(OFFER_1AUDIO, OFFER_1AUDIO, ANSWER_1AUDIO, ANSWER_1AUDIO);
    msgs.truncate(6);
    let at = |us: u64| us + ring_us;
    msgs.extend([
        on(req(10, RELAY, CAROL, "INVITE", 1, None, Some(OFFER_1AUDIO)), "c", "rc", None),
        on(req(20, BOB, RELAY, "BYE", 1, Some("rt"), None), "b", "bt", Some("rt")),
        on(resp(21, RELAY, BOB, 200, 1, "BYE", None), "b", "bt", Some("rt")),
        on(req(22, RELAY, MEDIA, "INVITE", 1, None, Some(OFFER_1AUDIO)), "m", "rm", None),
        on(resp(30, CAROL, RELAY, 200, 1, "INVITE", Some(ANSWER_PCMU)), "c", "rc", Some("ct")),
        on(req(31, RELAY, CAROL, "ACK", 1, Some("ct"), None), "c", "rc", Some("ct")),
        on(
            resp(at(32), MEDIA, RELAY, 200, 1, "INVITE", Some(ANSWER_1AUDIO)),
            "m",
            "rm",
            Some("mt"),
        ),
        on(req(at(33), RELAY, MEDIA, "ACK", 1, Some("mt"), None), "m", "rm", Some("mt")),
        on(req(at(34), RELAY, MEDIA, "BYE", 2, Some("mt"), None), "m", "rm", Some("mt")),
        on(
            req(at(200_000), RELAY, ALICE, "INVITE", 1, Some("at"), Some(ANSWER_PCMU)),
            "a",
            "ra",
            Some("at"),
        ),
        on(
            resp(at(200_100), ALICE, RELAY, 200, 1, "INVITE", Some(ANSWER_PCMU)),
            "a",
            "ra",
            Some("at"),
        ),
        on(req(at(200_200), RELAY, ALICE, "ACK", 1, Some("at"), None), "a", "ra", Some("at")),
        on(req(at(2_000_000), ALICE, RELAY, "BYE", 2, Some("ra"), None), "a", "at", Some("ra")),
        on(req(at(2_000_100), RELAY, CAROL, "BYE", 2, Some("ct"), None), "c", "rc", Some("ct")),
    ]);
    msgs
}

/// Carol's plan and Alice's differ for 20 s while the media resource rings:
/// a settled rest, not a hand-over, judged when its confirmation ends it.
#[test]
fn a_rest_through_a_long_ring_of_the_new_leg_is_judged() {
    let msgs = handed_over_after(20_000_000);
    assert_eq!(
        differences(&msgs),
        ["stream 0: opus/48000/2 agreed on the calling leg, not on the called leg"]
    );
}

/// The rest Carol's answer begins ends as the media resource's leg, placed
/// before she answered, confirms in the instant after: a hand-over, not a
/// settled rest, so it is not judged. The rest after the re-offer is, and
/// agrees.
#[test]
fn a_rest_a_new_legs_confirmation_ends_at_once_is_not_judged() {
    let msgs = handed_over_after(0);
    assert_eq!(differences(&msgs), Vec::<String>::new());
    let all = run(&RelayedSessionPlanAgrees, &msgs);
    assert!(all.iter().all(|f| matches!(f.decision, Decision::Compliant)), "{all:?}");
}
