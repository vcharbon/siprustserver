//! The UAC half of a re-INVITE's 2xx (RFC 3261 §13.2.2.4, §14.1).

use super::super::NoAckToReinvite2xx;
use super::*;
use crate::verdict::NoAck;

/// A confirmed dialog: the INVITE, its 2xx and its ACK.
fn confirmed() -> Vec<Msg> {
    vec![
        req(1_000_000, UAC, UAS, "INVITE", 1, None),
        ok200(1_200_000, 1),
        req(1_250_000, UAC, UAS, "ACK", 1, Some("tb")),
    ]
}

fn eval(msgs: &[Msg]) -> Vec<Finding> {
    let closed = obs(msgs, true);
    NoAckToReinvite2xx.eval(&WireView { msgs, obs: &closed })
}

#[test]
fn a_re_invites_2xx_never_acked_charges_its_uac_though_the_answerer_byes() {
    let mut msgs = confirmed();
    msgs.push(req(5_000_000, UAC, UAS, "INVITE", 2, Some("tb")));
    msgs.push(ok200(5_100_000, 2));
    msgs.push(msg(
        5_110_000,
        UAS,
        UAC,
        Kind::Request { method: "BYE".to_string() },
        9,
        Some("tb"),
        Some("fa"),
    ));
    let f = eval(&msgs);
    assert_eq!(f.len(), 1, "only the re-INVITE's 2xx is an occasion: {f:?}");
    assert_eq!(f[0].rule, RuleId::NoAckToReinvite2xx);
    assert_eq!(f[0].emitter, UAC);
    assert_eq!(f[0].cseq, 2);
    let Decision::Violated(Evidence::NoAck(NoAck { bye_by, .. })) = &f[0].decision else {
        panic!("a BYE never discharges the ACK: {:?}", f[0].decision)
    };
    assert_eq!(bye_by.as_deref(), Some(UAS), "the answerer's BYE corroborates");
}

#[test]
fn a_re_invites_acked_2xx_is_met_and_a_dialog_creating_one_is_no_occasion() {
    let mut msgs = confirmed();
    assert!(eval(&msgs).is_empty(), "the dialog-creating 2xx is the other rule's");
    msgs.push(req(5_000_000, UAC, UAS, "INVITE", 2, Some("tb")));
    msgs.push(ok200(5_100_000, 2));
    msgs.push(req(5_150_000, UAC, UAS, "ACK", 2, Some("tb")));
    let f = eval(&msgs);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
}

#[test]
fn a_re_invites_2xx_inside_the_window_of_an_open_observation_is_undecided() {
    let mut msgs = confirmed();
    msgs.push(req(5_000_000, UAC, UAS, "INVITE", 2, Some("tb")));
    msgs.push(ok200(5_100_000, 2));
    let open = obs(&msgs, false);
    let f = NoAckToReinvite2xx.eval(&WireView { msgs: &msgs, obs: &open });
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Undecidable(_)), "{:?}", f[0].decision);
}

#[test]
fn a_2xx_after_its_re_invites_timer_b_meets_no_transaction_and_is_owed_no_ack() {
    let mut msgs = confirmed();
    msgs.push(req(5_000_000, UAC, UAS, "INVITE", 2, Some("tb")));
    msgs.push(ok200(5_000_000 + 33_000_000, 2));
    assert!(eval(&msgs).is_empty(), "RFC 6026 §7.2: the transaction gave up first");
    let mut answered = confirmed();
    answered.push(req(5_000_000, UAC, UAS, "INVITE", 2, Some("tb")));
    answered.push(msg(
        5_100_000,
        UAS,
        UAC,
        Kind::Response { status: 180 },
        2,
        Some("fa"),
        Some("tb"),
    ));
    answered.push(ok200(5_000_000 + 33_000_000, 2));
    let f = eval(&answered);
    assert_eq!(f.len(), 1, "a provisional moved it past Timer B: {f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
}
