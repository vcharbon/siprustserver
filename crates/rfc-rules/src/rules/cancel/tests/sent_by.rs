//! The top Via's sent-by beside its branch: two clients that picked one branch
//! hold two transactions (RFC 3261 §17.2.3).

use super::*;

/// The client whose INVITE is judged, as its Via names it.
const OWN: &str = "Ua.example.com";
const OTHER: &str = "other.example.com:5060";

/// `m` with a top Via of `sent_by` on its branch.
fn via(sent_by: &str, mut m: Msg) -> Msg {
    let branch = m.via_branch.as_deref().expect("a branch");
    let head = format!("Via: SIP/2.0/UDP {sent_by};branch={branch}\r\n\r\n");
    m.head = Some(head.into_bytes());
    m
}

fn run(rule: &dyn Obligation, msgs: &[Msg]) -> Vec<Finding> {
    rule.eval(&WireView { msgs, obs: &obs(msgs) })
}

/// An INVITE, a CANCEL on its branch as `cancel` writes it, and a 200.
fn answered_after(cancel: impl Fn(Msg) -> Msg) -> Vec<Msg> {
    vec![
        via(OWN, req(1_000, "INVITE")),
        via(OWN, rsp(3_000, 180)),
        cancel(req(4_000, "CANCEL")),
        via(OWN, rsp(6_000, 200)),
    ]
}

#[test]
fn a_2xx_after_another_clients_cancel_on_the_branch_is_no_occasion() {
    let f = run(&No200AfterCancel, &answered_after(|m| via(OTHER, m)));
    assert!(f.is_empty(), "the CANCEL matches no INVITE the UAS took: {f:?}");
}

/// The host compares ignoring case and an omitted port is 5060; a CANCEL whose
/// Via the vantage lost pairs by its branch alone.
#[test]
fn a_cancel_from_the_same_sent_by_however_written_cancels_the_invite() {
    let explicit_port = answered_after(|m| via("uA.EXAMPLE.com:5060", m));
    let no_head = answered_after(|m| m);
    let unreadable = answered_after(|m| via("a b", m));
    for msgs in [explicit_port, no_head, unreadable] {
        let f = run(&No200AfterCancel, &msgs);
        assert_eq!(f.len(), 1, "one cancelled transaction: {f:?}");
        assert!(f[0].violated(), "{:?}", f[0].decision);
    }
}

/// The UAC's INVITE, its 486 and ACK, then a CANCEL on that branch as
/// `cancel` writes it.
fn cancelled_after_the_final(cancel: impl Fn(Msg) -> Msg) -> Vec<Msg> {
    vec![
        via(OWN, req(1_000, "INVITE")),
        via(OWN, rsp(3_000, 486)),
        via(OWN, req(4_000, "ACK")),
        cancel(req(5_000, "CANCEL")),
    ]
}

#[test]
fn a_cancel_under_another_sent_by_cancels_no_completed_invite() {
    let f = run(&NoCancelAfterFinal, &cancelled_after_the_final(|m| via(OTHER, m)));
    assert!(f.is_empty(), "the CANCEL names no INVITE its sender drove: {f:?}");

    let f = run(&NoCancelAfterFinal, &cancelled_after_the_final(|m| via(OWN, m)));
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].violated(), "{:?}", f[0].decision);
}
