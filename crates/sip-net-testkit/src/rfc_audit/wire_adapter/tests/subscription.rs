//! The live surfacing of the REFER and subscription family rules: a NOTIFY a
//! B2BUA passed from one leg to the other charges the party that wrote it.

use super::*;

/// A refer NOTIFY on `call` stating `pending` with no `expires`.
fn pending_notify(call: &str, via: &str) -> Vec<u8> {
    format!(
        "NOTIFY {B} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {via};branch=z9hG4bK-{call}\r\n\
             From: <{A}>;tag=at\r\n\
             To: <{B}>;tag=bt\r\n\
             Call-ID: {call}\r\n\
             CSeq: 3 NOTIFY\r\n\
             Max-Forwards: 70\r\n\
             Contact: <{A}>\r\n\
             Event: refer\r\n\
             Subscription-State: pending\r\n\
             Content-Type: message/sipfrag;version=2.0\r\n\
             Content-Length: 20\r\n\r\n\
             SIP/2.0 100 Trying\r\n"
    )
    .into_bytes()
}

/// The B2BUA took alice's NOTIFY on one leg and sent its copy to bob on the
/// other: the missing `expires` is alice's, reported once, charged to her.
#[test]
fn a_notify_relayed_across_legs_charges_its_writer_only() {
    let a_leg = pending_notify("cid-a@127.0.0.1", ALICE);
    let b_leg = pending_notify("cid-b@127.0.0.1", SUT);
    let out = live(RuleId::SubscriptionStateExpires).check_positioned(&[
        sent(ALICE, a_leg.clone(), SUT, 0),
        recv(SUT, a_leg, ALICE, 1),
        sent(SUT, b_leg.clone(), BOB, 2),
        recv(BOB, b_leg, SUT, 3),
    ]);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].3, Some(ALICE.to_string()), "charged to the writer: {out:?}");
    assert!(out[0].1.contains("expires"), "{}", out[0].1);
}

/// The same NOTIFY written by the B2BUA on its own account is its own.
#[test]
fn a_notify_the_b2bua_wrote_charges_the_b2bua() {
    let b_leg = pending_notify("cid-b@127.0.0.1", SUT);
    let out = live(RuleId::SubscriptionStateExpires)
        .check_positioned(&[sent(SUT, b_leg.clone(), BOB, 0), recv(BOB, b_leg, SUT, 1)]);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].3, Some(SUT.to_string()), "{out:?}");
}
