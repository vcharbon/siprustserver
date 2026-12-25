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

/// One message of a two-leg call: alice calls the B2BUA on `cid-a`, the
/// B2BUA calls bob on `cid-b`, each leg's caller tagged `ct`, its callee `ce`.
/// `start` is the start line, `caller_side` whether the message travels from
/// the leg's caller, `branch` names its transaction, `rows` the rest.
pub(super) fn leg(
    start: &str,
    call: &str,
    cseq: &str,
    caller_side: bool,
    branch: &str,
    rows: &str,
) -> Vec<u8> {
    let (from, to) = if caller_side { ("ct", "ce") } else { ("ce", "ct") };
    let to = if start.starts_with("INVITE") { String::new() } else { format!(";tag={to}") };
    format!(
        "{start}\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5000;branch=z9hG4bK-{branch}\r\n\
             From: <{A}>;tag={from}\r\n\
             To: <{B}>{to}\r\n\
             Call-ID: {call}\r\n\
             CSeq: {cseq}\r\n\
             Max-Forwards: 70\r\n\
             Contact: <{A}>\r\n\
             {rows}Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The events of `from` sending `raw` to `to`, recorded at whichever of the
/// two `recorded` holds, from `seq` on.
pub(super) fn hop(
    (from, to): (&str, &str),
    raw: Vec<u8>,
    recorded: &[&str],
    seq: u64,
) -> Vec<Stamped<SignalingNetworkEvent>> {
    let mut out = Vec::new();
    if recorded.contains(&from) {
        out.push(sent(from, raw.clone(), to, seq));
    }
    if recorded.contains(&to) {
        out.push(recv(to, raw, from, seq + 1));
    }
    out
}

/// Both legs answered, then a NOTIFY alice sent the B2BUA, which passed it to
/// bob, who answered 200, which the B2BUA passed back to alice.
fn stray_notify_relayed(recorded: &[&str]) -> Vec<Stamped<SignalingNetworkEvent>> {
    let notify = "Event: dialog\r\nSubscription-State: active;expires=60\r\n";
    let (a, b) = ("cid-a@127.0.0.1", "cid-b@127.0.0.1");
    let steps = [
        ((ALICE, SUT), leg(&format!("INVITE {B} SIP/2.0"), a, "1 INVITE", true, "ia", "")),
        ((SUT, BOB), leg(&format!("INVITE {B} SIP/2.0"), b, "1 INVITE", true, "ib", "")),
        ((BOB, SUT), leg("SIP/2.0 200 OK", b, "1 INVITE", true, "ib", "")),
        ((SUT, ALICE), leg("SIP/2.0 200 OK", a, "1 INVITE", true, "ia", "")),
        ((ALICE, SUT), leg(&format!("NOTIFY {B} SIP/2.0"), a, "2 NOTIFY", true, "na", notify)),
        ((SUT, BOB), leg(&format!("NOTIFY {B} SIP/2.0"), b, "2 NOTIFY", true, "nb", notify)),
        ((BOB, SUT), leg("SIP/2.0 200 OK", b, "2 NOTIFY", true, "nb", "")),
        ((SUT, ALICE), leg("SIP/2.0 200 OK", a, "2 NOTIFY", true, "na", "")),
    ];
    steps
        .into_iter()
        .enumerate()
        .flat_map(|(i, (ends, raw))| hop(ends, raw, recorded, 10 * i as u64))
        .collect()
}

/// A stray NOTIFY the B2BUA passed on and whose 200 it passed back charges the
/// party that accepted it, whether or not the B2BUA's own lane is recorded:
/// the rule reads both legs on the whole call.
#[test]
fn a_stray_notify_relayed_across_legs_charges_the_party_that_accepted_it() {
    for recorded in [&[ALICE, SUT, BOB][..], &[ALICE, BOB][..]] {
        let out = live(RuleId::NotifyWithoutSubscription481)
            .check_positioned(&stray_notify_relayed(recorded));
        assert_eq!(out.len(), 1, "{recorded:?}: {out:?}");
        assert_eq!(out[0].3, Some(BOB.to_string()), "{recorded:?}: {out:?}");
        assert!(out[0].1.contains("answered 200"), "{}", out[0].1);
    }
}

/// Both legs answered, then bob's REFER the B2BUA passed to alice, whose 202
/// it passed back; then `notifies`, each a refer NOTIFY alice sent stating
/// its Subscription-State, relayed to bob and answered 200; then alice's BYE
/// 40 s on. A NOTIFY of alice's stated `lost` never left her lane.
fn refer_relayed(
    recorded: &[&str],
    notifies: &[&str],
    lost: bool,
) -> Vec<Stamped<SignalingNetworkEvent>> {
    let (a, b) = ("cid-a@127.0.0.1", "cid-b@127.0.0.1");
    let mut steps = vec![
        ((ALICE, SUT), leg(&format!("INVITE {B} SIP/2.0"), a, "1 INVITE", true, "ia", "")),
        ((SUT, BOB), leg(&format!("INVITE {B} SIP/2.0"), b, "1 INVITE", true, "ib", "")),
        ((BOB, SUT), leg("SIP/2.0 200 OK", b, "1 INVITE", true, "ib", "")),
        ((SUT, ALICE), leg("SIP/2.0 200 OK", a, "1 INVITE", true, "ia", "")),
        ((BOB, SUT), leg(&format!("REFER {A} SIP/2.0"), b, "7 REFER", false, "rb", REFER_TO)),
        ((SUT, ALICE), leg(&format!("REFER {A} SIP/2.0"), a, "1 REFER", false, "ra", REFER_TO)),
        ((ALICE, SUT), leg("SIP/2.0 202 Accepted", a, "1 REFER", false, "ra", "")),
        ((SUT, BOB), leg("SIP/2.0 202 Accepted", b, "7 REFER", false, "rb", "")),
    ];
    for (n, state) in notifies.iter().enumerate() {
        let rows = format!("Event: refer\r\nSubscription-State: {state}\r\n");
        let (cseq, na, nb) = (format!("{} NOTIFY", n + 2), format!("na{n}"), format!("nb{n}"));
        let notify = format!("NOTIFY {B} SIP/2.0");
        steps.extend([
            ((ALICE, SUT), leg(&notify, a, &cseq, true, &na, &rows)),
            ((SUT, BOB), leg(&notify, b, &cseq, true, &nb, &rows)),
            ((BOB, SUT), leg("SIP/2.0 200 OK", b, &cseq, true, &nb, "")),
            ((SUT, ALICE), leg("SIP/2.0 200 OK", a, &cseq, true, &na, "")),
        ]);
    }
    let mut events: Vec<_> = steps
        .into_iter()
        .enumerate()
        .flat_map(|(i, (ends, raw))| hop(ends, raw, recorded, 10 * i as u64))
        .collect();
    if lost {
        let rows = "Event: refer\r\nSubscription-State: active;expires=60\r\n";
        let notify = leg(&format!("NOTIFY {B} SIP/2.0"), a, "2 NOTIFY", true, "nl", rows);
        events.push(lost_send(ALICE, notify, SUT, 500));
    }
    let bye = leg(&format!("BYE {B} SIP/2.0"), a, "9 BYE", true, "by", "");
    events.extend(hop((ALICE, SUT), bye, recorded, 40_000));
    events
}

/// The Refer-To of [`refer_relayed`]'s REFER.
const REFER_TO: &str = "Refer-To: <sip:carol@127.0.0.1>\r\n";

/// Alice accepted the REFER the B2BUA passed her and never NOTIFYs: she is
/// charged, never the B2BUA that passed her 202 back, with or without the
/// B2BUA's lane recorded; a NOTIFY of hers the network lost explains it.
#[test]
fn a_relayed_refer_unnotified_charges_the_far_party_only() {
    for recorded in [&[ALICE, SUT, BOB][..], &[ALICE, BOB][..]] {
        let out = live(RuleId::ReferImmediateNotify).check_positioned(&refer_relayed(
            recorded,
            &[],
            false,
        ));
        assert_eq!(out.len(), 1, "{recorded:?}: {out:?}");
        assert_eq!(out[0].3, Some(ALICE.to_string()), "{recorded:?}: {out:?}");
    }
    let lost = refer_relayed(&[ALICE, SUT, BOB], &[], true);
    assert!(live(RuleId::ReferImmediateNotify).check_positioned(&lost).is_empty());
}

/// Alice NOTIFYs after her terminated NOTIFY: she is charged, never the
/// B2BUA that carried both copies.
#[test]
fn a_notify_after_terminated_relayed_charges_its_writer_only() {
    let states = ["terminated;reason=noresource", "active;expires=60"];
    for recorded in [&[ALICE, SUT, BOB][..], &[ALICE, BOB][..]] {
        let out = live(RuleId::NoNotifyAfterTerminated)
            .check_positioned(&refer_relayed(recorded, &states, false));
        assert_eq!(out.len(), 1, "{recorded:?}: {out:?}");
        assert_eq!(out[0].3, Some(ALICE.to_string()), "{recorded:?}: {out:?}");
    }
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
