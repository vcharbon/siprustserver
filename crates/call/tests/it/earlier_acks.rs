//! The ACKs a dialog keeps of the INVITEs it sent before its last
//! (`call::helpers::earlier_acks`, ADR-0057 §10): four per dialog, newest
//! first; past sixteen older ones in the call, those furthest back in their
//! dialog dropped first; a dialog's newest always kept.

use call::helpers::*;
use call::model::*;

use crate::model_helpers::{settled_call, B_LOCAL_TAG, B_TAG};

/// b-1's confirmed dialog.
fn b1() -> DialogId {
    DialogId { our_tag: B_LOCAL_TAG.into(), peer_tag: B_TAG.into() }
}

/// The settled call, b-1's dialog holding no INVITE of its own yet.
fn call() -> Call {
    let mut call = settled_call();
    call.b_legs[0].dialogs.confirmed_mut().expect("b-1's dialog").sent_invite = None;
    call
}

/// The ACK of the 2xx to the INVITE numbered `cseq`, as it left.
fn ack(cseq: i64) -> RetainedEmission {
    RetainedEmission::on_trigger(
        format!("ACK sip:bob@192.0.2.20 SIP/2.0\r\nCSeq: {cseq} ACK\r\n\r\n").into_bytes(),
        ("192.0.2.20".into(), 5060),
        Repeated::request("ACK"),
    )
}

/// The earlier ACK of the 2xx to the INVITE numbered `cseq`, its client
/// transaction on `branch`.
fn earlier(cseq: i64, branch: &str) -> EarlierAck {
    EarlierAck {
        ack: ack(cseq),
        invite_cseq: cseq,
        ack_branch: branch.into(),
        copies_received: 0,
        re_acked_copy: None,
    }
}

/// This side's INVITE numbered `cseq` leaves on b-1's dialog, and the ACK of
/// its 2xx, retained as `ack_leg` retains it.
fn acked_round(call: &mut Call, cseq: i64) {
    let record =
        RequestRecord { origin: RequestOrigin::Own, ..RequestRecord::relayed("INVITE", cseq, 0) };
    open_sent_invite(call, "b-1", &b1(), record);
    retain_emitted_ack(call, "b-1", ack(cseq), cseq, 0);
    retain_ack_branch(call, "b-1", &format!("z9hG4bKack-{cseq}"), cseq);
}

/// The CSeqs of the INVITEs whose ACKs `leg_id`'s confirmed dialog keeps on
/// its last INVITE, newest first.
fn kept(call: &Call, leg_id: &str) -> Vec<i64> {
    let leg = find_leg(call, leg_id).expect("the leg");
    let x = leg.dialogs.confirmed().and_then(sent_exchange);
    x.map(|x| x.earlier_acks.iter().map(|a| a.invite_cseq).collect()).unwrap_or_default()
}

#[test]
fn a_dialog_keeps_the_acks_of_the_four_invites_before_its_last() {
    let mut call = call();
    for cseq in 2..=7 {
        acked_round(&mut call, cseq);
    }
    assert_eq!(kept(&call, "b-1"), vec![6, 5, 4, 3], "newest first, the fifth back dropped");
}

/// An INVITE relay re-opened on top of a round the record never held keeps
/// the earlier ACKs it carried behind that round's, newest first, each CSeq
/// once.
#[test]
fn a_reopened_relay_keeps_its_own_earlier_acks_behind_the_round_under_it() {
    let mut call = call();
    acked_round(&mut call, 6);
    let carried = |cseq: i64| earlier(cseq, &format!("z9hG4bKcarried-{cseq}"));
    let relay = RequestRecord {
        invite: Some(InviteExchange {
            earlier_acks: vec![carried(6), carried(5), carried(4)],
            ..InviteExchange::default()
        }),
        ..RequestRecord::relayed("INVITE", 7, 3)
    };
    open_sent_invite(&mut call, "b-1", &b1(), relay);
    assert_eq!(kept(&call, "b-1"), vec![6, 5, 4], "the round's ACK first, the relay's behind");
    let d = call.b_legs[0].dialogs.confirmed().expect("b-1's dialog");
    let newest = sent_exchange(d).and_then(|x| x.earlier_acks.first()).expect("an earlier ACK");
    assert_eq!(newest.ack_branch, "z9hG4bKack-6", "of the CSeq both hold, the round's own ACK");
}

/// Six dialogs each keep four earlier ACKs, three past their newest: eighteen
/// older ones in the call when the next INVITE on b-1 leaves. The two
/// furthest back in their dialog go, the fourth of the first two dialogs in
/// record order, and every dialog keeps its newest.
#[test]
fn past_sixteen_older_acks_in_the_call_those_furthest_back_go_first() {
    let mut call = call();
    let template = call.b_legs[0].clone();
    call.b_legs.extend((2..=6).map(|n| Leg { leg_id: format!("b-{n}"), ..template.clone() }));
    for leg in &mut call.b_legs {
        let d = leg.dialogs.confirmed_mut().expect("its dialog");
        let exchange = InviteExchange {
            ack_branch: Some("z9hG4bKack-10".into()),
            emitted_ack: Some(ack(10)),
            earlier_acks: (6..=9).rev().map(|cseq| earlier(cseq, "z9hG4bKack")).collect(),
            ..InviteExchange::default()
        };
        d.sent_invite = Some(RequestRecord {
            origin: RequestOrigin::Own,
            invite: Some(exchange),
            ..RequestRecord::relayed("INVITE", 10, 0)
        });
    }

    let record =
        RequestRecord { origin: RequestOrigin::Own, ..RequestRecord::relayed("INVITE", 11, 0) };
    open_sent_invite(&mut call, "b-1", &b1(), record);

    assert_eq!(kept(&call, "b-1"), vec![10, 9, 8], "b-1 drops its fourth");
    assert_eq!(kept(&call, "b-2"), vec![9, 8, 7], "b-2 drops its fourth");
    for n in 3..=6 {
        assert_eq!(kept(&call, &format!("b-{n}")), vec![9, 8, 7, 6], "b-{n} keeps its four");
    }
}
