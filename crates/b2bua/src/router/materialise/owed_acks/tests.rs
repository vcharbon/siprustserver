use b2bua_sdk::event::CallEvent;
use call::LegState;
use sip_message::generators::{
    generate_out_of_dialog_request, GenerateOutOfDialogRequestOpts, OutOfDialogMethod,
};
use sip_message::header::{self, Uri, Via};
use sip_message::parser::custom::CustomParser;
use sip_message::{SipParser, SipStr};

use super::*;
use crate::config::B2buaConfig;

const ACK: &[u8] = b"ACK sip:bob@10.0.0.2:5070 SIP/2.0\r\nMax-Forwards: 70\r\n\r\n";

/// When the turn that composed [`ACK`] ran.
const ACKED_AT: i64 = 1_000;

fn uri(text: &str) -> Uri {
    Uri::parse(&SipStr::owned(text)).expect("readable URI")
}

/// A call whose callee leg `b-1` is confirmed: its dialling INVITE's 2xx
/// drew the ACK [`ACK`] at [`ACKED_AT`], sent to 10.0.0.2:5070.
fn acked_call() -> Call {
    let invite = generate_out_of_dialog_request(
        OutOfDialogMethod::Invite,
        &GenerateOutOfDialogRequestOpts {
            request_uri: Some(uri("sip:bob@10.0.0.9:5080")),
            call_id: "acid@alice".into(),
            from: Some(
                header::From::from_uri(uri("sip:alice@10.0.0.1"))
                    .with_tag(SipStr::from_static("atag")),
            ),
            to: Some(header::To::from_uri(uri("sip:bob@10.0.0.9"))),
            cseq: 1,
            via: Some(Via::udp("10.0.0.1", 5060).with_branch(SipStr::from_static("z9hG4bKa"))),
            contact: Some(header::Contact::from_uri(uri("sip:alice@10.0.0.1:5060"))),
            max_forwards: Some(70),
            body: Vec::new(),
            content_type: None,
            extra_headers: vec![],
        },
    )
    .expect("the caller's INVITE");
    let mut call = crate::initial_invite::build_initial_call(
        &invite,
        "10.0.0.1:5060".parse().expect("an address"),
        &B2buaConfig::default(),
        &mut sip_ids::TurnIds::fixed(1),
        0,
    );
    let mut leg = call::testkit::dialled_leg("b-1", "own");
    call::testkit::stage_leg(&mut leg, LegState::Confirmed);
    call::helpers::add_b_leg(&mut call, leg);
    let ack = call::RetainedEmission::on_trigger(
        ACK.to_vec(),
        ("10.0.0.2".to_string(), 5070),
        call::Repeated::request("ACK"),
    );
    call::helpers::retain_emitted_ack(&mut call, "b-1", ack, 1, ACKED_AT);
    call::helpers::retain_ack_branch(&mut call, "b-1", "z9hG4bKack-1", 1);
    call
}

/// A datagram sent, with where it goes and its leg.
type Sent<'a> = (&'a [u8], (&'a str, u16), Option<&'a str>);

/// The datagrams `owed` sends, each with where it goes and its leg.
fn sent(owed: &[OutboundSipEffect]) -> Vec<Sent<'_>> {
    owed.iter()
        .map(|e| match &e.body {
            OutboundBody::Datagram(d) => {
                (d.wire().0, (e.destination.0.as_str(), e.destination.1), e.leg_id.as_deref())
            }
            other => panic!("an owed ACK leaves as a repeat: {other:?}"),
        })
        .collect()
}

/// What a takeover with no trigger owes `call` at `now_ms`.
fn at_takeover(call: &Call, now_ms: i64) -> Vec<OutboundSipEffect> {
    owed_acks(call, Origin::Takeover, now_ms, &Trigger::default())
}

/// A 2xx to an INVITE numbered `cseq` on `b-1`'s dialog under To-tag `tag`.
fn copy_2xx(tag: &str, cseq: u32) -> Trigger {
    let raw = format!(
        "SIP/2.0 200 OK\r\n\
Via: SIP/2.0/UDP 127.0.0.2:5080;branch=z9hG4bKb1\r\n\
From: <sip:alice@127.0.0.2>;tag=own\r\n\
To: <sip:bob@10.0.0.2>;tag={tag}\r\n\
Call-ID: b-1-call-id\r\n\
CSeq: {cseq} INVITE\r\n\
Contact: <sip:bob@10.0.0.2:5070>\r\n\
Content-Length: 0\r\n\r\n"
    );
    let message = CustomParser::new().parse(raw.as_bytes()).expect("a 2xx");
    Trigger::of(&CallEvent::sip(message, "10.0.0.2:5070".parse().expect("an address")))
}

/// The ACK a confirmed dialog's 2xx drew leaves as it left, where it went,
/// on its leg, as a retained repeat.
#[test]
fn a_confirmed_dialogs_ack_is_owed_as_it_left() {
    let owed = at_takeover(&acked_call(), ACKED_AT);
    assert_eq!(sent(&owed), vec![(ACK, ("10.0.0.2", 5070), Some("b-1"))]);
    assert!(matches!(owed[0].mode, OutboundTxnMode::Raw));
}

/// The ACK is owed up to 64·T1 after the turn that composed it, never past.
#[test]
fn the_ack_is_owed_within_64_t1_of_its_turn_only() {
    let call = acked_call();
    assert_eq!(at_takeover(&call, ACKED_AT + 32_000).len(), 1);
    assert!(at_takeover(&call, ACKED_AT + 32_001).is_empty());
}

/// An ACK the record holds no date of, as one an earlier INVITE restored,
/// is owed nothing.
#[test]
fn an_undated_ack_is_not_owed() {
    let mut call = acked_call();
    for d in call.b_legs[0].dialogs.iter_mut() {
        if let Some(x) = call::helpers::sent_exchange_mut(d) {
            x.emitted_ack_at_ms = None;
        }
    }
    assert!(at_takeover(&call, ACKED_AT).is_empty());
}

/// An ACK with no ACK branch on record is no 2xx's ACK, and is not owed.
#[test]
fn an_ack_with_no_ack_branch_is_not_owed() {
    let mut call = acked_call();
    for d in call.b_legs[0].dialogs.iter_mut() {
        if let Some(x) = call::helpers::sent_exchange_mut(d) {
            x.ack_branch = None;
        }
    }
    assert!(at_takeover(&call, ACKED_AT).is_empty());
}

/// A dialog this side's BYE ends, or a late fork let go, still owes its ACK:
/// it leaves before that BYE's resend. One a CANCEL ends took no 2xx; one
/// whose BYE completed acknowledges nothing more.
#[test]
fn a_dialog_ending_on_a_bye_or_retired_owes_its_ack() {
    for (state, owed) in [
        (DialogState::Ending(EndingBy::Bye), 1),
        (DialogState::Retired, 1),
        (DialogState::Ending(EndingBy::Cancel), 0),
        (DialogState::Ended(call::DialogEnd::OurBye { final_status: Some(200) }), 0),
        (DialogState::Ended(call::DialogEnd::PeerBye), 0),
    ] {
        let mut call = acked_call();
        for d in call.b_legs[0].dialogs.iter_mut() {
            d.state = state.clone();
        }
        assert_eq!(at_takeover(&call, ACKED_AT).len(), owed, "{state:?}");
    }
}

/// A takeover drawn by a copy of the dialog's own 2xx sends that dialog no
/// ACK: the rules re-ACK the copy. A 2xx naming another dialog or another
/// INVITE does not stand for it.
#[test]
fn a_copy_of_the_dialogs_2xx_takes_its_ack() {
    let call = acked_call();
    let owed = |t: &Trigger| owed_acks(&call, Origin::Takeover, ACKED_AT, t).len();
    assert_eq!(owed(&copy_2xx("staged-peer", 1)), 0);
    assert_eq!(owed(&copy_2xx("other-peer", 1)), 1);
    assert_eq!(owed(&copy_2xx("staged-peer", 2)), 1);
}

/// A reclaim sends no owed ACK: its record may be behind what a takeover
/// copy sent.
#[test]
fn a_reclaim_owes_no_ack() {
    let call = acked_call();
    for origin in [Origin::Reclaim, Origin::Park] {
        assert!(owed_acks(&call, origin, ACKED_AT, &Trigger::default()).is_empty());
    }
}
