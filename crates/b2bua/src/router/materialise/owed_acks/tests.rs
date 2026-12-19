use call::{EndingBy, LegState};
use sip_message::generators::{
    generate_out_of_dialog_request, GenerateOutOfDialogRequestOpts, OutOfDialogMethod,
};
use sip_message::header::{self, Uri, Via};
use sip_message::SipStr;

use super::*;
use crate::config::B2buaConfig;

const ACK: &[u8] = b"ACK sip:bob@10.0.0.2:5070 SIP/2.0\r\nMax-Forwards: 70\r\n\r\n";

fn uri(text: &str) -> Uri {
    Uri::parse(&SipStr::owned(text)).expect("readable URI")
}

/// A call whose callee leg `b-1` is confirmed: its dialling INVITE's 2xx
/// drew the ACK [`ACK`], sent to 10.0.0.2:5070.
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
    call::helpers::retain_emitted_ack(&mut call, "b-1", ack, 1);
    call::helpers::retain_ack_branch(&mut call, "b-1", "z9hG4bKack-1", 1);
    call
}

/// The ACK a confirmed dialog's 2xx drew is owed as it left, where it went,
/// under its leg's Call-ID.
#[test]
fn a_confirmed_dialogs_ack_is_owed_as_it_left() {
    let owed = owed_acks(&acked_call());
    let sent: Vec<_> = owed.iter().map(|a| (a.call_id.as_str(), &a.datagram[..], a.dest)).collect();
    let dest: SocketAddr = "10.0.0.2:5070".parse().expect("an address");
    assert_eq!(sent, vec![("b-1-call-id", ACK, dest)]);
}

/// A dialog a BYE is ending owes no ACK: the BYE may have left, and an ACK
/// after it acknowledges nothing.
#[test]
fn a_dialog_a_bye_ends_owes_no_ack() {
    let mut call = acked_call();
    for d in call.b_legs[0].dialogs.iter_mut() {
        d.state = DialogState::Ending(EndingBy::Bye);
    }
    assert!(owed_acks(&call).is_empty());
}
