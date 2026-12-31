//! [`invite_carried_offer`] reads the INVITE it is asked about, and no other.

use call::{Call, Dialog, DialogState, HostPort, LegState, SentRequest};
use insn_counter::least_of_three;

use super::invite_carried_offer;
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::test_call::{invite, src};

/// An INVITE numbered `cseq` this stack sent, with a description or not.
fn sent(cseq: i64, offers: bool) -> SentRequest {
    let sdp = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nt=0 0\r\n";
    let body = if offers { sdp } else { "" };
    let image = format!(
        "INVITE sip:bob@192.0.2.20 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-{cseq}\r\n\
         Max-Forwards: 70\r\nFrom: <sip:a@192.0.2.1>;tag=as\r\nTo: <sip:bob@192.0.2.20>\r\n\
         Call-ID: c\r\nCSeq: {cseq} INVITE\r\nContact: <sip:a@192.0.2.1>\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    SentRequest {
        branch: format!("z9hG4bK-{cseq}"),
        image: image.into_bytes(),
        destination: HostPort { host: "192.0.2.20".into(), port: 5060 },
    }
}

/// A call whose leg `b-1`, dialled with an offer, holds `n` dialogs, the last
/// having sent an offerless re-INVITE numbered 2.
fn reinvited(n: usize) -> Call {
    let turn = &mut sip_ids::TurnIds::fixed(1);
    let mut call = build_initial_call(&invite("carried"), src(), &B2buaConfig::default(), turn, 0);
    let mut leg = call::testkit::dialled_leg("b-1", "as");
    call::testkit::stage_leg(&mut leg, LegState::Early);
    call::testkit::dial_with(&mut leg, sent(1, true));
    let on_dialog = leg.dialled_on_dialog();
    leg.dialogs = (1..=n)
        .map(|k| {
            let mut dialog = Dialog::new("as", format!("f{k}").as_str(), DialogState::Early, 1);
            dialog.sent_invite = match k == n {
                true => Some(call::testkit::own_invite(2, Some(sent(2, false)))),
                false => on_dialog.clone(),
            };
            dialog
        })
        .collect();
    call.b_legs = vec![leg];
    call
}

#[test]
fn the_invite_named_is_read_and_no_other() {
    let cost = |n: usize| {
        let call = reinvited(n);
        assert!(invite_carried_offer(&call, "b-1", 1), "the dialling INVITE's offer");
        assert!(invite_carried_offer(&call, "b-1", 3), "one no record holds");
        least_of_three(|| assert!(!invite_carried_offer(&call, "b-1", 2), "the re-INVITE"))
            .expect("a user-space instruction counter")
    };
    let (one, many) = (cost(1), cost(100));
    assert!(many <= 2 * one, "{one} instructions beside no other dialog, {many} beside 99");
}
