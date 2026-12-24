//! An initial INVITE a party of the south network sends the south home under
//! the Call-ID and From-tag of alice's INVITE, in the instant hers reaches the
//! north home: it waits behind her INVITE's turn, which makes her call
//! resident, and is then judged on its home as the gate judges it once the
//! call is resident: refused 500 as an identity in use from the south home,
//! bare, whether it states her CSeq or the next (RFC 3261 §8.2.2.2,
//! ADR-0080 §4).

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::stated_by_response;
use scenario_harness::{Harness, Party, WaiverScope};
use sip_message::{SipMessage, SipResponse};

use super::wrong_home::routes;
use super::{TwoHomes, ANOTHERS_IDENTITY, ANSWER_SDP, OFFER_SDP, SOUTH};

const CALL_ID: &str = "same-instant@192.0.2.1";
const TAG: &str = "same-instant-alice";

/// A rewrite point that writes on each message it is handed the leg of the
/// call it was handed it for.
fn naming_point(out: &b2bua::rewrite::Outbound<'_>) -> b2bua::rewrite::Rewrite {
    let line = format!("leg={}", out.leg.leg_id);
    b2bua::rewrite::Rewrite {
        edits: vec![b2bua::rewrite::Edit::set("X-Handed", vec![line])],
        notes: Vec::new(),
    }
}

/// A request `method` under alice's identity to `target`, from carol at
/// `from`, with CSeq `cseq` and Via branch `branch`, its To `to`.
fn under_alices_identity(
    (method, target): (&str, &str),
    from: SocketAddr,
    (cseq, branch): (u32, &str),
    to: &str,
) -> Vec<u8> {
    format!(
        "{method} {target} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {from};branch=z9hG4bK-{branch}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@192.0.2.1>;tag={TAG}\r\n\
         To: {to}\r\n\
         Call-ID: {CALL_ID}\r\n\
         CSeq: {cseq} {method}\r\n\
         Contact: <sip:carol@{from}>\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// alice calls bob through the north home and carol sends the south home an
/// INVITE under alice's identity, CSeq alice's plus `cseq_offset`, after
/// `between` of the clock: the finals carol takes, each ACKed, with what
/// each states in `X-Handed`. alice's call is answered and hung up.
async fn carols_finals(
    name: &str,
    cseq_offset: u32,
    between: Duration,
) -> Vec<(u16, Option<String>)> {
    let h = Harness::of_unnamed_peers(name, ANOTHERS_IDENTITY);
    let run =
        TwoHomes::start_on(h, routes, |sut| sut.tune(|c| c.outbound_rewrite = Some(naming_point)))
            .await;
    let why = "carol sends an INVITE under alice's identity: the deviation under test";
    for rule in ["mid-dialog-wire-destination", "mid-dialog-tags"] {
        run.h.waive(WaiverScope::rule(rule, why).on_party("carol").conditional());
    }
    let (alice, bob, carol) = (&run.alice, &run.bob, &run.carol);
    let south = run.sut.home_addr(SOUTH);
    let target = format!("sip:bob@{south}");
    let to = "<sip:bob@198.51.100.1>";
    let mut call = alice
        .invite(bob)
        .identity(CALL_ID, TAG)
        .with_sdp(OFFER_SDP)
        .through(run.sut.addr)
        .send()
        .await;
    run.h.advance(between).await;
    let cseq = Party::Caller.first_cseq() + cseq_offset;
    let invite = under_alices_identity(("INVITE", &target), carol.addr(), (cseq, name), to);
    carol.try_send_datagram(&invite, south).await.expect("carol's INVITE leaves");
    run.h.advance(Duration::from_millis(500)).await;
    let mut finals: Vec<SipResponse> = Vec::new();
    while let Some(message) = carol.take_queued().await {
        match message {
            SipMessage::Response(resp) if resp.status() >= 200 => finals.push(resp),
            SipMessage::Response(_) => {}
            SipMessage::Request(req) => panic!("carol got a {} request", req.method()),
        }
    }
    for answer in &finals {
        let to = stated_by_response(answer, "To").expect("the final's To");
        let seq = answer.cseq().seq();
        let ack = under_alices_identity(("ACK", &target), carol.addr(), (seq, name), &to);
        carol.try_send_datagram(&ack, south).await.expect("carol's ACK leaves");
    }
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    let got =
        finals.iter().map(|resp| (resp.status(), stated_by_response(resp, "X-Handed"))).collect();
    run.finish().await;
    got
}

/// carol's INVITE states the CSeq after alice's: refused bare, in the same
/// instant as hers and 5 ms after it alike.
#[tokio::test(start_paused = true)]
async fn a_new_request_on_the_identity_in_the_callers_instant_is_refused_bare() {
    for (name, between) in [("same-instant-next", 0), ("five-ms-next", 5)] {
        let finals = carols_finals(name, 1, Duration::from_millis(between)).await;
        assert_eq!(finals, vec![(500, None)], "{name}: refused bare as an identity in use");
    }
}

/// carol's INVITE states alice's CSeq: refused bare, in the same instant as
/// hers and 5 ms after it alike, never answered as a copy of hers.
#[tokio::test(start_paused = true)]
async fn a_copy_of_the_identity_in_the_callers_instant_is_refused_bare() {
    for (name, between) in [("same-instant-copy", 0), ("five-ms-copy", 5)] {
        let finals = carols_finals(name, 0, Duration::from_millis(between)).await;
        assert_eq!(finals, vec![(500, None)], "{name}: refused bare as an identity in use");
    }
}
