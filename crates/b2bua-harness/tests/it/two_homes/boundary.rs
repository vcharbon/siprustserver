//! What a party of one network can do with the identifiers of a leg living
//! on the other network's home: a request it sends stating them reaches the
//! node on its own network's home and acts on nothing of that leg. Each is
//! answered from the home it reached (RFC 3261 §9.2, §12.2.2).

use std::time::Duration;

use b2bua_harness::{stated, HomeRoutes};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::Agent;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipRequest};

use super::{TwoHomes, NORTH, SOUTH};

/// The initial INVITE `caller` sent the node, as it left `caller`.
fn sent_invite(run: &TwoHomes, caller: &Agent) -> SipRequest {
    let entries = run.h.snapshot_report().entries();
    let sent = entries
        .iter()
        .find(|e| e.from == caller.addr() && e.opens_with("INVITE"))
        .expect("the caller sent its INVITE");
    match CustomParser::built().parse(&sent.raw) {
        Ok(SipMessage::Request(invite)) => invite,
        other => panic!("the caller's INVITE reads as a request: {other:?}"),
    }
}

/// The CANCEL of `invite` (RFC 3261 §9.1): its Request-URI, top Via, From,
/// To, Call-ID and CSeq number, the method CANCEL.
fn cancel_of(invite: &SipRequest) -> Vec<u8> {
    let field = |name: &str| stated(invite, name).unwrap_or_else(|| panic!("the INVITE's {name}"));
    format!(
        "CANCEL {ruri} SIP/2.0\r\n\
         Via: {via}\r\n\
         Max-Forwards: 70\r\n\
         From: {from}\r\n\
         To: {to}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: {cseq} CANCEL\r\n\
         Content-Length: 0\r\n\r\n",
        ruri = invite.request_uri(),
        via = field("Via"),
        from = field("From"),
        to = field("To"),
        call_id = field("Call-ID"),
        cseq = invite.cseq().seq(),
    )
    .into_bytes()
}

/// The statuses of the responses queued at `agent`; a request queued there
/// fails the test.
async fn answers(agent: &Agent) -> Vec<u16> {
    let mut statuses = Vec::new();
    while let Some(message) = agent.take_queued().await {
        match message {
            SipMessage::Response(resp) => statuses.push(resp.status()),
            SipMessage::Request(req) => panic!("{} got a {} request", agent.name(), req.method()),
        }
    }
    statuses
}

/// carol, on the south network, sends the south home the CANCEL of alice's
/// ringing INVITE, which arrived on the north home. The transaction layer
/// matches no INVITE of the south home for it; the node re-offers it as
/// arrived on the south home, where nothing matches either, so it cancels
/// nothing and draws a 481 from the south home: bob is not CANCELled,
/// answers, and the call proceeds.
#[tokio::test(start_paused = true)]
async fn a_cancel_from_another_network_naming_the_callers_invite_cancels_nothing() {
    let run = TwoHomes::start("two-homes-cancel-from-another-network", |p| {
        HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH)
    })
    .await;
    let (alice, bob, carol) = (&run.alice, &run.bob, &run.carol);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;

    let cancel = cancel_of(&sent_invite(&run, alice));
    let south = run.sut.home_addr(SOUTH);
    carol.try_send_datagram(&cancel, south).await.expect("carol's CANCEL leaves");
    run.h.advance(Duration::from_millis(500)).await;
    assert_eq!(
        answers(carol).await,
        vec![481],
        "carol's CANCEL matches no INVITE of the south home"
    );
    assert!(bob.take_queued().await.is_none(), "no CANCEL reaches bob");

    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
}
