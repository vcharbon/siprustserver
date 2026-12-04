//! INVITE finals of the south home that no call here holds any more (RFC
//! 6026 §7.2, RFC 3261 §13.2.2.4), on a node whose Vias carry the cluster's
//! signed extension (ADR-0055 §12). A final whose Via names a home of this
//! node is its own transaction's to absorb: it draws nothing more from the
//! router. One whose Via names another owner's address, its extension
//! verifying, is ACKed and its dialog BYEd from the home it arrived on, the
//! ACK's answer to its offer stating that home's address. And a BYE that
//! beats the caller's ACK leaves the dialled party's ACK behind it, from his
//! home, answering his offer.

use std::time::Duration;

use b2bua_harness::cluster_key;
use scenario_harness::{Agent, Dialog, Harness};
use sip_message::generators::{generate_response, GenerateResponseOpts, InDialogMethod};
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipRequest};

use super::repeats::{bobs_2xx, requests, PAST_TIMER_M};
use super::wrong_home::routes;
use super::{connections, ip_of, via_at, TwoHomes, HOME_SOUTH, SOUTH};

const BOB_OFFER: &str = "v=0\r\no=bob 1 1 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\nm=audio 20001 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
const ALICE_ANSWER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";

/// The address of another owner of the cluster on the south network: the
/// node that sent the dial a final names when its Via states it.
const OTHER_OWNER: &str = "198.51.100.20:5060";

/// A node of two homes whose Vias carry the cluster's signed extension, its
/// keepalive out of the way.
async fn signing(name: &str) -> TwoHomes {
    TwoHomes::start_with(name, routes, |sut| {
        sut.tune(|c| {
            c.cluster_key = Some(cluster_key());
            c.keepalive_interval_sec = 3_600;
        })
    })
    .await
}

/// alice calls bob across the homes with no offer, bob's 2xx making it and
/// alice's ACK answering it: her dialog, hers to end.
async fn answered_offerless(run: &TwoHomes) -> Dialog {
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    assert!(uas.request().sdp().is_none(), "a delayed offer: the INVITE carries none");
    uas.respond(200, "OK").with_sdp(BOB_OFFER).await;
    call.expect(200).await;
    let dialog = call.ack_with(Some(ALICE_ANSWER)).await;
    bob.receive("ACK").await;
    dialog
}

/// alice hangs up and the node reaps the call.
async fn released(run: &TwoHomes, dialog: &mut Dialog) {
    let mut bye = dialog.bye().await;
    run.bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    b2bua_harness::settle_until(|| run.sut.is_reaped()).await;
}

/// Nothing more reaches bob within one T1 ladder's worth of time.
async fn bob_hears_nothing_more(h: &Harness, run: &TwoHomes) {
    for _ in 0..10 {
        h.advance(Duration::from_millis(100)).await;
    }
    assert!(run.bob.take_queued().await.is_none(), "nothing more reaches bob");
}

/// bob repeats his 2xx to the south home after the call was released: its
/// Via names the south home, a home of this node, so the ACK the call relayed
/// answers it and the router sends nothing of its own, no BYE.
#[tokio::test(start_paused = true)]
async fn a_2xx_naming_the_south_home_after_release_draws_no_bye() {
    let run = signing("two-homes-2xx-after-release").await;
    let mut dialog = answered_offerless(&run).await;
    released(&run, &mut dialog).await;
    let copy = bobs_2xx(&run);
    run.bob.try_send_datagram(&copy, run.sut.home_addr(SOUTH)).await.expect("bob's copy leaves");
    run.h.advance(Duration::from_millis(500)).await;
    assert_eq!(requests(&run.bob).await, vec!["ACK"], "the call's own ACK alone");
    bob_hears_nothing_more(&run.h, &run).await;
    run.finish().await;
}

/// bob repeats his 2xx to the south home once the call is gone and its
/// INVITE's transaction left: its Via names the south home, a home of this
/// node, whose own dial no unheld answer is owed for, so nothing reaches bob.
#[tokio::test(start_paused = true)]
async fn a_2xx_naming_the_south_home_past_its_transaction_draws_nothing() {
    let run = signing("two-homes-2xx-past-its-transaction").await;
    let mut dialog = answered_offerless(&run).await;
    released(&run, &mut dialog).await;
    run.h.advance(PAST_TIMER_M).await;
    let copy = bobs_2xx(&run);
    run.bob.try_send_datagram(&copy, run.sut.home_addr(SOUTH)).await.expect("bob's copy leaves");
    bob_hears_nothing_more(&run.h, &run).await;
    run.finish().await;
}

/// A 2xx of bob's network to a dial another owner of the cluster sent on
/// this call's dialled leg, reaching the south home once the call is gone
/// and its INVITE's transaction left: its Via names that owner, its
/// extension verifies, so it is ACKed and its dialog BYEd from the south
/// home, the ACK answering its offer rejecting every stream.
#[tokio::test(start_paused = true)]
async fn another_owners_2xx_on_the_south_home_is_acked_and_byed_from_it() {
    let run = signing("two-homes-unheld-2xx").await;
    let mut dialog = answered_offerless(&run).await;
    released(&run, &mut dialog).await;
    run.h.advance(PAST_TIMER_M).await;
    let south = run.sut.home_addr(SOUTH);
    run.bob.try_send_datagram(&other_owners_2xx(&run), south).await.expect("the 2xx leaves");
    run.h.advance(Duration::from_millis(400)).await;

    let heard = queued_requests(&run.bob).await;
    let methods: Vec<&str> = heard.iter().map(|r| r.method().as_str()).collect();
    assert_eq!(methods, ["ACK", "BYE"], "the 2xx is ACKed and its dialog BYEd");
    let (ack, bye) = (&heard[0], &heard[1]);
    assert_eq!(ack.to().tag(), Some(OTHER_FORK), "the ACK names the other owner's dialog");
    assert_eq!(via_at(ack.top_via()), HOME_SOUTH, "the unheld ACK's Via");
    let body = String::from_utf8_lossy(ack.body()).into_owned();
    assert!(body.contains("m=audio 0 "), "the ACK rejects the offer's stream: {body}");
    assert_eq!(connections(ack.body()), vec![ip_of(HOME_SOUTH)], "the answer's c=: {body}");
    assert_eq!(via_at(bye.top_via()), HOME_SOUTH, "the unheld BYE's Via");
    let ok = generate_response(bye, 200, "OK", &GenerateResponseOpts::default()).expect("a 200");
    run.bob.try_send_datagram(ok.image(), south).await.expect("bob's 200 leaves");
    run.finish().await;
}

/// The To-tag of the dialog another owner's dial opened with bob's network.
const OTHER_FORK: &str = "other-owner-fork";

/// bob's 2xx to the dialled leg's INVITE, as a 2xx of that leg's dial by
/// another owner: its Via naming that owner, its To-tag a dialog of its own.
fn other_owners_2xx(run: &TwoHomes) -> Vec<u8> {
    let copy = String::from_utf8(bobs_2xx(run)).expect("bob's 2xx is text");
    let Ok(SipMessage::Response(resp)) = CustomParser::built().parse(copy.as_bytes()) else {
        panic!("bob's 2xx reads");
    };
    let tag = resp.to().tag().expect("bob's 2xx is tagged").to_string();
    let other = copy
        .replacen(&format!("SIP/2.0/UDP {HOME_SOUTH}"), &format!("SIP/2.0/UDP {OTHER_OWNER}"), 1)
        .replacen(&format!("tag={tag}"), &format!("tag={OTHER_FORK}"), 1);
    assert!(other.contains(OTHER_OWNER) && other.contains(OTHER_FORK), "the copy is rewritten");
    other.into_bytes()
}

/// Every request queued at `agent`, each once whatever its retransmissions;
/// a response queued there fails the test.
async fn queued_requests(agent: &Agent) -> Vec<SipRequest> {
    let mut heard: Vec<SipRequest> = Vec::new();
    while let Some(message) = agent.take_queued().await {
        match message {
            SipMessage::Request(req) => {
                if !heard.iter().any(|r| r.top_via().branch() == req.top_via().branch()) {
                    heard.push(req);
                }
            }
            SipMessage::Response(resp) => panic!("{} got a {}", agent.name(), resp.status()),
        }
    }
    heard
}

/// alice hangs up on bob's offering 2xx before she ACKs it (her declared
/// fault): the stack ACKs it ahead of the BYE it relays, from the south home,
/// its answer rejecting every stream stating that home's address.
#[tokio::test(start_paused = true)]
async fn a_bye_ahead_of_the_callers_ack_leaves_the_dialled_ack_on_its_home() {
    let run = TwoHomes::start("two-homes-bye-before-ack", routes).await;
    run.h.allow_violation(
        "no-ack-to-dialog-creating-2xx",
        "alice hangs up on the 200 without ACKing it: the peer fault under test",
    );
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(BOB_OFFER).await;
    call.expect(200).await;
    let mut bye = call.send_request(InDialogMethod::Bye).send().await;
    let ack = bob.receive("ACK").await;
    let ack = ack.request();
    assert_eq!(via_at(ack.top_via()), HOME_SOUTH, "the stack's ACK's Via");
    let body = String::from_utf8_lossy(ack.body()).into_owned();
    assert!(body.contains("m=audio 0 "), "the ACK rejects the offer's stream: {body}");
    assert_eq!(connections(ack.body()), vec![ip_of(HOME_SOUTH)], "the answer's c=: {body}");
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
}
