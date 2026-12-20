//! The PRACK this stack owes a callee of the south home (RFC 3262 §4): the
//! caller of the north home never PRACKs the reliable provisional relayed to
//! her and CANCELs, and the stack PRACKs his provisional itself before its
//! CANCEL, from the dialled leg's home, its answer to the provisional's offer
//! (RFC 3262 §5) stating that home's address.

use b2bua_harness::{stated, HomeRoutes};
use scenario_harness::WaiverScope;

use super::{connections, ip_of, via_at, TwoHomes, HOME_SOUTH, NORTH, SOUTH};

/// The callee's own `RSeq`.
const BOB_RSEQ: u32 = 4711;

/// The callee's offer, carried by his reliable provisional on a delayed-offer
/// INVITE.
const BOB_OFFER: &str = "v=0\r\no=bob 2 2 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

#[tokio::test(start_paused = true)]
async fn the_stacks_own_prack_leaves_from_the_dialled_legs_home_and_answers_on_it() {
    let run = TwoHomes::start("two-homes-own-prack", |p| {
        HomeRoutes::new(NORTH).route(NORTH, p.bob, SOUTH)
    })
    .await;
    let why = "alice CANCELs instead of PRACKing the provisional shown to her: the PRACK \
               this stack owes the callee in her place is the subject";
    run.h.waive(WaiverScope::rule("unacked-reliable-provisional", why).on_party("alice"));
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call =
        alice.invite(bob).with_header("Supported", "100rel").through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    assert!(uas.request().sdp().is_none(), "a delayed offer: the INVITE carries none");
    uas.respond(183, "Session Progress")
        .with_header("Require", "100rel")
        .with_header("RSeq", &BOB_RSEQ.to_string())
        .with_sdp(BOB_OFFER)
        .await;
    call.expect(183).await;

    let mut cxl = call.cancel().await;
    cxl.expect(200).await;
    call.expect(487).await;
    let mut prack = bob.receive("PRACK").await;
    let request = prack.request().clone();
    assert_eq!(via_at(request.top_via()), HOME_SOUTH, "the stack's PRACK's Via");
    let invite_cseq = uas.request().cseq().seq();
    assert_eq!(
        stated(&request, "RAck").as_deref(),
        Some(format!("{BOB_RSEQ} {invite_cseq} INVITE").as_str()),
        "the PRACK names the callee's provisional"
    );
    let body = String::from_utf8_lossy(request.body()).into_owned();
    assert!(body.lines().any(|l| l.starts_with("m=audio 0 ")), "every stream rejected: {body}");
    assert_eq!(connections(request.body()), vec![ip_of(HOME_SOUTH)], "the answer's c=: {body}");
    prack.respond(200, "OK").await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    bob.receive("ACK").await;
    run.finish().await;
}
