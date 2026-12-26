//! **A fork that wins a promoted call is the session the caller is moved
//! onto, wherever it described itself.** One fork's 183 answered the caller in
//! the promoted 200; another answers in a reliable 183, which no one is shown
//! during the promotion, then wins with a 200 that need not repeat it (RFC
//! 3262 §5, RFC 3261 §13.2.1). The resync re-INVITE offers her the winner's
//! description, as it does one the 200 carries:
//!
//! ```text
//!   alice                     stack                        bob
//!   ◀──────── 200(one) ────── ◀─ 183(one, reliable), fork one ─
//!                             ◀─ 183(two, reliable), fork two ─
//!                             ◀──────────────── 200, fork two ─
//!   ◀──── INVITE(two) ─────── ACK ─────────────────────────▶
//! ```
//!
//! It advertises what the winner's 200 states (RFC 3261 §20.5).

use b2bua::decision::test_adapter::route_to_with_18x;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::ServerTxn;
use sip_message::header::{HeaderName, MediaType};
use std::sync::Arc;

use crate::reliable_answer_in_the_2xx::sdp;

/// What the winning 200 states of its sender's methods.
const WINNERS_ALLOW: &str = "INVITE, ACK, BYE, CANCEL, OPTIONS, PRACK, UPDATE, INFO";

/// alice, offering `100rel`, and bob either side of a B2BUA that promotes.
async fn promoting(name: &str) -> B2buaScene {
    B2buaScene::with_b2bua(name, |bob_port| {
        let decision = ScriptedDecisionEngine::builder().fallback(move |_req| {
            let mask = RelayFirst18xStrategy::PromotePemTo200;
            NewCallResponse::Route(route_to_with_18x("127.0.0.1", bob_port, mask))
        });
        B2buaSut::builder(Arc::new(decision.build()))
    })
    .await
}

/// Fork `tag` answers `description` in a reliable 183 stating
/// `P-Early-Media`, which is PRACKed.
async fn fork_answers(s: &B2buaScene, uas: &mut ServerTxn, tag: &str, description: &str) {
    uas.respond(183, "Session Progress")
        .with_to_tag(tag)
        .reliable(1)
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(description)
        .await;
    s.bob.receive("PRACK").await.respond(200, "OK").await;
}

/// Fork one is promoted, fork two answers reliably and wins with a 200 whose
/// body is `last`, typed: alice is moved onto fork two's session.
async fn moved_onto_the_winning_fork(name: &str, last: Option<(&str, Vec<u8>)>) {
    let s = promoting(name).await;
    let invite = s.alice.invite(&s.bob).with_sdp(&sdp("alice", 1, 10000));
    let mut call = invite.with_header("Supported", "100rel").through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let (one, two) = (sdp("bob", 1, 20000), sdp("fork", 1, 30000));
    fork_answers(&s, &mut uas, "fork-one", &one).await;
    assert_eq!(call.expect(200).await.body(), one.as_bytes(), "the promoted answer");
    let mut dialog = call.ack().await;
    fork_answers(&s, &mut uas, "fork-two", &two).await;

    let won = uas.respond(200, "OK").with_to_tag("fork-two").with_header("Allow", WINNERS_ALLOW);
    match last {
        Some((content_type, body)) => won.with_body(content_type, body).await,
        None => won.await,
    }
    s.bob.receive("ACK").await;

    let resync = s.alice.try_receive_tolerating("INVITE", &[]).await;
    let mut resync = resync.expect("she is moved onto the winner's session");
    let offered = resync.request();
    let offer = String::from_utf8_lossy(offered.body()).into_owned();
    assert!(offer.contains("m=audio 30000 "), "the winner's description: {offer}");
    let typed = offered.header::<MediaType>().expect("a typed body").expect("a readable type");
    assert_eq!(typed.token().to_string(), "application/sdp", "the description alone");
    let allow = offered.raw(HeaderName::Allow).next().expect("the winner's Allow");
    assert!(allow.contains("INFO"), "the methods the winner's 200 states: {allow}");
    resync.respond(200, "OK").with_sdp(&sdp("alice", 2, 10000)).await;
    s.alice.receive("ACK").await;
    s.hangup(&mut dialog).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_bodiless_200_moves_her_onto_the_forks_reliable_answer() {
    moved_onto_the_winning_fork("promote-reliable-fork-bodiless", None).await;
}

/// The 200 carries a body that describes no session: the offer is the fork's
/// description, typed as one.
#[tokio::test(start_paused = true)]
async fn a_200_with_another_body_moves_her_onto_the_forks_reliable_answer() {
    let note = Some(("application/vnd.example.data", b"\x01\x00\xff".to_vec()));
    moved_onto_the_winning_fork("promote-reliable-fork-other-body", note).await;
}
