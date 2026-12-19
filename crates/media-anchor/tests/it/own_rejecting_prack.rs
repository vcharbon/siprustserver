//! The PRACK the B2BUA sends on its own on an anchored call (RFC 3262 §5)
//! answers the called party's offer rejecting every stream (RFC 3264 §6):
//! the answer states the relay's address on the called party's side, as
//! every description toward a party of an anchored call does, every port 0,
//! and asks nothing of the relay, which keeps the session as the offer left
//! it. Each call is full, terminated and reaped, the RFC audit on.

use std::net::SocketAddr;

use b2bua::anchor::{AnchorCommand, AnchorSideId, Direction};
use media_relay::RelayStatus;
use media_relay_core::SessionReport;
use scenario_harness::WaiverScope;

use crate::scene::{Anchored, ANSWER, BOB_MEDIA, OFFER};

/// The rule a reliable provisional to an INVITE that did not ask for one
/// breaks (RFC 3262 §3).
const UNASKED_RELIABLE: &str = "reliable-needs-client-opt-in";
/// The rule a UAS breaks that answers an INVITE 2xx while a reliable
/// provisional carrying an offer is not PRACKed (RFC 3262 §3).
const EARLY_2XX: &str = "delay-2xx-on-unacked-reliable-1xx-with-sdp";
/// The rule a UAC breaks that never PRACKs a reliable provisional.
const UNACKED_RELIABLE: &str = "unacked-reliable-provisional";

/// The B2BUA's own PRACK answer to bob's offer ([`ANSWER`]): its one stream
/// rejected, its connection at the relay's address, its origin the
/// B2BUA's own.
const REJECTING: &str = "v=0\r\no=b2bua 1 1 IN IP4 127.0.0.1\r\ns=-\r\n\
                         c=IN IP4 203.0.113.1\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\na=inactive\r\n";

/// What the relay holds and was asked at one moment of the call.
#[derive(Debug, PartialEq)]
struct RelayState {
    commands: Vec<AnchorCommand>,
    allocated: usize,
    session: Option<SessionReport>,
    status: RelayStatus,
}

async fn relay_state(anchored: &Anchored) -> RelayState {
    RelayState {
        commands: anchored.commands(),
        allocated: anchored.sessions_allocated(),
        session: anchored.relay.query(anchored.session()).await.unwrap(),
        status: anchored.relay.status().await.unwrap(),
    }
}

/// alice's offerless INVITE without 100rel; bob offers in a reliable 183
/// nobody asked for (his own deviation, waived on him), which the B2BUA
/// PRACKs itself in the turn that relays the 183, its answer rejecting
/// bob's stream. What the relay is asked in that turn is bob's offer alone.
#[tokio::test(start_paused = true)]
async fn the_stacks_own_rejecting_prack_on_an_early_dialog_asks_nothing_of_the_relay() {
    let anchored = Anchored::new("own-rejecting-prack-early", 8).await;
    let s = &anchored.scene;
    let why = "bob sends a reliable provisional the INVITE did not ask for";
    s.h.waive(WaiverScope::rule(UNASKED_RELIABLE, why).on_party("bob"));
    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let before = anchored.commands();
    uas.respond(183, "Session Progress").with_sdp(ANSWER).reliable(1).await;
    call.expect(183).await;
    let mut prack = s.bob.receive("PRACK").await;
    assert_eq!(String::from_utf8_lossy(prack.request().body()), REJECTING);
    let asked = anchored.commands().split_off(before.len());
    let bob_media: SocketAddr = BOB_MEDIA.parse().unwrap();
    assert!(
        matches!(asked.as_slice(), [AnchorCommand::Far(far)]
            if far.side == AnchorSideId::Callee
                && far.rtp == bob_media
                && far.direction == Direction::SendRecv),
        "the 183's turn asks the relay bob's offer alone: {asked:?}"
    );
    prack.respond(200, "OK").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut a = call.ack_with(Some(OFFER)).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut a).await;
    let bob = s.bob.addr();
    drop(anchored.finish_with_peer_finding(&[(UNASKED_RELIABLE, bob)]).await);
}

/// alice's offerless INVITE asks for 100rel; bob offers in a reliable 183
/// and answers 200 before her PRACK (his deviation, relayed); alice ACKs
/// bare and never PRACKs. The B2BUA's own PRACK leaves with her ACK, its
/// answer rejecting bob's stream, and the relay is asked nothing and holds
/// the session as it did before her ACK.
#[tokio::test(start_paused = true)]
async fn the_stacks_own_rejecting_prack_with_the_ack_leaves_the_relay_as_it_was() {
    let anchored = Anchored::new("own-rejecting-prack-confirmed", 8).await;
    let s = &anchored.scene;
    let bob_deviates = "bob answers 200 before his reliable offer is PRACKed";
    s.h.waive(WaiverScope::rule(EARLY_2XX, bob_deviates).on_party("bob"));
    let relayed = "the B2BUA relays bob's early 200 before alice PRACKed the 183 it showed her";
    s.h.waive(WaiverScope::rule(EARLY_2XX, relayed).on_party("b2bua"));
    let alice_deviates = "alice never PRACKs the reliable 183 shown to her before the 200";
    s.h.waive(WaiverScope::rule(UNACKED_RELIABLE, alice_deviates).on_party("alice"));
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_header("Supported", "100rel")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(ANSWER).reliable(1).await;
    call.expect(183).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let before = relay_state(&anchored).await;
    let mut a = call.ack().await;
    let mut prack = s.bob.receive("PRACK").await;
    assert_eq!(String::from_utf8_lossy(prack.request().body()), REJECTING);
    prack.respond(200, "OK").await;
    let ack = s.bob.receive("ACK").await;
    assert!(ack.request().body().is_empty(), "the PRACK answered bob's offer: a bare ACK");
    assert_eq!(relay_state(&anchored).await, before);
    s.hangup(&mut a).await;
    let (alice, bob, b2bua) = (s.alice.addr(), s.bob.addr(), s.b2bua.addr);
    let findings = [(EARLY_2XX, bob), (EARLY_2XX, b2bua), (UNACKED_RELIABLE, alice)];
    drop(anchored.finish_with_peer_finding(&findings).await);
}
