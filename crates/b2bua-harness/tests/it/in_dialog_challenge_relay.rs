//! A far party's challenge to an in-dialog request, relayed to the requester.
//!
//! The relay withholds `WWW-Authenticate` and `Proxy-Authenticate`: the
//! challenge belongs to an authentication exchange this stack takes no part
//! in. A 401 MUST carry `WWW-Authenticate` and a 407 `Proxy-Authenticate`
//! (RFC 3261 §21.4.2, §21.4.8, §22.2, §22.3), so the relayed final that would
//! leave without its challenge leaves as 403 Forbidden (§21.4.4) instead.
//! The failed transaction is only reported: the call stays up (§14.1).

use std::time::Duration;

use b2bua_harness::B2buaScene;
use sip_message::generators::InDialogMethod;

/// Longer than a datagram's two hops through the scene (100 ms each), so an
/// ACK alice sends would reach bob within it if it were relayed.
const PAST_A_ROUND_TRIP: Duration = Duration::from_millis(250);

/// Bob challenges alice's UPDATE with a 401 and its `WWW-Authenticate`; alice
/// gets a 403 and the call survives to a normal teardown.
#[tokio::test(start_paused = true)]
async fn a_challenged_update_reaches_the_requester_as_403() {
    let s = B2buaScene::new("b2bua-update-401-relayed-as-403").await;
    let mut dialog = s.establish().await;

    let mut update = dialog.request(InDialogMethod::Update, None).await;
    s.bob
        .receive("UPDATE")
        .await
        .respond(401, "Unauthorized")
        .with_header("WWW-Authenticate", "Digest realm=\"bob\", nonce=\"n1\"")
        .await;

    let answer = update.expect(403).await;
    assert_eq!(answer.reason(), "Forbidden");
    assert_eq!(s.b2bua.active_calls(), 1, "a challenged UPDATE kept the call up");

    s.hangup(&mut dialog).await;
    let _report = s.finish().await;
}

/// Bob challenges alice's re-INVITE with a 407 and its `Proxy-Authenticate`;
/// alice gets a 403, each side's ACK of its non-2xx final stays on its hop,
/// and the call survives to a normal teardown.
#[tokio::test(start_paused = true)]
async fn a_challenged_reinvite_reaches_the_requester_as_403() {
    let s = B2buaScene::new("b2bua-reinvite-407-relayed-as-403").await;
    let mut dialog = s.establish().await;

    let mut reinvite = dialog.request(InDialogMethod::Invite, None).await;
    let mut bob_reinvite = s.bob.receive("INVITE").await;
    let reinvite_branch = bob_reinvite.request().top_via().branch().unwrap().to_string();
    bob_reinvite
        .respond(407, "Proxy Authentication Required")
        .with_header("Proxy-Authenticate", "Digest realm=\"bob\", nonce=\"n1\"")
        .await;

    let answer = reinvite.expect(403).await;
    assert_eq!(answer.reason(), "Forbidden");
    let hop_ack = s.bob.receive("ACK").await;
    assert_eq!(
        hop_ack.request().top_via().branch().unwrap(),
        reinvite_branch,
        "§17.1.1.3: the ACK of bob's 407 is the hop's own, on the re-INVITE's branch",
    );
    assert_eq!(s.b2bua.active_calls(), 1, "a challenged re-INVITE kept the call up");
    s.h.advance(PAST_A_ROUND_TRIP).await;
    assert_eq!(s.alice.drain_tu().await, 0, "nothing follows the 403 toward alice");
    assert_eq!(s.bob.drain_tu().await, 0, "alice's ACK of the 403 never reaches bob");

    s.hangup(&mut dialog).await;
    let _report = s.finish().await;
}
