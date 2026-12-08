//! A far party's challenge to an in-dialog request, relayed to the requester.
//!
//! The relay withholds `WWW-Authenticate` and `Proxy-Authenticate`: the
//! challenge belongs to an authentication exchange this stack takes no part
//! in. A 401 MUST carry `WWW-Authenticate` and a 407 `Proxy-Authenticate`
//! (RFC 3261 §21.4.2, §21.4.8, §22.2, §22.3), so the relayed final that would
//! leave without its challenge leaves as 403 Forbidden (§21.4.4) instead.
//! The failed transaction is only reported: the call stays up (§14.1).

use b2bua_harness::B2buaScene;
use sip_message::generators::InDialogMethod;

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
    s.bob
        .receive("INVITE")
        .await
        .respond(407, "Proxy Authentication Required")
        .with_header("Proxy-Authenticate", "Digest realm=\"bob\", nonce=\"n1\"")
        .await;

    let answer = reinvite.expect(403).await;
    assert_eq!(answer.reason(), "Forbidden");
    assert_eq!(s.b2bua.active_calls(), 1, "a challenged re-INVITE kept the call up");
    s.alice.drain().await;
    s.bob.drain().await;

    s.hangup(&mut dialog).await;
    let _report = s.finish().await;
}
