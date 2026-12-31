//! A secured callee that forks (RFC 3261 §12.1.2): every fork knows the keys
//! his INVITE offered, each states a key of its own, and the relay is told
//! the attached one's. One key of the relay's serves its side at a time, so
//! a fork of another suite than the first one told is not told, and its
//! answer ends the call.

use std::time::Duration;

use b2bua::anchor::AnchorSideId;
use scenario_harness::{ClientInvite, ServerTxn};

use crate::forked::{answer, FORK_A, FORK_B};
use crate::rekeyed::renewed;
use crate::scene::{HOP, OFFER};
use crate::secured::{key, keyed, line, secured_callee, securing, Secured, GCM_128, GCM_256};

const CALLEE: AnchorSideId = AnchorSideId::Callee;

/// Alice's INVITE ringing bob, who forks.
async fn ringing(secured: &Secured) -> (ClientInvite, ServerTxn) {
    let scene = &secured.anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let call = invite.through(scene.b2bua.addr).send().await;
    (call, scene.bob.receive("INVITE").await)
}

/// Fork `tag`'s 183 describing its stream at `at` under `line`.
async fn rings(
    secured: &Secured,
    (call, uas): (&mut ClientInvite, &mut ServerTxn),
    (tag, at): (&str, &str),
    line: String,
) {
    let described = securing(&answer(tag, at), &[line]);
    uas.respond(183, "Session Progress").with_to_tag(tag).with_sdp(&described).await;
    call.expect(183).await;
    secured.anchored.scene.h.advance(HOP).await;
}

/// Two forks under one suite, each told with its own key as it attaches; the
/// first answers and is told again.
#[tokio::test(start_paused = true)]
async fn a_fork_is_told_with_its_own_key() {
    let secured = Secured::new("secured-forks", secured_callee()).await;
    let scene = &secured.anchored.scene;
    let (mut call, mut uas) = ringing(&secured).await;
    let ours = secured.port.granted(CALLEE).remove(0);
    let [first, second] = [0x10, 0x60].map(|from| key(GCM_256, from));
    rings(&secured, (&mut call, &mut uas), ("fork-a", FORK_A), line(1, GCM_256, &first)).await;
    rings(&secured, (&mut call, &mut uas), ("fork-b", FORK_B), line(1, GCM_256, &second)).await;
    let told = [keyed(&first, &ours), keyed(&second, &ours)];
    assert_eq!(secured.port.told(CALLEE), told);

    let described = securing(&answer("fork-a", FORK_A), &[line(1, GCM_256, &first)]);
    uas.respond(200, "OK").with_to_tag("fork-a").with_sdp(&described).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(secured.port.told(CALLEE).last(), Some(&told[0]), "the fork that answered");
    assert_eq!(renewed(&secured), []);
    scene.hangup(&mut dialog).await;
    secured.finish().await;
}

/// A second fork takes another suite: the relay is told nothing of it. The
/// call goes on where the first fork answers, and ends where the second does.
#[tokio::test(start_paused = true)]
async fn a_fork_of_another_suite_is_not_told_and_its_answer_ends_the_call() {
    for other_answers in [false, true] {
        let name = format!("secured-fork-suite-{other_answers}");
        let secured = Secured::new(&name, secured_callee()).await;
        let scene = &secured.anchored.scene;
        let (mut call, mut uas) = ringing(&secured).await;
        let ours = secured.port.granted(CALLEE).remove(0);
        let first = key(GCM_256, 0x10);
        let lines = [line(1, GCM_256, &first), line(2, GCM_128, &key(GCM_128, 0x60))];
        let [ours_a, ours_b] = lines;
        rings(&secured, (&mut call, &mut uas), ("fork-a", FORK_A), ours_a.clone()).await;
        rings(&secured, (&mut call, &mut uas), ("fork-b", FORK_B), ours_b.clone()).await;
        let told = [keyed(&first, &ours)];
        assert_eq!(secured.port.told(CALLEE), told, "the first fork alone");

        let (tag, at, line) = match other_answers {
            true => ("fork-b", FORK_B, ours_b),
            false => ("fork-a", FORK_A, ours_a),
        };
        let described = securing(&answer(tag, at), &[line]);
        uas.respond(200, "OK").with_to_tag(tag).with_sdp(&described).await;
        if other_answers {
            scene.h.advance(Duration::from_millis(500)).await;
            uas.respond(200, "OK").with_to_tag(tag).with_sdp(&described).await;
            scene.bob.receive("ACK").await;
            scene.bob.receive("BYE").await.respond(200, "OK").await;
            call.expect(503).await;
        } else {
            call.expect(200).await;
            let mut dialog = call.ack().await;
            scene.bob.receive("ACK").await;
            scene.hangup(&mut dialog).await;
        }
        assert_eq!(secured.port.told(CALLEE), told);
        secured.finish().await;
    }
}
