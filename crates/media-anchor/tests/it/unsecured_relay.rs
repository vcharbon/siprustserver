//! A relay that secures no media: the keys two parties give each other in
//! their descriptions (RFC 4568) are theirs end to end, and cross the B2BUA
//! as they were written.

use crate::scene::{Anchored, ANSWER, OFFER};

/// The lines of `sdp` past the relay's rewriting: all but `c=` and `m=`.
fn untouched(sdp: &[u8]) -> Vec<String> {
    let sdp = String::from_utf8_lossy(sdp);
    let moved = |line: &&str| line.starts_with("c=") || line.starts_with("m=");
    sdp.lines().filter(|line| !moved(line)).map(str::to_string).collect()
}

/// The lines `author` states are given to the other party byte for byte, a
/// line the B2BUA of a relay that secures media would write among them.
fn crosses(author: &str, given: &[u8], from: &str) {
    assert_eq!(untouched(given), untouched(author.as_bytes()), "{from}'s description");
    let given = String::from_utf8_lossy(given);
    assert!(given.contains(" RTP/SAVP 0\r\n"), "{from}'s profile: {given}");
}

#[tokio::test(start_paused = true)]
async fn a_node_whose_relay_secures_nothing_leaves_crypto_lines_as_they_are() {
    let line =
        |tag: u32, params: &str| format!("a=crypto:{tag} AES_CM_128_HMAC_SHA1_80 {params}\r\n");
    let hers = line(1, "inline:QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB|2^20|1:4")
        + &line(2, "sealed:abababababababababababababababab.abababab")
        + "k=prompt\r\n";
    let his = line(1, "inline:QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC");
    let offer = OFFER.replace("RTP/AVP", "RTP/SAVP") + &hers;
    let answer = ANSWER.replace("RTP/AVP", "RTP/SAVP") + &his;

    let anchored = Anchored::new("anchored-unsecured-relay", 8).await;
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(&offer);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    crosses(&offer, uas.request().body(), "alice");
    uas.respond(200, "OK").with_sdp(&answer).await;
    crosses(&answer, call.expect(200).await.body(), "bob");
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}
