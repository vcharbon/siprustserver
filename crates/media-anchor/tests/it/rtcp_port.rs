//! Where the relay is told a party receives RTCP: at its own `a=rtcp` port
//! (RFC 3605), else at the port above RTP; `a=rtcp-mux` (RFC 5761 §5.1.1)
//! moves it onto the RTP address only when both descriptions state it,
//! and alice's offer does not.

use std::net::SocketAddr;

use b2bua::anchor::AnchorSideId;

use crate::forked::Forked;
use crate::scene::{ALICE_MEDIA, HOP, OFFER, SIDE_A, SIDE_B};

/// Bob's description at 198.51.100.20:5004 (RFC 5737) with `lines` after
/// its media line.
fn answer_with(lines: &str) -> String {
    format!(
        "v=0\r\no=bob 2808844564 2808844564 IN IP4 198.51.100.20\r\ns=-\r\n\
         c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n{lines}"
    )
}

/// The RTCP address the relay was last told of the callee side.
fn callee_rtcp(forked: &Forked) -> Option<SocketAddr> {
    let told = forked.told_rtcp();
    told.into_iter().rev().find(|(side, _)| *side == AnchorSideId::Callee).and_then(|t| t.1)
}

#[tokio::test(start_paused = true)]
async fn a_partys_rtcp_attribute_on_another_port_is_its_rtcp_address() {
    let mut forked = Forked::ringing("anchored-rtcp-attribute").await;
    forked.says(183, "bob", 1, Some(&answer_with("a=rtcp:5010\r\n")), &[]).await;
    assert_eq!(callee_rtcp(&forked), Some("198.51.100.20:5010".parse().unwrap()));
    let mut dialog = forked.answers("bob", None).await;
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

/// An empty RTCP receiver report of `ssrc` (RFC 3550 §6.4.2).
fn receiver_report(ssrc: u32) -> Vec<u8> {
    let mut report = vec![0x80, 201, 0, 1];
    report.extend_from_slice(&ssrc.to_be_bytes());
    report
}

/// Alice offers `a=rtcp-mux` and bob answers it (RFC 5761 §5.1.1): each side
/// is told RTCP at its party's RTP address, and a receiver report each party
/// sends from its RTP port reaches the other there.
#[tokio::test(start_paused = true)]
async fn rtcp_mux_stated_by_both_parties_moves_rtcp_onto_rtp() {
    let offer = format!("{OFFER}a=rtcp-mux\r\n");
    let mut forked = Forked::ringing_offering("anchored-rtcp-mux-both", &offer).await;
    forked.says(183, "bob", 1, Some(&answer_with("a=rtcp-mux\r\n")), &[]).await;
    let bob_rtp: SocketAddr = "198.51.100.20:5004".parse().unwrap();
    let alice_rtp: SocketAddr = ALICE_MEDIA.parse().unwrap();
    assert_eq!(callee_rtcp(&forked), Some(bob_rtp));
    let told = forked.told_rtcp();
    let caller = told.into_iter().rev().find(|(side, _)| *side == AnchorSideId::Caller);
    assert_eq!(caller.and_then(|t| t.1), Some(alice_rtp));
    let h = &forked.anchored.scene.h;
    let (alice, _) = h.bind_media_peer("alice-rtcp-mux", ALICE_MEDIA).await;
    let (bob, _) = h.bind_media_peer("bob-rtcp-mux", "198.51.100.20:5004").await;
    alice.send_to(&receiver_report(0xa), forked.anchored.at(SIDE_A)).await.unwrap();
    bob.send_to(&receiver_report(0xb), forked.anchored.at(SIDE_B)).await.unwrap();
    h.advance(HOP * 2).await;
    let at_bob = bob.recv().await.expect("alice's report");
    assert_eq!(
        (at_bob.src, at_bob.raw.as_ref()),
        (forked.anchored.at(SIDE_B), &receiver_report(0xa)[..])
    );
    let at_alice = alice.recv().await.expect("bob's report");
    assert_eq!(
        (at_alice.src, at_alice.raw.as_ref()),
        (forked.anchored.at(SIDE_A), &receiver_report(0xb)[..])
    );
    let mut dialog = forked.answers("bob", None).await;
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn rtcp_mux_stated_by_one_party_only_leaves_rtcp_above_rtp() {
    let mut forked = Forked::ringing("anchored-rtcp-mux-one-side").await;
    forked.says(183, "bob", 1, Some(&answer_with("a=rtcp-mux\r\n")), &[]).await;
    assert_eq!(callee_rtcp(&forked), Some("198.51.100.20:5005".parse().unwrap()));
    let mut dialog = forked.answers("bob", None).await;
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}
