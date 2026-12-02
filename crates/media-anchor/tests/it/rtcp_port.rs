//! Where the relay is told a party receives RTCP: at its own `a=rtcp` port
//! (RFC 3605), else at the port above RTP; `a=rtcp-mux` (RFC 5761 §5.1.1)
//! moves it onto the RTP address only when both descriptions state it,
//! and alice's offer does not.

use std::net::SocketAddr;

use b2bua::anchor::AnchorSideId;

use crate::forked::Forked;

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

#[tokio::test(start_paused = true)]
async fn rtcp_mux_stated_by_one_party_only_leaves_rtcp_above_rtp() {
    let mut forked = Forked::ringing("anchored-rtcp-mux-one-side").await;
    forked.says(183, "bob", 1, Some(&answer_with("a=rtcp-mux\r\n")), &[]).await;
    assert_eq!(callee_rtcp(&forked), Some("198.51.100.20:5005".parse().unwrap()));
    let mut dialog = forked.answers("bob", None).await;
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}
