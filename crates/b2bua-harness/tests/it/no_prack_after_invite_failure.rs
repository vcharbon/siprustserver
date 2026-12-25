//! **RFC 3261 §12.3, §13.2.2.3 — a non-2xx final to the dialog-creating
//! INVITE ends every early dialog it created, and no PRACK rides one after.**
//! The callee answers reliably, the caller withholds her PRACK, and the callee
//! rejects the INVITE: this stack sends no PRACK into the early dialog the
//! rejection ended, relays the rejection, and the call ends clean.

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Harness, WaiverScope};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// The callee's own `RSeq`, far from anything this stack mints.
const BOB_RSEQ: u32 = 4711;

/// The callee's reliable 183 carries the answer; the caller never PRACKs it,
/// and 50 ms later (past the instant the 183 arrived, inside its first T1
/// rung) the callee rejects the INVITE 486. The callee sees the ACK of his
/// 486 and nothing else; the caller sees the 486.
#[tokio::test(start_paused = true)]
async fn a_rejection_over_an_unpracked_reliable_183_draws_no_prack() {
    let h = Harness::with_transit_delay("b2bua-no-prack-after-invite-failure", 0);
    h.waive(
        WaiverScope::rule(
            "unacked-reliable-provisional",
            "alice never PRACKs the reliable 183 shown to her before the 486: her silence is \
             what leaves the callee's provisional unacknowledged at his final",
        )
        .on_party("alice"),
    );
    let alice = h.agent("alice", "127.0.0.1:5491").await;
    let bob = h.agent("bob", "127.0.0.1:5492").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5492).start(&h, "b2bua", "127.0.0.1:5493").await;
    let bob_addr: SocketAddr = "127.0.0.1:5492".parse().unwrap();

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("Require", "100rel")
        .with_header("RSeq", &BOB_RSEQ.to_string())
        .with_sdp(ANSWER)
        .await;
    call.expect(183).await;
    h.advance(Duration::from_millis(50)).await;

    uas.respond(486, "Busy Here").await;
    bob.receive("ACK").await;
    call.expect(486).await;
    h.advance(Duration::from_secs(1)).await;
    assert_eq!(bob.drain_tu().await, 0, "nothing reaches the callee after the ACK of his 486");

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let report = h.finish().await;
    let pracks = report
        .entries()
        .iter()
        .filter(|e| e.from == b2bua.addr && e.to == bob_addr && e.raw.starts_with(b"PRACK "))
        .count();
    assert_eq!(pracks, 0, "no PRACK toward the callee over the whole call");
}
