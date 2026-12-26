//! **RFC 3262 §4 with RFC 3261 §13.2.2.3 — a PRACK this stack owes leaves
//! ahead of its ACK of the failure that ends the INVITE.** The callee's
//! reliable provisional crosses this stack's CANCEL and his 487 follows it
//! while the provisional's turn is still sending: the PRACK rides the early
//! dialog before the ACK of the 487 shows that dialog ended.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua::turn_probe::{Hold, TurnMark, TurnProbe};
use b2bua::TurnProbes;
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::Harness;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

/// How long the provisional's turn is held at its send: past the 487's
/// arrival, short of every SIP timer.
const SLOW_SEND: Duration = Duration::from_millis(10);

/// Once armed, holds the next message a turn sends for [`SLOW_SEND`].
#[derive(Default)]
struct NextSendIsSlow(AtomicBool);

impl TurnProbe for NextSendIsSlow {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn send_step(&self, _node: &str, _call_ref: &str) -> Option<Hold> {
        let armed = self.0.swap(false, Ordering::SeqCst);
        armed.then(|| Box::pin(tokio::time::sleep(SLOW_SEND)) as Hold)
    }
}

/// The methods of the requests `from` sent `to`, in wire order.
fn requests_sent(h: &Harness, from: SocketAddr, to: SocketAddr) -> Vec<String> {
    h.wire_entries()
        .into_iter()
        .filter(|e| e.from == from && e.to == to && !e.raw.starts_with(b"SIP/2.0"))
        .map(|e| String::from_utf8_lossy(&e.raw).split(' ').next().unwrap_or_default().to_string())
        .collect()
}

/// The caller CANCELs; the callee's reliable 180 crosses this stack's CANCEL
/// and his 487 reaches this stack 2 ms behind it, while the PRACK of the 180
/// is about to be sent. The callee takes the PRACK, then the ACK of his 487.
#[tokio::test(start_paused = true)]
async fn a_prack_overtaken_by_the_487_leaves_ahead_of_its_ack() {
    let h = Harness::with_transit_delay("b2bua-prack-ahead-of-the-failures-ack", 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let at = h.next_addr().to_string();
    let slow = Arc::new(NextSendIsSlow::default());
    let b2bua = B2buaSut::route_all_to("127.0.0.1", bob.addr().port())
        .turn_probe(TurnProbes::new(slow.clone()))
        .start(&h, "b2bua", &at)
        .await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(100, "Trying").await;
    h.advance(Duration::from_millis(20)).await;
    let mut cxl = call.cancel().await;
    cxl.expect(200).await;
    call.expect(487).await;

    slow.0.store(true, Ordering::SeqCst);
    uas.respond(180, "Ringing").with_header("Require", "100rel").with_header("RSeq", "4711").await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    h.advance(Duration::from_millis(2)).await;
    assert!(!slow.0.load(Ordering::SeqCst), "the 180's turn is held at its send");
    uas.respond(487, "Request Terminated").await;
    h.advance(SLOW_SEND * 2).await;
    assert_eq!(
        requests_sent(&h, b2bua.addr, bob.addr()),
        ["INVITE", "CANCEL", "PRACK", "ACK"],
        "the PRACK of the 180 leaves ahead of the ACK of the 487"
    );
    bob.receive("PRACK").await.respond(200, "OK").await;
    bob.receive("ACK").await;

    h.advance(Duration::from_secs(1)).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _report = h.finish().await;
}
