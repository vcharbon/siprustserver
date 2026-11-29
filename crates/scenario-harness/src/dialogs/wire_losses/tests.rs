//! The recording's loss facts as the dialog table asks them, read from a
//! recording of a simulated fabric that loses the first datagram the peer `S`
//! (192.0.2.1) sends the UA `U` (192.0.2.2): requests of the dialog `S`/`U`
//! and of others.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use layer_harness::{Recorder, RunContext};
use rfc_rules::loss::Explanation;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipRequest};
use sip_net::BindUdpOpts;
use sip_net_testkit::{with_all_contracts, Fate, ScopedAuditOptions, SimulatedSignalingNetwork};

use super::LossVantage;

const PEER: &str = "192.0.2.1:5060";
const UA: &str = "192.0.2.2:5060";

/// A request of the peer `S` to the UA `U`, From-tag `from`, To-tag `to`.
fn request(method: &str, cseq: u32, from: &str, to: &str) -> String {
    format!(
        "{method} sip:u@192.0.2.2 SIP/2.0\r\nVia: SIP/2.0/UDP {PEER};branch=z9hG4bK-{cseq}\r\n\
         From: <sip:s@host>;tag={from}\r\nTo: <sip:u@host>;tag={to}\r\nCall-ID: c1@host\r\n\
         CSeq: {cseq} {method}\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
    )
}

fn parsed(raw: &str) -> SipRequest {
    match CustomParser::new().parse(raw.as_bytes()).expect("a well-formed request") {
        SipMessage::Request(r) => r,
        SipMessage::Response(_) => unreachable!(),
    }
}

/// The UA's vantage after the peer sends `sent` in order, its first datagram
/// lost.
async fn vantage_after(sent: &[String]) -> LossVantage {
    let peer: SocketAddr = PEER.parse().unwrap();
    let first = AtomicBool::new(true);
    let fabric = SimulatedSignalingNetwork::new(1).with_send_fate(Arc::new(move |src, _, _| {
        if src == peer && first.swap(false, Ordering::SeqCst) {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    }));
    let wrapped = with_all_contracts(
        Arc::new(fabric),
        Recorder::fake(),
        RunContext::TestWithRecorder,
        ScopedAuditOptions::default(),
        true,
    );
    let net = wrapped.network.clone();
    let s = net.bind_udp(BindUdpOpts::new(peer, 64)).await.unwrap();
    let u = net.bind_udp(BindUdpOpts::new(UA.parse().unwrap(), 64)).await.unwrap();
    for raw in sent {
        s.send_to(raw.as_bytes(), u.local_addr()).await.unwrap();
        net.await_in_flight(Duration::from_secs(1)).await;
    }
    LossVantage::from_wire(wrapped.recording.channel(), UA.parse().unwrap())
}

/// The PRACK numbered 2, lost, then overtaken by the UPDATE numbered 3: its
/// retransmission's CSeq gone backwards is explained on its own dialog, by
/// its transaction's copy only; a request on another dialog is not.
#[tokio::test(start_paused = true)]
async fn a_cseq_gone_backwards_behind_a_lost_copy_is_explained_on_its_dialog() {
    let prack = request("PRACK", 2, "S", "U");
    let vantage = vantage_after(&[prack.clone(), request("UPDATE", 3, "S", "U")]).await;
    let peer = PEER.parse().unwrap();
    let backwards = vantage.cseq_backwards(&parsed(&prack), peer, None);
    assert_eq!(backwards, Explanation::Explained);
    let other = parsed(&request("PRACK", 2, "S", "U2"));
    assert_eq!(vantage.cseq_backwards(&other, peer, None), Explanation::NotExplained);
    let reused = prack.replace("branch=z9hG4bK-2", "branch=z9hG4bK-new");
    let reused = vantage.cseq_backwards(&parsed(&reused), peer, None);
    assert_eq!(reused, Explanation::NotExplained, "a new transaction reusing the number");
}

/// The INFO numbered 2, lost, skipped by the UPDATE numbered 3: the gap is
/// explained on the INFO's dialog only; a loss on another dialog of the same
/// Call-ID and ends explains no gap of this one.
#[tokio::test(start_paused = true)]
async fn a_gap_over_a_lost_request_is_explained_only_on_its_dialog() {
    let update = parsed(&request("UPDATE", 3, "S", "U"));
    let peer = PEER.parse().unwrap();
    let same = vantage_after(&[request("INFO", 2, "S", "U"), request("UPDATE", 3, "S", "U")]).await;
    assert_eq!(same.cseq_gap(&update, peer, 1), Explanation::Explained);
    let other =
        vantage_after(&[request("INFO", 2, "S", "U2"), request("UPDATE", 3, "S", "U")]).await;
    assert_eq!(other.cseq_gap(&update, peer, 1), Explanation::NotExplained);
}
