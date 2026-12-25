//! What names no call here waits behind the work of calls, and no peer takes more than
//! its share of that wait.

use super::*;

/// A lane of 16, whose share is 4.
async fn layer() -> (Layer, sip_txn::LaneEvents) {
    let lane = TransactionConfig { unattributed_lane: Some(16), ..config() };
    let mut layer = Layer::new(lane).await;
    let aside = layer.events.take_unattributed_lane().expect("the layer runs a lane");
    (layer, aside)
}

fn stray(method: &str, n: usize) -> Vec<u8> {
    let call = format!("{method}{n}");
    inbound_request(method, &format!("z9hG4bK-{call}"), &call, Some("ours"))
}

fn waiting(aside: &mut sip_txn::LaneEvents) -> usize {
    std::iter::from_fn(|| aside.try_recv().ok()).count()
}

/// One that opens more connections waits as if it had one.
#[tokio::test(start_paused = true)]
async fn a_peer_has_one_share_whatever_its_connections() {
    let (layer, mut aside) = layer().await;
    let mut flood = Vec::new();
    for port in 0..8 {
        let mut connection = layer.peer(&format!("192.0.2.7:{}", 49_152 + port)).await;
        for n in 0..8 {
            connection.write_all(&stray("BYE", port * 8 + n)).await.expect("writes");
        }
        flood.push(connection);
    }
    elapse_ms(50).await;
    let mut other = layer.peer("192.0.2.8:49152").await;
    other.write_all(&stray("BYE", 900)).await.expect("writes");
    elapse_ms(50).await;
    assert_eq!(waiting(&mut aside), 4 + 1);
    let refused = heard(&mut flood[7]).await;
    assert_eq!(refused.matches("SIP/2.0 503 ").count(), 8, "{refused}");
    flood[7].write_all(&stray("BYE", 901)).await.expect("writes");
    elapse_ms(50).await;
    assert_eq!(waiting(&mut aside), 1, "what was taken left its place");
}

/// The word of a CANCEL is never dropped, and takes the place of another request.
#[tokio::test(start_paused = true)]
async fn the_word_of_a_cancel_counts_in_the_share_of_its_peer() {
    let (layer, mut aside) = layer().await;
    let mut caller = layer.peer(PEER_BOX).await;
    for method in ["INVITE", "CANCEL"] {
        let request = inbound_request(method, "z9hG4bK-re", "re", Some("ours"));
        caller.write_all(&request).await.expect("writes");
    }
    for n in 0..8 {
        caller.write_all(&stray("BYE", n)).await.expect("writes");
    }
    elapse_ms(50).await;
    assert_eq!(waiting(&mut aside), 4, "an INVITE, its CANCEL and two BYEs");
}
