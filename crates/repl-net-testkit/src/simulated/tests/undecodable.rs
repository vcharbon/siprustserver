//! Bytes on the wire that are no frame: a fault of the codec, never the end
//! of the stream.

use super::*;

/// Bytes that open no frame.
const NO_FRAME: [u8; 1] = [0xc1];

/// The receiving end of a stream from `sender` on `net`, [`NO_FRAME`] on its
/// way to it.
fn receiving_no_frame(
    net: &SimulatedReplicationNetwork,
    sender: SocketAddr,
    receiver: SocketAddr,
) -> SimConnection {
    let inbound = spawn_wire(net.shared.clone(), sender, receiver);
    let outbound = spawn_wire(net.shared.clone(), receiver, sender);
    let sent = (tokio::time::Instant::now(), NO_FRAME.to_vec());
    inbound.staging_tx.send(sent).expect("the wire stands");
    SimConnection {
        local: receiver,
        peer: sender,
        shared: net.shared.clone(),
        out: outbound.staging_tx,
        out_dir: outbound.dir,
        out_view: outbound.view,
        inbound: tokio::sync::Mutex::new(inbound.inbound_rx),
        in_dir: inbound.dir,
        in_view: inbound.view,
    }
}

/// The receiving end panics with the codec's error and the stream's two
/// addresses.
#[tokio::test(start_paused = true)]
async fn undecodable_bytes_panic_the_receiver_naming_the_error_and_the_stream() {
    let net = SimulatedReplicationNetwork::with_delay(1);
    let (sender, receiver) = (addr(1017), addr(2017));
    let server = receiving_no_frame(&net, sender, receiver);
    let error = crate::decode_frame(&NO_FRAME).expect_err("0xc1 opens no frame").to_string();

    let ended = tokio::spawn(async move { server.recv().await }).await;
    let panicked = ended.expect_err("the receiver read undecodable bytes as a frame or an end");
    let said = *panicked.into_panic().downcast::<String>().expect("a formatted panic");
    for stated in [error, sender.to_string(), receiver.to_string()] {
        assert!(said.contains(&stated), "{stated:?} is not in {said:?}");
    }
}

/// A reader whose panic nobody joins still fails the check of the run's end.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "undecodable frames on the simulated replication wire")]
async fn undecodable_bytes_a_detached_reader_met_fail_the_fabrics_check() {
    let net = SimulatedReplicationNetwork::with_delay(1);
    net.assert_every_frame_decoded();
    let server = receiving_no_frame(&net, addr(1018), addr(2018));
    drop(tokio::spawn(async move { server.recv().await }));
    advance_settled(Duration::from_millis(5)).await;
    net.assert_every_frame_decoded();
}
