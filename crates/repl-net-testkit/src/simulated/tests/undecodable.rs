//! Bytes on the wire that are no frame: a fault of the codec, never the end
//! of the stream.

use super::*;

/// The receiving end panics with the codec's error and the stream's two
/// addresses.
#[tokio::test(start_paused = true)]
async fn undecodable_bytes_panic_the_receiver_naming_the_error_and_the_stream() {
    let net = SimulatedReplicationNetwork::with_delay(1);
    let (sender, receiver) = (addr(1017), addr(2017));
    let inbound = spawn_wire(net.shared.clone(), sender, receiver);
    let outbound = spawn_wire(net.shared.clone(), receiver, sender);
    let server = SimConnection {
        local: receiver,
        peer: sender,
        shared: net.shared.clone(),
        out: outbound.staging_tx,
        out_dir: outbound.dir,
        out_view: outbound.view,
        inbound: tokio::sync::Mutex::new(inbound.inbound_rx),
        in_dir: inbound.dir,
        in_view: inbound.view,
    };
    let bytes = vec![0xc1];
    let error = crate::decode_frame(&bytes).expect_err("0xc1 opens no frame").to_string();
    inbound.staging_tx.send((tokio::time::Instant::now(), bytes)).expect("the wire stands");

    let ended = tokio::spawn(async move { server.recv().await }).await;
    let panicked = ended.expect_err("the receiver read undecodable bytes as a frame or an end");
    let said = *panicked.into_panic().downcast::<String>().expect("a formatted panic");
    for stated in [error, sender.to_string(), receiver.to_string()] {
        assert!(said.contains(&stated), "{stated:?} is not in {said:?}");
    }
}
