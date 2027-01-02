//! The reader of the replies beside one slow poll of its runtime, on real
//! threads: it goes on taking datagrams on the free thread, so no opening
//! waits out the poll for its reply.

use shared_loop::testkit::on_one_of_two_threads;
use sip_net_testkit::{Flood, SimulatedSignalingNetwork};

use super::tests::RESTARTS;
use super::*;

/// The datagrams of the flood, several budgets of them, and how many wait at a
/// time.
const FLOOD: u64 = 1_024;
const DEPTH: usize = 64;
/// The reader waits for its first datagram.
const UNTIL_IT_WAITS: Duration = Duration::from_millis(20);

/// A slow poll begins as the reader is out of its budget, datagrams waiting on
/// the endpoint.
#[test]
fn the_reader_goes_on_while_its_thread_is_held() {
    let went_on = on_one_of_two_threads(|busy| async move {
        let net = SimulatedSignalingNetwork::new(1);
        let control: SocketAddr = "198.51.100.7:12000".parse().unwrap();
        let bind: SocketAddr = "198.51.100.1:41000".parse().unwrap();
        let settings = ControlSettings::new(control, bind, "node-a");
        let endpoint = net.bind_udp(BindUdpOpts::new(bind, DEPTH)).await.unwrap();
        let stray = frame::write("stray_1", b"de");
        let (endpoint, flood) = Flood::over(endpoint, &stray, control, FLOOD);
        let (_channel, reader) =
            Channel::over(endpoint, &settings, Arc::default(), &RESTARTS, "reader");
        tokio::time::sleep(UNTIL_IT_WAITS).await;
        flood.start(DEPTH);
        let went_on = busy.slow_poll(move || flood.taken() == FLOOD).await.expect("it ends");
        reader.abort();
        went_on
    });
    assert!(went_on, "the reader waited out the slow poll");
}
