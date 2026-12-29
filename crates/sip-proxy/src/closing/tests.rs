use sip_clock::testkit::advance_settled;
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::time::Instant;

use super::*;

const GRACE: Duration = Duration::from_millis(8_800);

#[test]
fn a_drain_holds_both_instants_or_is_refused() {
    let secs = Duration::from_secs;
    assert_eq!(Closing::DEFAULT.fits(GRACE), Ok(()));
    let at = |routes_gone_after, before_exit| Closing { routes_gone_after, before_exit };
    assert_eq!(at(secs(5), secs(1)).fits(secs(6)), Ok(()));
    for wrong in [at(secs(5), secs(4)), at(secs(9), secs(1)), at(secs(5), secs(0))] {
        wrong.fits(GRACE).expect_err("it closes past the drain, or as it ends");
    }
}

/// A peer that connects again to a proxy that drains is served until its exit, and closed
/// once more before it. The drain lasts as long as it would with no connection.
#[tokio::test(start_paused = true)]
async fn the_connections_close_once_the_routes_are_gone_and_before_the_exit() {
    let net = SimulatedSignalingNetwork::new(1);
    let bind = |last: u8| {
        let at = ([192, 0, 2, last], 5060).into();
        net.bind_stream(BindStreamOpts::new(BindUdpOpts::new(at, 64)))
    };
    let proxy: Arc<dyn UdpEndpoint> = bind(1).await.expect("binds").into();
    let peer = bind(9).await.expect("binds");
    let connects = || net.connect(peer.local_addr(), proxy.local_addr());
    let open = || proxy.stream_counters().expect("a stream").open;
    connects().await;

    let (from, listeners) = (Instant::now(), [proxy.clone()]);
    let drain = tokio::spawn(async move { Closing::DEFAULT.drain(&listeners, GRACE).await });
    advance_settled(Duration::from_millis(4_990)).await;
    assert_eq!(open(), 1, "its routes may lead there still");
    advance_settled(Duration::from_millis(100)).await;
    assert_eq!(open(), 0);
    connects().await;
    advance_settled(Duration::from_secs(2)).await;
    assert_eq!(open(), 1);
    advance_settled(Duration::from_secs(1)).await;
    assert_eq!(open(), 0);
    assert!(!drain.is_finished());
    drain.await.expect("ends");
    assert_eq!(from.elapsed(), GRACE);
}
