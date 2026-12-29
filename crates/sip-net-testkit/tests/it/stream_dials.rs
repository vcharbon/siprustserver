//! The connections a listener opens where a message says, over plain TCP.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sip_net::stream::{ByteStreams, CloseReason, DialLimits};
use sip_net::{
    BindStreamOpts, BindUdpOpts, Handed, Recipient, SignalingNetwork, StreamCounters, StreamLimits,
    UdpEndpoint,
};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::io::AsyncWriteExt;
use tokio::time::sleep;

const MESSAGE: &[u8] = b"OPTIONS sip:b@h SIP/2.0\r\nContent-Length: 0\r\n\r\n";
const ANSWER: &[u8] = b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n";

fn server() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 2], 5060))
}

fn at(last: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, last], port))
}

struct Bound {
    net: SimulatedSignalingNetwork,
    listener: Box<dyn UdpEndpoint>,
    unreached: Arc<Mutex<Vec<SocketAddr>>>,
}

impl Bound {
    async fn new(dials: DialLimits) -> Self {
        let net = SimulatedSignalingNetwork::new(10);
        let limits = StreamLimits { dials, ..StreamLimits::DEFAULT };
        let opts = BindStreamOpts::new(BindUdpOpts::new(server(), 512)).with_limits(limits);
        let listener = net.bind_stream(opts).await.expect("binds");
        let unreached = Arc::new(Mutex::new(Vec::new()));
        let told = unreached.clone();
        listener
            .install_unreached_tap(Arc::new(move |unsent| told.lock().unwrap().push(unsent.to)));
        Self { net, listener, unreached }
    }

    fn counts(&self) -> StreamCounters {
        self.listener.stream_counters().expect("a stream endpoint")
    }

    /// One that sent a request, and whose connection closed behind it.
    async fn gone(&self) -> Recipient {
        let mut one = self.net.streams().connect(at(1, 7_000), server()).await.expect("connects");
        one.write_all(MESSAGE).await.expect("writes");
        let packet = self.listener.recv().await.expect("arrives");
        drop(one);
        sleep(Duration::from_millis(100)).await;
        Recipient::Connection(packet.connection.expect("a connection"))
    }
}

/// A stranger that states another port in each request has few connections opened to
/// it, none of those kept for what this side asks.
#[tokio::test(start_paused = true)]
async fn answers_open_few_connections_and_leave_room_for_requests() {
    let dials = DialLimits { max: 40, max_per_address: 10, max_to_answer: 25 };
    let bound = Bound::new(dials).await;
    let stranger = bound.gone().await;
    let mut listening = Vec::new();
    for (last, port) in (1..=4).flat_map(|last| (0..50).map(move |n| (last, 20_000 + n))) {
        listening.push(bound.net.streams().listen(at(last, port)).await.expect("listens"));
        let _ = bound.listener.send_on(ANSWER, at(last, port), &stranger).await;
    }
    sleep(Duration::from_secs(5)).await;
    assert_eq!((bound.counts().open, bound.counts().dialled), (25, 25));
    assert_eq!(bound.unreached.lock().unwrap().len(), 200 - 25, "each of the others is told");

    let _trunk = bound.net.streams().listen(at(9, 5_060)).await.expect("listens");
    bound.listener.send_to(MESSAGE, at(9, 5_060)).await.expect("waits");
    sleep(Duration::from_secs(1)).await;
    assert_eq!(bound.counts().dialled, 26, "a request goes on");

    sleep(StreamLimits::DEFAULT.idle_within).await;
    assert_eq!(bound.counts().open, 0);
    let _ = bound.listener.send_on(ANSWER, at(1, 20_000), &stranger).await;
    sleep(Duration::from_secs(1)).await;
    assert_eq!(bound.counts().open, 1, "their places came back");
}

/// So do those another proxy could not send, over plain TCP.
#[tokio::test(start_paused = true)]
async fn answers_of_another_proxy_open_as_few_connections() {
    let dials = DialLimits { max: 40, max_per_address: 40, max_to_answer: 5 };
    for (message, opened) in [(ANSWER, 5), (MESSAGE, 20)] {
        let bound = Bound::new(dials).await;
        let mut listening = Vec::new();
        for port in 20_000..20_020 {
            let to = at(1, port);
            listening.push(bound.net.streams().listen(to).await.expect("listens"));
            let handed = Recipient::Handed(Handed { to: Some(to), peer: None, or_on: Vec::new() });
            let _ = bound.listener.send_on(message, to, &handed).await;
        }
        sleep(Duration::from_secs(5)).await;
        assert_eq!(bound.counts().dialled, opened);
    }
}

/// Places come back where nobody answers too.
#[tokio::test(start_paused = true)]
async fn a_connection_that_does_not_open_keeps_no_place() {
    let bound = Bound::new(DialLimits { max: 2, ..DialLimits::DEFAULT }).await;
    for port in 20_000..20_010 {
        let _ = bound.listener.send_to(MESSAGE, at(3, port)).await;
        sleep(Duration::from_secs(2)).await;
    }
    let _there = bound.net.streams().listen(at(3, 5_060)).await.expect("listens");
    bound.listener.send_to(MESSAGE, at(3, 5_060)).await.expect("waits");
    sleep(Duration::from_secs(1)).await;
    assert_eq!(bound.counts().open, 1);
}

/// A first message that began in time is read to its end, and no later.
#[tokio::test(start_paused = true)]
async fn a_first_message_on_its_way_has_its_time() {
    for (pause, is_read) in [(3, true), (6, false)] {
        let bound = Bound::new(DialLimits::DEFAULT).await;
        let mut one = bound.net.streams().connect(at(1, 7_000), server()).await.expect("connects");
        sleep(Duration::from_secs(31)).await;
        let (head, rest) = MESSAGE.split_at(20);
        one.write_all(head).await.expect("writes");
        sleep(Duration::from_secs(pause)).await;
        let _ = one.write_all(rest).await;
        sleep(Duration::from_secs(1)).await;
        assert_eq!(bound.listener.try_recv().is_some(), is_read, "{pause} s");
        if !is_read {
            let ended = [CloseReason::SlowMessage, CloseReason::Idle];
            assert_eq!(ended.map(|why| bound.counts().closed(why)).iter().sum::<u64>(), 1);
        }
    }
}
