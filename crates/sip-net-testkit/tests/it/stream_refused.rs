//! What a pre-ingress hook answers or drops takes no place in the queue: a connection that
//! draws nothing else is read at a bounded rate all the same, and loses nothing.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sip_net::stream::{ByteStream, ByteStreams, Rate};
use sip_net::types::PreIngressAction;
use sip_net::{
    Arrival, BindStreamOpts, BindUdpOpts, PreIngressHook, QueueLoad, SignalingNetwork,
    StreamLimits, UdpEndpoint,
};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};

const LISTENER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2)), 5060);
const BUSY: &[u8] = b"SIP/2.0 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";

fn message(method: &str) -> String {
    format!("{method} sip:b@192.0.2.2 SIP/2.0\r\nContent-Length: 0\r\n\r\n")
}

/// A listener that answers each OPTIONS and drops each INFO, and the last byte of the
/// address of whom each message came from, in the order it was judged.
struct Refusing {
    net: SimulatedSignalingNetwork,
    listener: Box<dyn UdpEndpoint>,
    judged: Arc<Mutex<Vec<u8>>>,
}

impl Refusing {
    async fn at(refused: Rate) -> Self {
        let net = SimulatedSignalingNetwork::new(10);
        let judged = Arc::new(Mutex::new(Vec::new()));
        let notes = judged.clone();
        let hook: PreIngressHook =
            Arc::new(move |arrival: &mut Arrival, src: SocketAddr, _: QueueLoad| {
                if let SocketAddr::V4(from) = src {
                    notes.lock().expect("notes").push(from.ip().octets()[3]);
                }
                match arrival.raw().first() {
                    Some(b'O') => PreIngressAction::Reply { datagram: BUSY.to_vec(), to: src },
                    Some(b'I') => PreIngressAction::Drop,
                    _ => PreIngressAction::Accept,
                }
            });
        let bind = BindUdpOpts::new(LISTENER, 64).with_pre_ingress(hook);
        let limits = StreamLimits { refused, ..StreamLimits::DEFAULT };
        let opts = BindStreamOpts::new(bind).with_limits(limits);
        let listener = net.bind_stream(opts).await.expect("binds");
        Self { net, listener, judged }
    }

    async fn peer(&self, last: u8) -> ByteStream {
        let from = SocketAddr::from(([198, 51, 100, last], 5060));
        self.net.streams().connect(from, LISTENER).await.expect("connects")
    }

    fn judged(&self) -> usize {
        self.judged.lock().expect("notes").len()
    }
}

#[tokio::test(start_paused = true)]
async fn a_flood_of_what_is_refused_is_read_at_a_bounded_rate() {
    for method in ["OPTIONS", "INFO"] {
        let refusing = Refusing::at(Rate { per_second: 10, burst: 5 }).await;
        let mut flood = refusing.peer(1).await;
        let sent = message(method).repeat(45) + &message("BYE");
        flood.write_all(sent.as_bytes()).await.expect("writes");
        sleep(Duration::from_millis(1_050)).await;
        let judged = refusing.judged();
        assert!((14..=17).contains(&judged), "{method}: {judged} in a second");

        let mut other = refusing.peer(2).await;
        other.write_all(message("BYE").as_bytes()).await.expect("writes");
        let taken = timeout(Duration::from_millis(100), refusing.listener.recv()).await;
        assert_eq!(taken.expect("at once").expect("open").src.ip().to_string(), "198.51.100.2");

        let last = timeout(Duration::from_secs(10), refusing.listener.recv()).await;
        assert!(last.expect("read in the end").expect("open").raw.starts_with(b"BYE"));
        assert_eq!(refusing.judged(), 47, "nothing is lost");
        let mut heard = vec![0; 65_536];
        let answers = if method == "OPTIONS" { 45 * BUSY.len() } else { 0 };
        let read = async { flood.read_exact(&mut heard[..answers]).await.is_ok() };
        assert!(timeout(Duration::from_secs(1), read).await.expect("answered"));
        assert_eq!(refusing.listener.stream_counters().expect("a stream endpoint").open, 2);
    }
}

/// One that is refused without a wait leaves the others their turn.
#[tokio::test(start_paused = true)]
async fn a_burst_of_what_is_refused_leaves_the_others_their_turn() {
    let refusing = Refusing::at(Rate { per_second: 1_000, burst: 1_000 }).await;
    let (mut flood, mut other) = (refusing.peer(1).await, refusing.peer(2).await);
    flood.write_all(message("INFO").repeat(200).as_bytes()).await.expect("writes");
    other.write_all(message("INFO").as_bytes()).await.expect("writes");
    sleep(Duration::from_millis(50)).await;
    let judged = refusing.judged.lock().expect("notes").clone();
    let place = judged.iter().position(|last| *last == 2).expect("judged");
    assert!(judged.len() == 201 && place <= 64, "{place} of {}", judged.len());
}
