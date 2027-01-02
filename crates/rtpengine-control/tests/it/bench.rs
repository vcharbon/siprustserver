//! The relay's double served at the control address, and a session opened on
//! it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use rtpengine_control::{Control, ControlSettings, Opening, SessionError, WebrtcSession};
use rtpengine_ng::bencode::Value;
use rtpengine_ng::testkit::Relay;
use rtpengine_ng::{frame, Direction, Learning, Side, Stream};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use task_restart::Restarts;

pub const SESSION: &str = "example-1";
/// The session's identity in the origin lines its WebRTC party is given.
pub const ORIGIN: u64 = 7_001;
/// Both places of the WebRTC side.
pub const PLACES: [Side; 2] = [Side::Caller, Side::Callee];

static RESTARTS: Restarts<1> = Restarts::new(["reader"]);

pub fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// What the served double does beside answering.
#[derive(Default)]
struct Served {
    relay: Relay,
    /// The commands whose replies are lost, however many.
    muted: Vec<&'static str>,
    /// The replies lost next.
    lost: usize,
    /// The requests received, retransmissions included.
    received: usize,
}

pub struct Bench {
    pub control: Arc<Control>,
    served: Arc<Mutex<Served>>,
    started: tokio::time::Instant,
}

impl Bench {
    pub async fn new() -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let (control, bind) = (at("198.51.100.7:12000"), at("198.51.100.1:41000"));
        let endpoint = net.bind_udp(BindUdpOpts::new(control, 64)).await.unwrap();
        let served = Arc::new(Mutex::new(Served::default()));
        let started = tokio::time::Instant::now();
        tokio::spawn(serve(endpoint, served.clone(), started));
        let settings = ControlSettings::new(control, bind, "node-a");
        let (control, _reader) =
            Control::start(&settings, &net, 1, &RESTARTS, "reader").await.expect("a channel");
        Self { control: Arc::new(control), served, started }
    }

    pub async fn open(&self, place: Side) -> Result<WebrtcSession, SessionError> {
        let opening = Opening {
            session: SESSION.to_owned(),
            webrtc: place,
            interfaces: None,
            plain: at("198.51.100.8:0").ip(),
            origin: ORIGIN,
        };
        WebrtcSession::open(self.control.clone(), opening).await
    }

    /// A session opened with its WebRTC side at `place`.
    pub async fn opened(place: Side) -> (Self, WebrtcSession) {
        let bench = Self::new().await;
        let session = bench.open(place).await.expect("a session");
        (bench, session)
    }

    /// `act` on the double.
    pub fn relay<T>(&self, act: impl FnOnce(&mut Relay) -> T) -> T {
        act(&mut self.served.lock().unwrap().relay)
    }

    /// The commands the relay applied from the `from`th on.
    pub fn applied(&self, from: usize) -> Vec<String> {
        self.relay(|relay| relay.applied()[from..].to_vec())
    }

    /// How many commands the relay applied.
    pub fn count(&self) -> usize {
        self.applied(0).len()
    }

    pub fn received(&self) -> usize {
        self.served.lock().unwrap().received
    }

    /// The replies to `commands` are lost from now on, no other.
    pub fn mute(&self, commands: &[&'static str]) {
        self.served.lock().unwrap().muted = commands.to_vec();
    }

    /// The next `replies` are lost.
    pub fn lose_replies(&self, replies: usize) {
        self.served.lock().unwrap().lost = replies;
    }

    pub fn elapsed(&self) -> std::time::Duration {
        self.started.elapsed()
    }
}

async fn serve(
    endpoint: Box<dyn UdpEndpoint>,
    served: Arc<Mutex<Served>>,
    started: tokio::time::Instant,
) {
    while let Some(packet) = endpoint.recv().await {
        let reply = {
            let mut served = served.lock().unwrap();
            served.received += 1;
            let request = frame::read(&packet.raw).expect("a request");
            let command = request.body.get("command").and_then(Value::as_text);
            let command = command.expect("a command").to_owned();
            let reply = served.relay.answer(started.elapsed(), &packet.raw);
            let is_lost = served.lost > 0 || served.muted.contains(&command.as_str());
            served.lost = served.lost.saturating_sub(1);
            reply.filter(|_| !is_lost)
        };
        if let Some(reply) = reply {
            endpoint.send_to(&reply, packet.src).await.unwrap();
        }
    }
}

/// The plain party's stream, of `direction`.
pub fn plain(direction: Direction) -> Stream {
    Stream { rtp: at("203.0.113.62:17000"), rtcp: None, direction }
}

/// The plain party of `session` stated, both ways.
pub async fn state_plain(session: &mut WebrtcSession) -> Result<(), SessionError> {
    session.state_plain(plain(Direction::SendRecv), Learning::Off).await
}
