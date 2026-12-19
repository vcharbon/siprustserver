//! The scripted relay: an endpoint at the control address that reads each
//! request the port sends and answers what the test scripts.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use media_relay_rtpengine::{RtpenginePort, Settings};
use rtpengine_ng::bencode::Value;
use rtpengine_ng::frame;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

/// The relay's control address.
pub const CONTROL: &str = "198.51.100.7:12000";
/// Where the port binds.
pub const BIND: &str = "198.51.100.1:41000";
/// The media address of the relay's default interface.
pub const MEDIA: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7));

pub fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// A request read off the wire.
#[derive(Debug, Clone)]
pub struct Received {
    pub src: SocketAddr,
    pub raw: Vec<u8>,
}

impl Received {
    pub fn cookie(&self) -> String {
        frame::read(&self.raw).unwrap().cookie.to_owned()
    }

    /// The text of `key`, if the request has it as a string.
    pub fn text(&self, key: &str) -> Option<String> {
        let frame = frame::read(&self.raw).unwrap();
        frame.body.get(key).and_then(Value::as_text).map(str::to_owned)
    }

    /// The strings of the list `key`, if the request has it.
    pub fn texts(&self, key: &str) -> Option<Vec<String>> {
        let frame = frame::read(&self.raw).unwrap();
        let list = frame.body.get(key)?.as_list()?.to_vec();
        Some(list.iter().filter_map(Value::as_text).map(str::to_owned).collect())
    }

    pub fn int(&self, key: &str) -> Option<i64> {
        frame::read(&self.raw).unwrap().body.get(key).and_then(Value::as_int)
    }

    pub fn command(&self) -> String {
        self.text("command").unwrap()
    }
}

/// The scripted relay and the port under test, on one fabric.
pub struct Bench {
    pub net: Arc<dyn SignalingNetwork>,
    pub relay: Box<dyn UdpEndpoint>,
    pub port: Arc<RtpenginePort>,
}

impl Bench {
    /// The port of default settings and boot nonce 1 toward a relay at
    /// [`CONTROL`].
    pub async fn new() -> Bench {
        Bench::with(Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA)).await
    }

    pub async fn with(settings: Settings) -> Bench {
        let net: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
        let relay = net.bind_udp(BindUdpOpts::new(at(CONTROL), 64)).await.unwrap();
        let (port, _reader) = RtpenginePort::start(settings, &*net, 1).await.unwrap();
        Bench { net, relay, port }
    }

    /// The next request the port sends, waited 10 s at most.
    pub async fn next(&self) -> Received {
        let packet = tokio::time::timeout(Duration::from_secs(10), self.relay.recv()).await;
        let packet = packet.expect("a request within 10 s").expect("the relay endpoint open");
        Received { src: packet.src, raw: packet.raw.to_vec() }
    }

    /// The requests sent and not yet read.
    pub fn drained(&self) -> Vec<Received> {
        std::iter::from_fn(|| self.relay.try_recv())
            .map(|packet| Received { src: packet.src, raw: packet.raw.to_vec() })
            .collect()
    }

    /// Answer `request` with the dictionary `bencode`, under its cookie.
    pub async fn reply(&self, request: &Received, bencode: &str) {
        let datagram = frame::write(&request.cookie(), bencode.as_bytes());
        self.relay.send_to(&datagram, request.src).await.unwrap();
    }
}

/// `text` as a bencode string.
pub fn s(text: &str) -> String {
    format!("{}:{text}", text.len())
}

/// The reply of an `offer` or `answer` whose description states `port`, at
/// the unspecified address, as the relay answers a placeholder.
pub fn described(port: u16) -> String {
    let sdp = format!(
        "v=0\r\no=- 1234567 0 IN  \r\ns=\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\nc=IN IP4 0.0.0.0\r\n\
         a=rtpmap:0 PCMU/8000\r\na=sendonly\r\na=rtcp:{}\r\n",
        port + 1
    );
    format!("d{}{}{}{}e", s("sdp"), s(&sdp), s("result"), s("ok"))
}

/// The plain `ok`.
pub const OK: &str = "d6:result2:oke";
/// The refusal of a call-id the relay holds no call of.
pub const UNKNOWN: &str = "d6:result5:error12:error-reason15:Unknown call-ide";
