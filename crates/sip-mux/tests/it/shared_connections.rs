//! The connections of a mux's parties outlive the calls on them, each call on a runtime of
//! its own, as a batch whose cells each run on a thread of their own. Real TCP on loopback
//! and the real clock.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_message::Transport;
use sip_mux::connections::{ByAddress, ConnectedParty, OverConnections};
use sip_mux::{CallRouting, Correlation, EndpointSpec, MuxCore, Role};
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Secured, Securing};
use sip_net::{BindUdpOpts, RealSignalingNetwork, SignalingNetwork};

use crate::wire::{first_line, Request};

const OWED: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(300);

/// A party's peers, each connected to as there is something to send, and never before.
struct AsNeeded(ByAddress);

#[async_trait]
impl Securing for AsNeeded {
    async fn accept(&self, stream: ByteStream, ends: Ends) -> Result<Secured, Insecure> {
        self.0.accept(stream, ends).await
    }

    async fn connect(
        &self,
        stream: ByteStream,
        ends: Ends,
        to: &PeerName,
    ) -> Result<Secured, Insecure> {
        self.0.connect(stream, ends, to).await
    }

    fn transport(&self) -> Transport {
        self.0.transport()
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        self.0.expected(address)
    }

    fn places(&self, peer: &PeerName) -> Vec<SocketAddr> {
        self.0.places(peer)
    }
}

/// A mux whose one party, on a port of loopback, speaks TCP to `system`.
fn party(batch: &tokio::runtime::Runtime, system: SocketAddr) -> (Arc<MuxCore>, SocketAddr) {
    let held = TcpListener::bind("127.0.0.1:0").expect("a port");
    let at = held.local_addr().expect("its address");
    drop(held);
    let securing = Arc::new(AsNeeded(ByAddress::new(&[system]).expect("named")));
    let parties = vec![ConnectedParty { at, securing, listens: true }];
    let fabric = Arc::new(RealSignalingNetwork::new());
    let over = OverConnections::new(fabric, parties, Clock::system()).expect("apart");
    let specs = vec![EndpointSpec { addr: at, role: Role::Callee }];
    let correlation = Correlation::header("X-Corr");
    let bound = MuxCore::bind_on(&over, specs, correlation, 64, 8, OWED, Clock::system());
    (batch.block_on(bound).expect("binds"), at)
}

fn batch() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap()
}

fn options(via: SocketAddr, to: SocketAddr, call_id: &str) -> Vec<u8> {
    let options = Request {
        method: "OPTIONS",
        ruri: &format!("sip:5550100@{to}"),
        via,
        call_id,
        cseq: 1,
        from: "sip:5550199@192.0.2.10",
        to: "sip:5550100@192.0.2.1",
        to_tag: None,
        extra: "",
    };
    let wire = String::from_utf8(options.wire()).expect("text");
    wire.replace("SIP/2.0/UDP", "SIP/2.0/TCP").into_bytes()
}

/// What comes first on `stream`: its first line, or why none does.
fn read(stream: &mut TcpStream, within: Duration) -> std::io::Result<String> {
    stream.set_read_timeout(Some(within))?;
    let mut buf = [0u8; 8_192];
    let read = stream.read(&mut buf)?;
    Ok(first_line(&buf[..read]))
}

#[test]
fn a_connection_a_call_opened_outlives_the_runtime_of_that_call() {
    let system = TcpListener::bind("127.0.0.1:0").expect("the system");
    let to = system.local_addr().expect("its address");
    let batch = batch();
    let (core, at) = party(&batch, to);

    let cell = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let mut stream = cell.block_on(async {
        let net = core.network(CallRouting::new("key").leg(at, "alice"));
        let alice = net.bind_udp(BindUdpOpts::new(at, 16)).await.expect("binds");
        alice.send_to(&options(at, to, "first@192.0.2.10"), to).await.expect("sends");
        let taken = tokio::task::spawn_blocking(move || {
            let (mut stream, _) = system.accept().expect("the party's connection");
            assert!(read(&mut stream, OWED).expect("the request").starts_with("OPTIONS "));
            stream
        });
        taken.await.expect("taken")
    });
    drop(cell);

    let after = read(&mut stream, QUIET).expect_err("neither closed nor written on");
    assert!(matches!(after.kind(), std::io::ErrorKind::WouldBlock), "{after}");
}

#[test]
fn a_request_that_reaches_no_call_is_refused_on_the_connection_the_system_opened() {
    let batch = batch();
    let system: SocketAddr = "127.0.0.3:5060".parse().expect("an address");
    let (core, at) = party(&batch, system);
    core.refuse_uncorrelated();

    let mut stream = TcpStream::connect(at).expect("the party listens");
    stream.write_all(&options(system, at, "stray@192.0.2.1")).expect("written");
    let refused = read(&mut stream, OWED).expect("an answer");
    assert!(refused.starts_with("SIP/2.0 4"), "{refused}");
}
