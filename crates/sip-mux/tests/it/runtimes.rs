//! A call run on a runtime of its own, over sockets a multi-thread runtime
//! bound and drives, ends and its runtime is dropped: what the system sends
//! for it later is still answered by the mux on the sockets' runtime. Real
//! UDP on loopback and the real clock, as a batch whose cells each run on a
//! current-thread runtime of their own OS thread.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sip_clock::Clock;
use sip_mux::{
    CallRouting, Correlation, EndpointSpec, MuxCore, Role, RELEASED_FINAL, RELEASED_REQUEST,
};
use sip_net::{BindUdpOpts, SignalingNetwork};

use crate::wire::{call_id, first_line, in_dialog, invite_to_called, recv, response, Request};

/// How long the system waits for a datagram it is owed.
const OWED: Duration = Duration::from_secs(5);

/// How long the system listens for a datagram it is not owed.
const QUIET: Duration = Duration::from_millis(300);

/// The system under test: a plain socket, read on the calling thread.
struct System {
    socket: UdpSocket,
}

impl System {
    fn bind() -> Self {
        let socket = UdpSocket::bind("127.0.0.3:0").unwrap();
        Self { socket }
    }

    fn addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap()
    }

    fn send(&self, datagram: &[u8], to: SocketAddr) {
        self.socket.send_to(datagram, to).unwrap();
    }

    /// The next datagram, and where it came from, within `within`.
    fn take(&self, within: Duration) -> Option<(Vec<u8>, SocketAddr)> {
        self.socket.set_read_timeout(Some(within)).unwrap();
        let mut buf = vec![0u8; 65_535];
        let (n, from) = self.socket.recv_from(&mut buf).ok()?;
        buf.truncate(n);
        Some((buf, from))
    }

    fn owed(&self) -> (Vec<u8>, SocketAddr) {
        self.take(OWED).expect("a datagram the system is owed")
    }
}

/// The caller's INVITE to the system, carrying the call's key.
fn caller_invite(via: SocketAddr) -> Vec<u8> {
    Request {
        method: "INVITE",
        ruri: "sip:5550100@192.0.2.1",
        via,
        call_id: "late-caller@192.0.2.10",
        cseq: 1,
        from: "sip:5550199@192.0.2.10",
        to: "sip:5550100@192.0.2.1",
        to_tag: None,
        extra: "X-Corr: key1\r\n",
    }
    .wire()
}

/// The cell, on a current-thread runtime of its own thread: its caller
/// sends an INVITE the system leaves unanswered; its called endpoint takes
/// the system's INVITE, answers it, takes the ACK and answers the BYE. The
/// cell then releases its keys not clean (its INVITE is outstanding) and
/// ends, its runtime dropped with it. Returns the system's INVITE.
fn run_cell(
    core: Arc<MuxCore>,
    callers: SocketAddr,
    called: SocketAddr,
    system: &System,
) -> Vec<u8> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let to_called = runtime.block_on(async {
        let net = core.network(CallRouting::new("key1").leg(called, "bob"));
        let alice = net.bind_udp(BindUdpOpts::new(callers, 16)).await.unwrap();
        let bob = net.bind_udp(BindUdpOpts::new(called, 16)).await.unwrap();

        alice.send_to(&caller_invite(callers), system.addr()).await.unwrap();
        let (invite, _) = system.owed();
        assert!(first_line(&invite).starts_with("INVITE "));

        let to_called =
            invite_to_called("5550100", "5550100", "late-called@192.0.2.1", "X-Corr: key1\r\n");
        system.send(&to_called, called);
        let taken = recv(bob.as_ref()).await;
        assert_eq!(call_id(&taken), "late-called@192.0.2.1");
        bob.send_to(&response(&taken, 200, "b1"), system.addr()).await.unwrap();
        assert_eq!(first_line(&system.owed().0), "SIP/2.0 200 OK");
        system.send(&in_dialog(&to_called, "ACK", 1, "b1", system.addr()), called);
        assert!(first_line(&recv(bob.as_ref()).await).starts_with("ACK "));
        system.send(&in_dialog(&to_called, "BYE", 2, "b1", system.addr()), called);
        let bye = recv(bob.as_ref()).await;
        bob.send_to(&response(&bye, 200, "b1"), system.addr()).await.unwrap();
        assert_eq!(first_line(&system.owed().0), "SIP/2.0 200 OK");

        net.release_keys(false);
        drop((alice, bob, net));
        to_called
    });
    drop(runtime);
    to_called
}

/// The cell ended and its runtime is gone: the system's late 486 to the
/// caller's INVITE draws its ACK from the caller socket, its retransmitted
/// BYE draws the 200 again from the called socket, and a new INVITE on the
/// called leg's Call-ID is held back, reaching nobody; each reaches the
/// orphan observer, the counters as they were.
#[test]
fn a_call_whose_runtime_is_gone_is_still_answered_on_the_batch_runtime() {
    let batch =
        tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
    let core = batch
        .block_on(MuxCore::bind(
            vec![
                EndpointSpec { addr: "127.0.0.1:0".parse().unwrap(), role: Role::Caller },
                EndpointSpec { addr: "127.0.0.2:0".parse().unwrap(), role: Role::Callee },
            ],
            Correlation::header("X-Corr"),
            64,
            8,
            OWED,
            Clock::system(),
        ))
        .unwrap();
    let callers = core.local_addr("127.0.0.1:0".parse().unwrap()).unwrap();
    let called = core.local_addr("127.0.0.2:0".parse().unwrap()).unwrap();
    let system = System::bind();
    let observed = Arc::new(Mutex::new(Vec::new()));
    let observer = observed.clone();
    core.on_orphan(move |label, _| observer.lock().unwrap().push(label.to_string()));

    let to_called = std::thread::scope(|scope| {
        let core = core.clone();
        scope.spawn(|| run_cell(core, callers, called, &system)).join().expect("the cell ran")
    });

    let refusal = response(&caller_invite(callers), 486, "s1");
    system.send(&refusal, callers);
    let (ack, from) = system.owed();
    assert_eq!((first_line(&ack), from), ("ACK sip:5550100@192.0.2.1 SIP/2.0".into(), callers));
    assert_eq!(call_id(&ack), "late-caller@192.0.2.10");

    system.send(&in_dialog(&to_called, "BYE", 2, "b1", system.addr()), called);
    let (again, from) = system.owed();
    assert_eq!((first_line(&again), from), ("SIP/2.0 200 OK".into(), called));

    system.send(&to_called, called);
    assert!(system.take(QUIET).is_none(), "a held-back INVITE draws nothing");
    let stats = core.stats();
    assert_eq!(stats.orphan_released.load(Relaxed), 1, "{:?}", stats.samples());
    assert_eq!(stats.late_final_acked.load(Relaxed), 1);
    assert_eq!(stats.late_answered.load(Relaxed), 1);
    assert_eq!(
        *observed.lock().unwrap(),
        [RELEASED_FINAL, RELEASED_REQUEST, "released"],
        "every arrival no running call takes reaches the observer"
    );
}
