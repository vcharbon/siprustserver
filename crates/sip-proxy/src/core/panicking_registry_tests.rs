//! A registry that panics as the loop reads which call a panicked message is of costs that
//! message alone too (ADR-0051 §5).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use sip_message::{SipMessage, Transport};
use sip_net::UdpPacket;
use tokio::sync::{broadcast, watch};

use super::connections::tests::*;
use super::ProxyCoreBuilder;
use crate::addr::ProxyAddr;
use crate::observability::metrics::Face;
use crate::registry::static_reg::StaticWorkerRegistry;
use crate::registry::{WorkerEntry, WorkerId, WorkerRegistry};
use crate::strategies::forward_all::ForwardAllStrategy;

/// `of`, which panics on the first `due` addresses it is asked for.
struct Panicking {
    of: StaticWorkerRegistry,
    due: AtomicUsize,
}

impl WorkerRegistry for Panicking {
    fn snapshot(&self) -> Vec<WorkerEntry> {
        self.of.snapshot()
    }
    fn probed(&self) -> Vec<WorkerEntry> {
        self.of.probed()
    }
    fn leaving(&self) -> Vec<WorkerEntry> {
        self.of.leaving()
    }
    fn places(&self) -> watch::Receiver<Arc<[SocketAddr]>> {
        self.of.places()
    }
    fn routes_on_answers(&self) -> bool {
        self.of.routes_on_answers()
    }
    fn resolve(&self, id: &str) -> Option<WorkerEntry> {
        self.of.resolve(id)
    }
    fn lookup_by_address(&self, addr: &ProxyAddr) -> Option<WorkerEntry> {
        let less = |due: usize| due.checked_sub(1);
        let is_due = self.due.fetch_update(Ordering::Relaxed, Ordering::Relaxed, less).is_ok();
        assert!(!is_due, "expected: injected");
        self.of.lookup_by_address(addr)
    }
    fn away_ordinals(&self) -> Vec<WorkerId> {
        self.of.away_ordinals()
    }
    fn rearm_departed(&self, addr: &ProxyAddr) {
        self.of.rearm_departed(addr);
    }
    fn synced(&self) -> bool {
        self.of.synced()
    }
    fn read_dead(&self) -> broadcast::Receiver<WorkerId> {
        self.of.read_dead()
    }
    fn read_recovered(&self) -> broadcast::Receiver<WorkerId> {
        self.of.read_recovered()
    }
    fn read_dead_now(&self) -> Vec<WorkerId> {
        self.of.read_dead_now()
    }
}

/// The worker opens the call `call`.
fn dials(call: &str) -> UdpPacket {
    let invite = format!(
        "INVITE sip:bob@203.0.113.20 SIP/2.0\r\n\
         Via: SIP/2.0/UDP {WORKER};branch=z9hG4bK-{call};cr={call}\r\n\
         Max-Forwards: 70\r\nFrom: <sip:svc@example.com>;tag=s\r\n\
         To: <sip:bob@example.com>\r\nCall-ID: {call}\r\nCSeq: 1 INVITE\r\n\
         Contact: <sip:svc@192.0.2.99>\r\nContent-Length: 0\r\n\r\n"
    );
    UdpPacket::unparsed(invite.into_bytes(), at(WORKER), None)
}

/// The registry panics as a request is routed and again as its call is read: the request is
/// refused, and the next call served.
#[tokio::test(start_paused = true)]
async fn a_registry_that_panics_costs_one_message() {
    let worker = ProxyAddr::from(at(WORKER));
    let of = StaticWorkerRegistry::from_entries(vec![WorkerEntry::alive("w1", worker.clone())]);
    let registry = Arc::new(Panicking { of, due: AtomicUsize::new(2) });
    let strategy = Arc::new(ForwardAllStrategy::new(worker));
    let inside = ProxyAddr::from(at(INSIDE));
    let core = ProxyCoreBuilder::for_test(inside, strategy, registry.clone());
    let sent = built(core, Transport::Udp, 7).reads_inside(vec![dials("one"), dials("next")]).await;
    assert_eq!(registry.due.load(Ordering::Relaxed), 0, "both panics are spent");
    let [(Face::Internal, _, _, SipMessage::Response(refusal)), (Face::External, _, _, next)] =
        sent.as_slice()
    else {
        panic!("one call is refused and the next dialled: {sent:?}")
    };
    assert_eq!((refusal.status(), refusal.call_id().as_str()), (503, "one"));
    assert!(matches!(next, SipMessage::Request(invite) if invite.call_id().as_str() == "next"));
}
