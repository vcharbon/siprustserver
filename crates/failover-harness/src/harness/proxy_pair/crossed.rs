//! Two proxies that both listen at every outside address, the network leading each address
//! to one of them: what becomes of a peer's connection as a proxy is lost, or an address
//! moves.
//!
//! ```text
//!   alice ══first address══ P1 ──links── b1, b2
//!   bob  ══second address══ P2 ──links── b1, b2
//! ```

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sip_proxy::Closing;

use super::{Instance, ProxyPair};
use crate::harness::{FailoverHarness, ProxySut};

/// How long a party whose connection was cut off takes to open another: it read the reset.
const REOPENED_AFTER: Duration = Duration::from_millis(1);

impl FailoverHarness {
    /// [`spawn_proxy_pair`](Self::spawn_proxy_pair), both holding connections at every
    /// outside address of this harness, the first of which is led to A and the next ones to
    /// B. The links of A leave from `addr`, those of B from `inside_b`, at another IP address:
    /// a worker tells proxies apart by it.
    pub async fn spawn_crossed_proxies(
        &mut self,
        addr: &str,
        inside_b: SocketAddr,
        workers: &[(&str, SocketAddr)],
    ) -> ProxyPair {
        for (nth, outside) in self.doors.outsides.iter().enumerate() {
            let place = nth.min(1);
            self.sip_net.streams().share_address(outside.address, Arc::new(move |_| place));
        }
        let mut pair = self.spawn_proxy_pair(addr, workers).await;
        let (inside_a, every) = (pair.addr(), 0..self.doors.outsides.len());
        self.hold_connections_at(&mut pair.a, inside_a, every.clone(), Some(Instance::A)).await;
        self.hold_connections_at(&mut pair.b, inside_b, every, Some(Instance::B)).await;
        pair
    }

    /// `outside` is led to B from now on. Each party that had a connection there, whoever
    /// opened it, opens another at once.
    pub fn lead_to_the_second(&mut self, outside: SocketAddr) {
        for party in self.lead_unnoticed(outside) {
            let network = self.sip_net.clone();
            tokio::spawn(async move {
                tokio::time::sleep(REOPENED_AFTER).await;
                network.connect(party, outside).await;
            });
        }
    }

    /// `outside` is led to B from now on, and no party opens a connection for that. Answers
    /// those that had one there.
    pub fn lead_unnoticed(&mut self, outside: SocketAddr) -> Vec<SocketAddr> {
        self.mark("proxy-b", None, "address", &format!("{outside} is led to it"));
        self.sip_net.streams().lead(outside, 1)
    }

    /// `outside` is led to B from now on, which no party is told of. Each that had a
    /// connection there opens another as soon as it reads that it is over.
    pub fn lead_unannounced(&mut self, outside: SocketAddr) {
        self.mark("proxy-b", None, "address", &format!("{outside} is led to it"));
        for led_away in self.sip_net.streams().lead_unannounced(outside, 1) {
            let (network, party) = (self.sip_net.clone(), led_away.peer);
            tokio::spawn(async move {
                led_away.is_told().await;
                tokio::time::sleep(REOPENED_AFTER).await;
                network.connect(party, outside).await;
            });
        }
    }

    /// Every byte between `worker` and the proxy whose links leave from `inside` is lost.
    pub fn silence_links_from(&self, inside: SocketAddr, worker: SocketAddr) {
        assert!(self.sip_net.streams().stall(worker, inside) > 0, "{worker} had a link");
    }
}

impl ProxySut {
    /// It drains for `grace` from now on, and closes its connections as `closing` says. It
    /// is alive after that.
    pub fn drain(&self, closing: Closing, grace: Duration) {
        let held = self.connections.as_ref().expect("a proxy that holds connections");
        let listeners = held.listeners.clone();
        self.node.enter(|| tokio::spawn(async move { closing.drain(&listeners, grace).await }));
    }

    /// Its process is killed: the kernel closes its connections, and it does nothing more.
    pub fn die(&mut self) {
        self.connections = None;
        self.task.abort();
        self.notices.iter().chain(&self.probe_task).for_each(tokio::task::JoinHandle::abort);
    }
}
