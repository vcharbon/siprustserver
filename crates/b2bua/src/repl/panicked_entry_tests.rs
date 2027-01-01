//! One call's entry whose serving panics costs that call only (ADR-0051 §5): the
//! stream goes on past it, in the scan and in the tail alike, whether its read or
//! its send is what panics, and so does the peer's back-channel. On the Backup flow
//! the call has no backup from then on; on the Reclaim flow its owner hears no
//! delete of it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use repl_net::frame::{Frame, Op, Partition, Watermark, PROTO_VER};
use repl_net::transport::{
    AcceptError, ReplicationConnection, ReplicationListener, ReplicationNetwork, SendError,
};
use repl_net_testkit::SimulatedReplicationNetwork;
use sip_clock::Clock;

use super::test_support::{cref, fwd, rev};
use super::{BodySource, Changelog, RefMeta, ReplServer, ReplicatingCallStore};
use crate::metrics::B2buaMetrics;
use crate::store::{CallStore, PartitionRole};

fn addr(n: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9800 + n))
}

fn is_poison(call_ref: &str) -> bool {
    call_ref.contains("poison")
}

/// The store, read or told of a refusal; both panic on the poison call.
struct PanicsOnPoison(ReplicatingCallStore);

#[async_trait::async_trait]
impl BodySource for PanicsOnPoison {
    async fn read_body(&self, role: PartitionRole, primary: &str, id: &str) -> Option<Arc<[u8]>> {
        assert!(!is_poison(id), "probe: the read of the entry panics");
        self.0.read_body(role, primary, id).await
    }

    fn read_meta(&self, call_ref: &str) -> Option<RefMeta> {
        self.0.read_meta(call_ref)
    }

    fn scan_refs(&self, role: PartitionRole, primary: &str) -> Vec<String> {
        in_order(self.0.scan_refs(role, primary))
    }

    fn backup_refused(&self, backup: &str, call_ref: &str, incarnation: Option<&str>) {
        assert!(!is_poison(call_ref), "probe: the refusal's handling panics");
        BodySource::backup_refused(&self.0, backup, call_ref, incarnation);
    }

    fn abandon_backup(&self, backup: &str, call_ref: &str) {
        BodySource::abandon_backup(&self.0, backup, call_ref);
    }

    fn scan_refs_backed_by(&self, primary: &str, backup: &str) -> Vec<String> {
        in_order(self.0.scan_refs_backed_by(primary, backup))
    }
}

/// `refs` with the poison call ahead of the others.
fn in_order(mut refs: Vec<String>) -> Vec<String> {
    refs.sort_by_key(|call_ref| !is_poison(call_ref));
    refs
}

/// A listener whose connections panic as they send a frame of the poison call.
struct PoisonedSends(Box<dyn ReplicationListener>);

#[async_trait::async_trait]
impl ReplicationListener for PoisonedSends {
    async fn accept(&self) -> Result<Box<dyn ReplicationConnection>, AcceptError> {
        Ok(Box::new(PoisonedSend(self.0.accept().await?)))
    }

    fn local_addr(&self) -> SocketAddr {
        self.0.local_addr()
    }
}

struct PoisonedSend(Box<dyn ReplicationConnection>);

#[async_trait::async_trait]
impl ReplicationConnection for PoisonedSend {
    async fn send(&self, frame: Frame) -> Result<(), SendError> {
        let poisoned = matches!(&frame, Frame::Data { call_ref, op: Op::Put, .. }
            if is_poison(call_ref));
        assert!(!poisoned, "probe: the send of the frame panics");
        self.0.send(frame).await
    }

    async fn recv(&self) -> Option<Frame> {
        self.0.recv().await
    }

    fn peer_addr(&self) -> SocketAddr {
        self.0.peer_addr()
    }

    fn local_addr(&self) -> SocketAddr {
        self.0.local_addr()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Panics {
    InTheRead,
    InTheSend,
}

/// Node A serving its changelog, and what its peer B holds the end of.
struct Served {
    a: ReplicatingCallStore,
    metrics: B2buaMetrics,
    net: SimulatedReplicationNetwork,
    at: SocketAddr,
}

impl Served {
    async fn by(at: SocketAddr, panics: Panics) -> Self {
        let net = SimulatedReplicationNetwork::with_delay(1);
        let clock = Clock::test_at(0);
        let changelog = Changelog::new(1, clock.clone());
        let a = ReplicatingCallStore::with_changelog(changelog.clone(), clock);
        let metrics = B2buaMetrics::new();
        let listener = net.listen(at).await.unwrap();
        let (source, listener): (Arc<dyn BodySource>, Box<dyn ReplicationListener>) = match panics {
            Panics::InTheRead => (Arc::new(PanicsOnPoison(a.clone())), listener),
            Panics::InTheSend => (Arc::new(a.clone()), Box::new(PoisonedSends(listener))),
        };
        let server = ReplServer::new("A", changelog, source).with_metrics(metrics.clone());
        tokio::spawn(server.run(listener));
        Self { a, metrics, net, at }
    }

    /// Write the call `id` of the flow of `partition`: A's backed up by B, or B's
    /// held here.
    async fn put(&self, partition: Partition, id: &str) {
        let (role, owner, opts) = match partition {
            Partition::Bak => (PartitionRole::Primary, "A", fwd("B")),
            Partition::Pri => (PartitionRole::Backup, "B", rev("B")),
        };
        let body = id.as_bytes().to_vec();
        self.a.put_call(role, owner, &cref(owner, id), body, &[], 0, 1, 1, &opts).await.unwrap();
    }

    /// B's end of one stream of `partition`, opened cold.
    async fn pulled(&self, partition: Partition) -> Box<dyn ReplicationConnection> {
        let conn = self.net.connect(self.at).await.unwrap();
        let since = Watermark::new(0, 0);
        let (caller, server) = ("B".to_string(), "A".to_string());
        let open = Frame::PullRequest {
            proto_ver: PROTO_VER,
            caller,
            server,
            identity: None,
            partition,
            since,
        };
        conn.send(open).await.unwrap();
        conn
    }
}

/// The calls `conn` carries within 100 ms, by id, each with its op; `None` once the
/// stream ended.
async fn carried(conn: &dyn ReplicationConnection) -> Option<Vec<(String, Op)>> {
    let mut records = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_millis(100), conn.recv()).await {
            Ok(Some(Frame::Data { call_ref, op, .. })) => {
                let id = call_ref.split('|').nth(1).unwrap_or_default().to_string();
                records.push((id, op));
            }
            Ok(Some(Frame::Noop { .. })) if !records.is_empty() => return Some(records),
            Ok(Some(_)) => {}
            Ok(None) => return None,
            Err(_) => return Some(records),
        }
    }
}

fn put_of(id: &str) -> (String, Op) {
    (id.to_string(), Op::Put)
}

/// The scan carries the calls around the poison one, then the tail does, on the one
/// stream; what the poison call draws on it besides, if anything.
async fn goes_on_past_the_poison(
    n: u16,
    partition: Partition,
    panics: Panics,
) -> (Served, Vec<(String, Op)>) {
    let s = Served::by(addr(n), panics).await;
    s.put(partition, "poison-scanned").await;
    s.put(partition, "scanned").await;
    let conn = s.pulled(partition).await;
    let mut seen = carried(conn.as_ref()).await.expect("the scan went on");
    assert!(seen.contains(&put_of("scanned")), "the scan carries the other call: {seen:?}");
    s.put(partition, "poison-sent").await;
    s.put(partition, "sent").await;
    for _ in 0..2 {
        seen.extend(carried(conn.as_ref()).await.expect("the tail went on"));
    }
    assert!(seen.contains(&put_of("sent")), "the tail carries the other call: {seen:?}");
    seen.retain(|(id, _)| is_poison(id));
    (s, seen)
}

#[tokio::test(start_paused = true)]
async fn a_backup_stream_goes_on_past_an_entry_whose_read_panics() {
    let (s, of_the_poison) = goes_on_past_the_poison(1, Partition::Bak, Panics::InTheRead).await;
    assert!(of_the_poison.iter().all(|(_, op)| *op == Op::Delete), "{of_the_poison:?}");
    for id in ["poison-scanned", "poison-sent"] {
        assert!(s.a.unbacked(&cref("A", id)), "{id} has no backup from then on");
    }
    assert!(!s.a.unbacked(&cref("A", "sent")));
    assert_eq!(s.metrics.repl_record_panics_total(), 2, "each entry is counted once");
}

#[tokio::test(start_paused = true)]
async fn a_backup_stream_goes_on_past_an_entry_whose_send_panics() {
    let (s, of_the_poison) = goes_on_past_the_poison(2, Partition::Bak, Panics::InTheSend).await;
    assert!(of_the_poison.iter().all(|(_, op)| *op == Op::Delete), "{of_the_poison:?}");
    for id in ["poison-scanned", "poison-sent"] {
        assert!(s.a.unbacked(&cref("A", id)), "{id} has no backup from then on");
    }
}

/// Its owner is told nothing that ends the call.
#[tokio::test(start_paused = true)]
async fn a_reclaim_stream_goes_on_past_an_entry_whose_read_panics() {
    let (_s, of_the_poison) = goes_on_past_the_poison(3, Partition::Pri, Panics::InTheRead).await;
    assert_eq!(of_the_poison, Vec::new());
}

#[tokio::test(start_paused = true)]
async fn the_back_channel_goes_on_past_a_refusal_whose_handling_panics() {
    let s = Served::by(addr(4), Panics::InTheRead).await;
    s.put(Partition::Bak, "refused").await;
    let conn = s.pulled(Partition::Bak).await;
    carried(conn.as_ref()).await.expect("the stream is up");
    for id in ["poison", "refused"] {
        let (at, call_ref) = (Watermark::new(1, 1), cref("A", id));
        conn.send(Frame::ReplicaRefused { at, call_ref, incarnation: None }).await.unwrap();
    }
    carried(conn.as_ref()).await.expect("the stream outlives the panic");
    assert!(s.a.unbacked(&cref("A", "refused")), "the refusal behind it is taken");
    assert_eq!(s.metrics.repl_record_panics_total(), 1);
}
