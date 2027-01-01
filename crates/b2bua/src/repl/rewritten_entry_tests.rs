//! An entry that could not reach the backup, written again by the time the
//! stream learns it: the later write carries the whole call, so the call keeps
//! its backup (ADR-0055 §3).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use repl_net::frame::{Frame, Op, Partition, Watermark, PROTO_VER};
use repl_net::transport::{
    AcceptError, ReplicationConnection, ReplicationListener, ReplicationNetwork, SendError,
};
use repl_net_testkit::SimulatedReplicationNetwork;
use sip_clock::Clock;

use super::test_support::{cref, fwd};
use super::{BodySource, Changelog, RefMeta, ReplServer, ReplicatingCallStore};
use crate::metrics::B2buaMetrics;
use crate::store::{CallStore, PartitionRole};

/// Node A's store, whose call `hit` is written again as an entry of it is
/// lost, once.
#[derive(Clone)]
struct Rewritten {
    store: ReplicatingCallStore,
    armed: Arc<AtomicBool>,
}

fn hit() -> String {
    cref("A", "hit")
}

impl Rewritten {
    async fn put(&self, call_ref: &str, call_gen: i64) {
        let body = format!("{call_ref} {call_gen}").into_bytes();
        let (role, opts) = (PartitionRole::Primary, fwd("B"));
        let put = self.store.put_call(role, "A", call_ref, body, &[], 0, call_gen, 1, &opts);
        put.await.unwrap();
    }

    /// Whether this is the entry to lose, its call written again now.
    async fn loses(&self, call_ref: &str) -> bool {
        let lost = call_ref == hit() && self.armed.swap(false, Ordering::SeqCst);
        if lost {
            self.put(call_ref, 2).await;
        }
        lost
    }
}

#[async_trait::async_trait]
impl BodySource for Rewritten {
    async fn read_body(&self, role: PartitionRole, primary: &str, id: &str) -> Option<Arc<[u8]>> {
        self.store.read_body(role, primary, id).await
    }

    fn read_meta(&self, call_ref: &str) -> Option<RefMeta> {
        self.store.read_meta(call_ref)
    }

    fn abandon_backup(&self, backup: &str, call_ref: &str) {
        BodySource::abandon_backup(&self.store, backup, call_ref);
    }

    fn scan_refs_backed_by(&self, primary: &str, backup: &str) -> Vec<String> {
        self.store.scan_refs_backed_by(primary, backup)
    }
}

/// [`Rewritten`], the read of the lost entry panicking.
struct LostReads(Rewritten);

#[async_trait::async_trait]
impl BodySource for LostReads {
    async fn read_body(&self, role: PartitionRole, primary: &str, id: &str) -> Option<Arc<[u8]>> {
        assert!(!self.0.loses(id).await, "probe: the read of the entry panics");
        self.0.read_body(role, primary, id).await
    }

    fn read_meta(&self, call_ref: &str) -> Option<RefMeta> {
        self.0.read_meta(call_ref)
    }

    fn abandon_backup(&self, backup: &str, call_ref: &str) {
        self.0.abandon_backup(backup, call_ref);
    }

    fn scan_refs_backed_by(&self, primary: &str, backup: &str) -> Vec<String> {
        self.0.scan_refs_backed_by(primary, backup)
    }
}

/// A listener whose connections refuse the lost entry's frame unsent.
struct Refusing(Box<dyn ReplicationListener>, Rewritten);

#[async_trait::async_trait]
impl ReplicationListener for Refusing {
    async fn accept(&self) -> Result<Box<dyn ReplicationConnection>, AcceptError> {
        Ok(Box::new(RefusedSend(self.0.accept().await?, self.1.clone())))
    }

    fn local_addr(&self) -> SocketAddr {
        self.0.local_addr()
    }
}

struct RefusedSend(Box<dyn ReplicationConnection>, Rewritten);

#[async_trait::async_trait]
impl ReplicationConnection for RefusedSend {
    async fn send(&self, frame: Frame) -> Result<(), SendError> {
        if let Frame::Data { call_ref, op: Op::Put, .. } = &frame {
            if self.1.loses(call_ref).await {
                return Err(SendError::Unencodable("probe: refused".into()));
            }
        }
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

#[derive(Clone, Copy, Debug)]
enum Lost {
    InTheRead,
    InTheSend,
}

/// What B, pulling A's calls cold, hears last of the call lost and written
/// again, in the scan or on the tail behind it; the call keeps its backup.
async fn keeps_its_backup(lost: Lost, in_the_scan: bool) {
    let net = SimulatedReplicationNetwork::with_delay(1);
    let at = SocketAddr::from(([127, 0, 0, 1], 9_890));
    let clock = Clock::test_at(0);
    let changelog = Changelog::new(1, clock.clone());
    let store = ReplicatingCallStore::with_changelog(changelog.clone(), clock);
    let a = Rewritten { store, armed: Arc::new(AtomicBool::new(in_the_scan)) };
    let listener = net.listen(at).await.unwrap();
    let (source, listener): (Arc<dyn BodySource>, Box<dyn ReplicationListener>) = match lost {
        Lost::InTheRead => (Arc::new(LostReads(a.clone())), listener),
        Lost::InTheSend => (Arc::new(a.clone()), Box::new(Refusing(listener, a.clone()))),
    };
    let server = ReplServer::new("A", changelog, source).with_metrics(B2buaMetrics::new());
    tokio::spawn(server.run(listener));
    a.put(&hit(), 1).await;

    let conn = net.connect(at).await.unwrap();
    let open = Frame::PullRequest {
        proto_ver: PROTO_VER,
        caller: "B".into(),
        server: "A".into(),
        identity: None,
        partition: Partition::Bak,
        since: Watermark::new(0, 0),
    };
    conn.send(open).await.unwrap();
    if !in_the_scan {
        tokio::time::sleep(Duration::from_millis(50)).await;
        a.armed.store(true, Ordering::SeqCst);
        a.put(&hit(), 1).await;
    }
    let mut heard = Vec::new();
    while let Ok(Some(frame)) = tokio::time::timeout(Duration::from_millis(100), conn.recv()).await
    {
        if let Frame::Data { op, call_gen, .. } = frame {
            heard.push((op, call_gen));
        }
    }
    let at = format!("{lost:?}, in the scan {in_the_scan}");
    assert!(!a.armed.load(Ordering::SeqCst), "{at}: the entry was lost once");
    assert_eq!(heard.last(), Some(&(Op::Put, 2)), "{at}: the later write goes, {heard:?}");
    assert!(!a.store.unbacked(&hit()), "{at}: the call keeps its backup");
}

#[tokio::test(start_paused = true)]
async fn a_call_written_again_as_the_read_of_its_entry_panics_keeps_its_backup() {
    for in_the_scan in [true, false] {
        keeps_its_backup(Lost::InTheRead, in_the_scan).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_call_written_again_as_its_frame_is_refused_keeps_its_backup() {
    for in_the_scan in [true, false] {
        keeps_its_backup(Lost::InTheSend, in_the_scan).await;
    }
}
