//! A worker's CDR records across its incarnations, and the sink each
//! incarnation writes them through, closed at its exit as a worker's
//! buffered sink closes (`b2bua::cdr::BufferedCdrWriter`): once the close
//! began, a record written is counted dropped and never reaches the records.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::time::Instant;

use b2bua::cdr::{CdrRecord, CdrWriter, InMemoryCdrWriter};
use call::Call;

use super::super::ReplicatedB2buaSut;

/// A worker's CDR records, and the records its incarnations wrote once their
/// sink's close began, dropped.
#[derive(Clone, Default)]
pub(crate) struct NodeCdr {
    records: InMemoryCdrWriter,
    dropped: Arc<AtomicU64>,
}

impl NodeCdr {
    /// The records written.
    pub(crate) fn snapshot(&self) -> Vec<CdrRecord> {
        self.records.snapshot()
    }

    /// The sink a new incarnation writes through, open.
    pub(crate) fn incarnation_sink(&self) -> ClosingCdr {
        ClosingCdr { node: self.clone(), closed: AtomicBool::new(false) }
    }
}

/// One incarnation's sink over its worker's records.
pub(crate) struct ClosingCdr {
    node: NodeCdr,
    closed: AtomicBool,
}

#[async_trait]
impl CdrWriter for ClosingCdr {
    async fn write(&self, call: &Call, terminated_at: i64) {
        if self.closed.load(Ordering::SeqCst) {
            self.node.dropped.fetch_add(1, Ordering::SeqCst);
            return;
        }
        self.node.records.write(call, terminated_at).await;
    }

    async fn read_all(&self) -> Vec<CdrRecord> {
        self.node.records.read_all().await
    }

    async fn close(&self, _deadline: Instant) {
        self.closed.store(true, Ordering::SeqCst);
    }

    fn closing(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

impl ReplicatedB2buaSut {
    /// The records its incarnations wrote once their sink's close began,
    /// dropped as a worker's sink drops them.
    pub fn cdrs_dropped_at_close(&self) -> u64 {
        self.cdr.dropped.load(Ordering::SeqCst)
    }
}
