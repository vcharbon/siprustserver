//! The drain: a sub-log's due entries as [`Frame::Data`], bodies read live at
//! send time with the changelog lock dropped (ADR-0011 X8).

use repl_net::frame::{Frame, Op, Partition, Watermark};

use super::source::read_behind_a_boundary;
use super::{BodySource, Changelog, DeleteStated, Due};
use crate::store::{locked, PartitionRole, REPLICA_CHANGELOG};

/// What one drain took of a sub-log.
#[derive(Debug, Default)]
pub struct Drained {
    /// The frames due, ascending.
    pub frames: Vec<Frame>,
    /// How many entries were due, a frame drawn or not.
    pub taken: usize,
    /// The position of the last of them, which the next drain resumes from and a
    /// `Noop` states: never a head read apart, a write landing behind the drain's
    /// snapshot being below it, so no later drain would carry it.
    pub through: Option<Watermark>,
    /// The calls whose entry's read panicked, each with the position of that
    /// entry: no frame states them.
    pub lost: Vec<(String, Watermark)>,
}

impl Changelog {
    /// The frames of [`drain`](Self::drain).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub async fn drain_since(
        &self,
        peer: &str,
        partition: Partition,
        since: Watermark,
        limit: usize,
        source: &dyn BodySource,
        role: PartitionRole,
        primary: &str,
    ) -> Vec<Frame> {
        self.drain(peer, partition, since, limit, source, role, primary).await.frames
    }

    /// Drain a `(peer, partition)` sub-log's entries with `counter > since.counter`
    /// (or **all** when `since.gen < self.gen` — the cold/bootstrap case),
    /// ascending, **capped at `limit`**, as [`Frame::Data`]. Bodies are read
    /// **live** from `source` with the changelog lock **dropped**.
    ///
    /// `role`/`primary` locate the body in the store's keyspace (fixed by the
    /// flow: `Pri` ⇒ `(Backup, caller)`, `Bak` ⇒ `(Primary, self)`). A `Delete`
    /// ref or a vanished body yields `Frame::Data{ op: Delete, body: None, .. }`,
    /// carrying the answer the ref's tombstone states. A read that panics costs
    /// its own entry only (ADR-0051 §5).
    #[allow(clippy::too_many_arguments)]
    pub async fn drain(
        &self,
        peer: &str,
        partition: Partition,
        since: Watermark,
        limit: usize,
        source: &dyn BodySource,
        role: PartitionRole,
        primary: &str,
    ) -> Drained {
        // Brief lock: snapshot the due entries, then DROP the guard before any
        // body read/await.
        let due: Vec<Due> = {
            let mut inner = locked(&self.inner, REPLICA_CHANGELOG);
            let Some(log) = inner.peers.get_mut(peer) else {
                return Drained::default();
            };
            let cold = since.gen < self.gen;
            log.sub_mut(partition).due(since.counter, cold, limit)
        };

        let taken = due.len();
        let through = due.last().map(|last| Watermark::new(self.gen, last.counter));
        let mut lost = Vec::new();
        let mut frames = Vec::with_capacity(taken);
        for Due { counter, call_ref, op, stated, incarnation } in due {
            let at = Watermark::new(self.gen, counter);
            if op == Op::Delete {
                frames.push(delete_frame(at, partition, call_ref, stated, incarnation));
                continue;
            }
            // Body read at send time — lock already dropped. The frame is
            // stamped at send time, in the frame of the body's instants, so the
            // receiver re-anchors them against the clock that wrote them.
            let read = read_behind_a_boundary(source, role, primary, &call_ref).await;
            let Ok(entry) = read else {
                lost.push((call_ref, at));
                continue;
            };
            match entry {
                Some((body, meta)) => frames.push(Frame::Data {
                    at,
                    op: Op::Put,
                    partition,
                    call_ref,
                    call_gen: meta.call_gen,
                    call_bgen: meta.call_bgen,
                    body_ttl_ms: meta.body_ttl_ms,
                    origin_now_ms: meta.origin_now_ms(self.clock.now_ms()),
                    indexes: meta.indexes,
                    body: Some(body),
                    answered: meta.answered,
                    incarnation: meta.incarnation,
                    discharged: false,
                }),
                // Gone between snapshot and read: a delete recorded since then
                // has an entry of its own and drains with its own answer; any
                // other loss (an expired body) goes out as a delete stating
                // what the entry states now.
                None => match self.current(peer, partition, &call_ref) {
                    Some((Op::Delete, _)) => {}
                    current => {
                        let stated = current.map(|(_, stated)| stated).unwrap_or_default();
                        frames.push(delete_frame(at, partition, call_ref, stated, None));
                    }
                },
            }
        }
        Drained { frames, taken, through, lost }
    }

    /// The op and statement `call_ref`'s entry holds now, `None` when it has
    /// none.
    fn current(
        &self,
        peer: &str,
        partition: Partition,
        call_ref: &str,
    ) -> Option<(Op, DeleteStated)> {
        let inner = locked(&self.inner, REPLICA_CHANGELOG);
        let st = inner.peers.get(peer)?.sub(partition).by_ref.get(call_ref)?;
        Some((st.op, st.stated))
    }
}

/// Build a `Delete` `Data` frame (nil body, zero meta) at `at`/`partition`,
/// stating `stated` (ADR-0031 D3, ADR-0057 §6) and naming the incarnation it
/// removed.
///
/// `origin_now_ms` is `0`: a delete carries no re-anchorable timers, so the
/// receiver-side skew offset is never read for it.
fn delete_frame(
    at: Watermark,
    partition: Partition,
    call_ref: String,
    stated: DeleteStated,
    incarnation: Option<String>,
) -> Frame {
    Frame::Data {
        at,
        op: Op::Delete,
        partition,
        call_ref,
        call_gen: 0,
        call_bgen: 0,
        body_ttl_ms: 0,
        origin_now_ms: 0,
        indexes: Vec::new(),
        body: None,
        answered: stated.answered,
        incarnation,
        discharged: stated.discharged,
    }
}
