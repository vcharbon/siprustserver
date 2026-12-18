//! [`Fault`] — the faults a [`SimulatedReplicationNetwork`] injects.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

#[cfg(doc)]
use super::super::{AcceptError, ConnectError, SendError};
use super::{Link, LinkRate, Pair, SimulatedReplicationNetwork};

/// A directed connection fault, keyed by `(src, dst)` direction or by endpoint.
///
/// Set on the [`SimulatedReplicationNetwork`] builder before the fabric is
/// shared, or applied to a live fabric. `delay`/`stall`/`cut` are **directed**
/// (apply to `src → dst`); `partition`/`heal` are **bidirectional** (both
/// directions between two endpoints). `reconnect` is not a fault — it is just
/// a fresh `connect` succeeding once any `cut`/partition on the pair is cleared.
///
/// A directed fault whose `src` and `dst` are both **declared endpoints**
/// ([`declare_endpoint`](SimulatedReplicationNetwork::declare_endpoint)) is a
/// node fault: it applies to every stream between the two nodes, present and
/// future, in that direction — the streams either node's puller opened from an
/// ephemeral local included. Any other pair is one wire direction, literally.
#[derive(Clone, Debug)]
pub enum Fault {
    /// Raise the transit delay `src → dst` (coerced to `>= 1 ms`). A frame
    /// stamped after the fault (the delivery actor stamps at its next poll)
    /// waits the new delay; one already stamped keeps its deadline.
    Delay {
        /// Source endpoint of the directed connection.
        src: SocketAddr,
        /// Destination endpoint of the directed connection.
        dst: SocketAddr,
        /// New transit delay in milliseconds.
        ms: u64,
    },
    /// Carry `src → dst` at `rate`, as a slow link does (see the module docs'
    /// Link rate): a frame's bytes leave behind every byte queued before them
    /// and the frame lands its transit delay after its last byte left, so
    /// frames sent together arrive spread by their sizes. Between declared
    /// endpoints every stream in that direction shares the one link. Governs
    /// the frames sent after it; lifted by a [`Fault::Heal`].
    Rate {
        /// Source endpoint.
        src: SocketAddr,
        /// Destination endpoint.
        dst: SocketAddr,
        /// The direction's byte rate and the sender's buffer.
        rate: LinkRate,
    },
    /// Pause delivery on `src → dst`: the staging queue grows, nothing is
    /// delivered, until a matching [`Fault::Resume`].
    Stall {
        /// Source endpoint.
        src: SocketAddr,
        /// Destination endpoint.
        dst: SocketAddr,
    },
    /// Pause what `src`'s listener serves toward `dst`, between two declared
    /// endpoints: the frames on the streams `dst`'s pullers opened to `src`
    /// are held, buffered in order until a [`Fault::Resume`] or
    /// [`Fault::Heal`]. Every other wire between the two runs: `dst`'s pull
    /// requests still reach `src`, and the streams `src`'s pullers open to
    /// `dst` carry both directions.
    StallServed {
        /// The declared endpoint whose listener's frames are held.
        src: SocketAddr,
        /// The declared endpoint whose pullers read them.
        dst: SocketAddr,
    },
    /// Resume a paused direction: a [`Fault::Stall`] (node or wire), a
    /// [`Fault::StallServed`] and a [`Fault::Block`] (wire only) alike;
    /// buffered frames flush in order.
    Resume {
        /// Source endpoint.
        src: SocketAddr,
        /// Destination endpoint.
        dst: SocketAddr,
    },
    /// Cut `src → dst` now: in-flight + future sends on live connections of
    /// that direction fail; their `recv` yields `None`. Between declared
    /// endpoints the cut outlives the streams it closes — a stream reopened
    /// under it dies as soon as it is attributed — until a [`Fault::Heal`].
    Cut {
        /// Source endpoint.
        src: SocketAddr,
        /// Destination endpoint.
        dst: SocketAddr,
    },
    /// Partition two endpoints: hold delivery in **both** directions (frames
    /// buffer in order and flush on [`Fault::Heal`]) and refuse new `connect`s
    /// between them until then. The streams the two nodes' pullers opened
    /// from ephemeral locals are held too, at their next delivery.
    Partition {
        /// One endpoint.
        a: SocketAddr,
        /// The other endpoint.
        b: SocketAddr,
    },
    /// Heal a partition: clear the block so a fresh `connect` succeeds, and
    /// clear every node fault between the two endpoints, both directions, and
    /// a [`Fault::BlackHole`] on either. A connection the partition cut stays
    /// dead; a fresh one starts on a clean wire state. Held streams between
    /// the two flush now, in order.
    Heal {
        /// One endpoint.
        a: SocketAddr,
        /// The other endpoint.
        b: SocketAddr,
    },
    /// Arm buffer-overflow → drop-subscriber on `src → dst`: when the bounded
    /// inbound buffer is full, the delivery actor cuts the connection instead
    /// of awaiting space (the "buffer-full → drop subscriber → reconnect"
    /// scenario).
    DropOnOverflow {
        /// Source endpoint.
        src: SocketAddr,
        /// Destination endpoint.
        dst: SocketAddr,
    },
    /// **Black-hole** `src → dst`: the peer stops pulling, so the application
    /// `send` BLOCKS once the in-flight window is full — modelling a TCP sender
    /// stuck on a full socket buffer with a dead reader. No error, no close:
    /// `send` simply never completes until the peer drains (its `recv` releases a
    /// window slot), the block is cleared by [`Fault::Resume`], or the direction
    /// is later [`Cut`](Fault::Cut)/[`ErrorAfter`](Fault::ErrorAfter). This is the
    /// half-open / hung-peer case that a clean `Cut` (immediate close) does not
    /// cover. Arming it only makes a later `send` park once the window fills.
    Block {
        /// Source endpoint.
        src: SocketAddr,
        /// Destination endpoint.
        dst: SocketAddr,
    },
    /// **Network error after a delay** on `src → dst`: after `ms` elapse, an
    /// established `send` returns [`SendError::Io`], the delivery actor tears the
    /// inbound down (`recv` → `None`, an idle connection included), and a fresh
    /// [`connect_from`] on this pair is rejected with [`ConnectError::Io`] — modelling a reset (ECONNRESET)
    /// some time into the connection's life, distinct from a clean `Cut`.
    ///
    /// [`connect_from`]: SimulatedReplicationNetwork::connect_from
    ErrorAfter {
        /// Source endpoint.
        src: SocketAddr,
        /// Destination endpoint.
        dst: SocketAddr,
        /// Delay before the error fires, in milliseconds.
        ms: u64,
    },
    /// **Black-hole** the address `dst`: every `connect` to it from now on
    /// waits with no answer, neither refused nor established, until a
    /// [`Fault::Heal`] names `dst` (then it proceeds as an ordinary connect).
    /// Streams already open to `dst` are untouched.
    BlackHole {
        /// The address that answers no connect.
        dst: SocketAddr,
    },
    /// The listener at `local` fails its next `count` accepts with
    /// [`AcceptError::Io`], as a process out of descriptors does; the
    /// connections waiting meanwhile stay queued for the accepts after.
    AcceptErrors {
        /// The listen address whose accepts fail.
        local: SocketAddr,
        /// How many accepts fail.
        count: usize,
    },
    /// The process of the node listening at `node` dies: every wire it
    /// sends on, from its listen address or a puller's ephemeral local, dies
    /// now with what it holds in transit, so its peers receive no frame of
    /// it after the fault and read each of its streams ended. Applied before
    /// the node's connections drop, while their ephemerals are still
    /// attributed to it. A stream opened later, by a restart listening at
    /// `node` included, starts clean.
    Crash {
        /// The listen address of the node whose process dies.
        node: SocketAddr,
    },
}

impl SimulatedReplicationNetwork {
    /// Install one fault. A directed fault between two declared endpoints
    /// lands in the node-fault overlay (see the module docs); any other
    /// directed fault edits its wire direction, pre-seeding the state of a
    /// not-yet-connected one so the next `connect` inherits it.
    ///
    /// May be called before or after the fabric is shared — all state is behind
    /// interior mutability, so a fault flips the **live** actor's flags.
    pub fn apply_fault(&self, fault: Fault) {
        let sh = &self.shared;
        let node_pair = |src, dst| sh.is_declared(src) && sh.is_declared(dst);
        match fault {
            Fault::Delay { src, dst, ms } if node_pair(src, dst) => {
                sh.edit_node_fault(src, dst, |n| n.delay_ms = Some(ms.max(1)));
            }
            Fault::Delay { src, dst, ms } => {
                sh.dir(src, dst).delay_ms.store(ms.max(1), Ordering::SeqCst);
            }
            Fault::Rate { src, dst, rate } if node_pair(src, dst) => {
                sh.node_links.lock().unwrap().insert((src, dst), Arc::new(Link::new(rate)));
            }
            Fault::Rate { src, dst, rate } => {
                *sh.dir(src, dst).link.lock().unwrap() = Some(Arc::new(Link::new(rate)));
            }
            Fault::Stall { src, dst } if node_pair(src, dst) => {
                sh.edit_node_fault(src, dst, |n| n.stalled = true);
            }
            Fault::Stall { src, dst } => {
                sh.dir(src, dst).stalled.store(true, Ordering::SeqCst);
            }
            Fault::StallServed { src, dst } => {
                sh.edit_node_fault(src, dst, |n| n.served_stalled = true);
            }
            Fault::Resume { src, dst } => {
                if node_pair(src, dst) {
                    sh.edit_node_fault(src, dst, |n| {
                        n.stalled = false;
                        n.served_stalled = false;
                    });
                } else {
                    let d = sh.dir(src, dst);
                    d.stalled.store(false, Ordering::SeqCst);
                    d.block.store(false, Ordering::SeqCst);
                    d.wake.notify_waiters();
                }
            }
            Fault::Cut { src, dst } if node_pair(src, dst) => {
                sh.edit_node_fault(src, dst, |n| n.cut = true);
            }
            Fault::Cut { src, dst } => {
                let d = sh.dir(src, dst);
                d.cut.store(true, Ordering::SeqCst);
                d.wake.notify_waiters();
            }
            Fault::Partition { a, b } => {
                {
                    let mut p = sh.partitions.lock().unwrap();
                    p.insert((a, b));
                    p.insert((b, a));
                }
                for (s, d) in [(a, b), (b, a)] {
                    let st = sh.dir(s, d);
                    st.cut.store(true, Ordering::SeqCst);
                    st.wake.notify_waiters();
                }
                sh.wake_all();
            }
            Fault::Heal { a, b } => {
                {
                    let mut p = sh.partitions.lock().unwrap();
                    p.remove(&(a, b));
                    p.remove(&(b, a));
                    let mut ds = sh.dir_state.lock().unwrap();
                    ds.remove(&(a, b));
                    ds.remove(&(b, a));
                    let mut nf = sh.node_faults.lock().unwrap();
                    nf.remove(&(a, b));
                    nf.remove(&(b, a));
                    let mut links = sh.node_links.lock().unwrap();
                    links.remove(&(a, b));
                    links.remove(&(b, a));
                    let mut holes = sh.black_holes.lock().unwrap();
                    holes.remove(&a);
                    holes.remove(&b);
                }
                sh.black_hole_lifted.notify_waiters();
                sh.wake_all();
            }
            Fault::DropOnOverflow { src, dst } => {
                sh.drop_on_overflow_pairs.lock().unwrap().insert((src, dst));
                sh.dir(src, dst).drop_on_overflow.store(true, Ordering::SeqCst);
            }
            Fault::Block { src, dst } => {
                sh.dir(src, dst).block.store(true, Ordering::SeqCst);
            }
            Fault::ErrorAfter { src, dst, ms } => {
                let d = sh.dir(src, dst);
                let at = tokio::time::Instant::now() + Duration::from_millis(ms);
                *d.error_at.lock().unwrap() = Some(at);
                let d2 = d.clone();
                tokio::spawn(async move {
                    tokio::time::sleep_until(at).await;
                    d2.errored.store(true, Ordering::SeqCst);
                    d2.wake.notify_waiters();
                });
            }
            Fault::BlackHole { dst } => {
                sh.black_holes.lock().unwrap().insert(dst);
            }
            Fault::Crash { node } => {
                let pairs: Vec<Pair> = sh.dir_state.lock().unwrap().keys().copied().collect();
                for pair in pairs.into_iter().filter(|&(src, _)| sh.owner(src) == node) {
                    let wire = sh.dir_state.lock().unwrap().remove(&pair);
                    if let Some(wire) = wire {
                        wire.cut.store(true, Ordering::SeqCst);
                        wire.wake.notify_waiters();
                    }
                }
            }
            Fault::AcceptErrors { local, count } => {
                sh.accept_errors.lock().unwrap().insert(local, count);
            }
        }
    }

    /// Builder form of [`apply_fault`](Self::apply_fault).
    pub fn with_fault(self, fault: Fault) -> Self {
        self.apply_fault(fault);
        self
    }
}
