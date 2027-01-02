//! The replication-fabric fault verbs of [`FailoverHarness`]: each names
//! workers by ordinal and reaches every stream between their current
//! incarnations.

use std::net::SocketAddr;

use repl_net_testkit::{Fault, LinkRate};

use super::FailoverHarness;

impl FailoverHarness {
    /// The replication listen address of `ordinal`'s current incarnation — the
    /// one the cluster's resolver hands out, so a fault names the node that is
    /// serving now, a replacement included.
    fn repl_listen(&self, ordinal: &str) -> SocketAddr {
        self.repl_resolver.listen_of(ordinal).unwrap_or_else(|| {
            panic!("{ordinal} has no replication listen address in the cluster's resolver")
        })
    }

    /// Partition two workers on the repl fabric, both directions and for every
    /// stream between them — the ones their pullers already opened, and any they
    /// try to open while the cut lasts. The fabric attributes each stream to
    /// the node that opened it (at `connect`, through the node's own handle)
    /// and holds delivery on the owner pair; a connect across the cut
    /// fails as one whose packets are dropped, never as one refused: a
    /// reconnect from a fresh ephemeral local does not slip through, the
    /// puller never reads the peer as reached, nor its process as gone. A held
    /// direction buffers in order and flushes on [`heal`](Self::heal). Names
    /// each ordinal's current incarnation. Marker.
    pub fn partition(&mut self, a: &str, b: &str) {
        self.tamper();
        let (aa, ba) = (self.repl_listen(a), self.repl_listen(b));
        self.repl_sim.apply_fault(Fault::Partition { a: aa, b: ba });
        self.mark(a, Some(b), "partition", "");
    }

    /// Delay delivery by `ms` on every replication stream from `from` to `to`,
    /// present and future, in that direction — the frames `from`'s listener
    /// serves down the streams `to`'s pullers opened, and the ones `from`'s own
    /// pullers send up to `to`. A flush `from` writes lands on `to` no earlier
    /// than `ms` after it left; a stream `to` reopens later inherits the delay.
    /// Names each ordinal's current incarnation; lifted by
    /// [`heal`](Self::heal). The run is tampered only once the round trip
    /// between the two workers passes 90 % of the sync cap
    /// ([`Tampering`](crate::windows::tier::Tampering)): below it, the tier
    /// is the one the cap hits measure. Marker.
    pub fn delay(&mut self, from: &str, to: &str, ms: u64) {
        self.harness.tampering.delay(from, to, ms);
        let (src, dst) = (self.repl_listen(from), self.repl_listen(to));
        self.repl_sim.apply_fault(Fault::Delay { src, dst, ms });
        self.mark(from, Some(to), "delay", &format!("{ms}ms on {src} → {dst}"));
    }

    /// Carry every replication stream from `from` to `to`, present and future,
    /// in that direction, at `bytes_per_sec` each, as a slow link does: a
    /// frame lands its transit delay after its last byte left, behind
    /// every byte queued before it, so frames a node sends together land
    /// spread by their sizes. The sender's buffer is unbounded: no send
    /// waits, only arrivals spread. Names each ordinal's current incarnation;
    /// lifted by [`heal`](Self::heal). Tampers the run. Marker.
    pub fn rate(&mut self, from: &str, to: &str, bytes_per_sec: u64) {
        self.tamper();
        let (src, dst) = (self.repl_listen(from), self.repl_listen(to));
        let rate = LinkRate { bytes_per_sec, buffer_bytes: u64::MAX };
        self.repl_sim.apply_fault(Fault::Rate { src, dst, rate });
        self.mark(from, Some(to), "rate", &format!("{bytes_per_sec} B/s on {src} → {dst}"));
    }

    /// Hold delivery on every replication stream from `from` to `to`, present
    /// and future, in that direction: nothing `from` sends reaches `to`, and
    /// nothing closes — a silent peer. What is held flushes in order on
    /// [`resume`](Self::resume) or [`heal`](Self::heal). Names each ordinal's
    /// current incarnation. Marker.
    pub fn stall(&mut self, from: &str, to: &str) {
        self.tamper();
        let (src, dst) = (self.repl_listen(from), self.repl_listen(to));
        self.repl_sim.apply_fault(Fault::Stall { src, dst });
        self.mark(from, Some(to), "stall", &format!("{src} → {dst} held"));
    }

    /// Hold the writes `from` serves to `to`: the frames `from`'s listener
    /// serves down the streams `to`'s pullers opened, present and future.
    /// `to`'s pull requests still reach `from`, and `from`'s pullers stream
    /// from `to` both ways, so `to`'s writes reach `from` while none of
    /// `from`'s reach `to`. What is held flushes in order on
    /// [`resume`](Self::resume) or [`heal`](Self::heal). Names each ordinal's
    /// current incarnation. Marker.
    pub fn hold_writes(&mut self, from: &str, to: &str) {
        self.tamper();
        let (src, dst) = (self.repl_listen(from), self.repl_listen(to));
        self.repl_sim.apply_fault(Fault::StallServed { src, dst });
        self.mark(from, Some(to), "hold-writes", &format!("{src} → {dst} served frames held"));
    }

    /// Close every replication stream between two workers, both directions,
    /// as a reset does: each end reads its stream ended. A stream either
    /// opens while the cut lasts dies as soon as it is attributed, until
    /// [`heal`](Self::heal). Names each ordinal's current incarnation. Marker.
    pub fn cut_streams(&mut self, a: &str, b: &str) {
        self.tamper();
        let (aa, ba) = (self.repl_listen(a), self.repl_listen(b));
        self.repl_sim.apply_fault(Fault::Cut { src: aa, dst: ba });
        self.repl_sim.apply_fault(Fault::Cut { src: ba, dst: aa });
        self.mark(a, Some(b), "cut", "every stream closed");
    }

    /// Answer no connect to `ordinal`'s replication listen address, as a host
    /// that answers nothing does: a connect to it neither succeeds nor fails
    /// until a [`heal`](Self::heal) naming the ordinal. Streams already open
    /// are untouched. Names its current incarnation. Marker.
    pub fn black_hole(&mut self, ordinal: &str) {
        self.tamper();
        let dst = self.repl_listen(ordinal);
        self.repl_sim.apply_fault(Fault::BlackHole { dst });
        self.mark(ordinal, None, "black-hole", &format!("{dst} answers no connect"));
    }

    /// Whatever goes between the machine of `ordinal`, at `at`, and `peer` or the `proxy` is
    /// lost from now on, and no connect to it is answered: it is about to die, so the run
    /// is not tampered with. Names each ordinal's current incarnation. Marker.
    pub fn fall_silent(
        &mut self,
        ordinal: &str,
        peer: &str,
        (at, proxy): (SocketAddr, SocketAddr),
    ) {
        let (dst, src) = (self.repl_listen(ordinal), self.repl_listen(peer));
        for silent in [
            Fault::Stall { src, dst },
            Fault::Stall { src: dst, dst: src },
            Fault::BlackHole { dst },
        ] {
            self.repl_sim.apply_fault(silent);
        }
        self.silence_link(at, proxy);
        self.mark(ordinal, Some(peer), "crash", "its machine vanished");
    }

    /// Fail every lookup of `ordinal`'s replication address, as a DNS outage
    /// does: each node's resolver finds no address for it, so a puller
    /// connects only to the address an earlier lookup found, while its
    /// listener answers at its address and streams already open are
    /// untouched. Lifted by
    /// [`restore_lookups`](Self::restore_lookups), never by a heal. Marker.
    pub fn fail_lookups(&mut self, ordinal: &str) {
        self.tamper();
        self.repl_resolver.set_failing(ordinal, true);
        self.mark(ordinal, None, "lookups-fail", "its replication address resolves to none");
    }

    /// Lift a [`fail_lookups`](Self::fail_lookups) on `ordinal`. Marker.
    pub fn restore_lookups(&mut self, ordinal: &str) {
        self.repl_resolver.set_failing(ordinal, false);
        self.mark(ordinal, None, "lookups-restored", "its replication address resolves");
    }

    /// Resolve `ordinal`'s replication address to `onto`'s listener from now
    /// on, as a name record left stale once another worker took the address
    /// does: a puller pulling `ordinal` connects to `onto`. A later fault
    /// naming `ordinal` reaches `onto`'s listener. Marker.
    pub fn readdress(&mut self, ordinal: &str, onto: &str) {
        self.tamper();
        let addr = self.repl_listen(onto);
        self.repl_resolver.point(ordinal, addr);
        self.mark(ordinal, Some(onto), "readdress", &format!("{ordinal} resolves to {addr}"));
    }

    /// Lift a [`stall`](Self::stall) from `from` to `to`: every held stream
    /// still open flushes in order. Marker.
    pub fn resume(&mut self, from: &str, to: &str) {
        let (src, dst) = (self.repl_listen(from), self.repl_listen(to));
        self.repl_sim.apply_fault(Fault::Resume { src, dst });
        self.mark(from, Some(to), "resume", &format!("{src} → {dst} flowing"));
    }

    /// Heal the repl fabric between two workers: unblock `connect`, lift every
    /// directed fault between them ([`delay`](Self::delay) included) and
    /// release every held stream, which flushes what buffered while the cut
    /// lasted, in order. Reaches every incarnation of each ordinal, so a fault
    /// named before a replacement came up is lifted with the others. Marker.
    pub fn heal(&mut self, a: &str, b: &str) {
        self.harness.tampering.heal(a, b);
        for aa in self.repl_listens(a) {
            for ba in self.repl_listens(b) {
                self.repl_sim.apply_fault(Fault::Heal { a: aa, b: ba });
            }
        }
        self.mark(a, Some(b), "heal", "");
    }

    /// The replication listen address of every incarnation `ordinal` has had.
    fn repl_listens(&self, ordinal: &str) -> Vec<SocketAddr> {
        let mut listens = self.views.repl_addrs_of(ordinal);
        listens.push(self.repl_listen(ordinal));
        listens.sort();
        listens.dedup();
        listens
    }
}
