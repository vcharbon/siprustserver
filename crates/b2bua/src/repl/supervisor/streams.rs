//! The streams this node pulls from a peer, as the router reads them: a
//! proxy's dead verdict on the peer is confirmed by this node's own Backup
//! flow from it (ADR-0047 D1).

use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use super::super::puller::Attempt;
use super::{PullerStatus, ReplicationSupervisor};

/// What the one connect a down stream makes at a verdict found.
enum Reconnect {
    /// A frame from the peer arrived after the verdict.
    Heard,
    /// The connect failed, or the puller ended: the peer reads dead.
    Failed,
    /// The peer took the connection: its stream is open.
    Open,
    /// No address was found for the peer and none was kept: nothing was
    /// tried, and nothing is read of it.
    Unresolved,
}

impl ReplicationSupervisor {
    /// Whether the **Reclaim** puller is currently running (not Parked) for `peer`.
    pub fn is_running(&self, peer: &str) -> bool {
        self.inner.peers().get(peer).map(|e| e.reclaim.status_rx.is_some()).unwrap_or(false)
    }

    /// Whether this node's Backup flow from `peer` confirms a dead verdict
    /// taken at `since` on the incarnation it streams then: `false` once a
    /// frame of that incarnation arrives after `since`, the peer speaking for
    /// itself, or a write of another generation, the restarted peer holding
    /// its calls again. Another generation's frame that writes nothing confirms
    /// it: a takeover copy made then meets that peer's reclaim write
    /// (ADR-0047 D7).
    ///
    /// A `Noop` stating a router age past [`ROUTER_AGE_BOUND`](crate::repl::ROUTER_AGE_BOUND) speaks for no
    /// one: it is no frame here.
    ///
    /// - An open stream is waited on until it ends; one still open a tick past
    ///   the silence bound refutes the verdict when nothing arrived on it, so a
    ///   silent stream's idle end at the bound always comes first, and
    ///   confirms it when only such `Noop`s did: the peer's router is stuck.
    /// - A stream down or reconnecting at the verdict, or ended since with no
    ///   such frame, asks the puller for one connect at once, skipping the
    ///   backoff, bounded by the connect bound: a connect refused or run out
    ///   confirms it; one the peer takes opens a stream, read as an open one.
    ///   A lookup that finds no address falls back on the address kept; with
    ///   none kept, the connect bound runs out with nothing tried, and that
    ///   never confirms it.
    /// - No Backup puller running, parked or replaced meanwhile, confirms it.
    pub async fn confirms_dead(&self, peer: &str, since: Instant) -> bool {
        self.confirms(peer, since, |s| s.last_frame_gen).await
    }

    /// [`confirms_dead`](Self::confirms_dead), for the incarnation whose
    /// writes the flow last carried, the one holding the calls this node backs
    /// for `peer`: a restarted peer that has written nothing yet holds none of
    /// them, and its frames confirm it.
    pub async fn confirms_writer_dead(&self, peer: &str, since: Instant) -> bool {
        self.confirms(peer, since, |s| s.last_write_gen.or(s.last_frame_gen)).await
    }

    /// The incarnation generation whose writes this node's Backup flow from
    /// `peer` last carried; `None` before its first write or for a flow not
    /// running.
    pub fn written_generation(&self, peer: &str) -> Option<u64> {
        let peers = self.inner.peers();
        let rx = peers.get(peer)?.backup.status_rx.as_ref()?;
        let status = rx.borrow();
        status.last_write_gen.or(status.last_frame_gen)
    }

    /// Whether the Backup flow from `peer` confirms dead, from `since`, the
    /// incarnation `named` reads off its status then (module doc of
    /// [`confirms_dead`](Self::confirms_dead)).
    async fn confirms(
        &self,
        peer: &str,
        since: Instant,
        named: impl Fn(&PullerStatus) -> Option<u64>,
    ) -> bool {
        let flow = self.inner.peers().get(peer).and_then(|e| {
            let rx = e.backup.status_rx.clone()?;
            Some((rx, e.backup.connect_now.clone()))
        });
        let Some((mut rx, connect_now)) = flow else { return true };
        let read = Reading { since, gen: named(&rx.borrow()) };
        let streaming = rx.borrow().streaming;
        if streaming {
            match self.open_ends_unheard(&mut rx, read).await {
                Open::Heard => return false,
                Open::Stuck => return true,
                Open::Ended => {}
            }
        }
        let Some(connect_now) = connect_now else { return true };
        let attempt = connect_now.ask();
        let reconnect = tokio::select! {
            attempt = attempt => match attempt {
                Ok(Attempt::Connected) => Reconnect::Open,
                Ok(Attempt::Unresolved) => Reconnect::Unresolved,
                Ok(Attempt::Failed) | Err(_) => Reconnect::Failed,
            },
            status = rx.wait_for(|s| s.streaming || read.decided(s)) => match status {
                Ok(status) if read.heard(&status) => Reconnect::Heard,
                Ok(status) if read.another(&status) => Reconnect::Failed,
                Ok(_) => Reconnect::Open,
                Err(_) => Reconnect::Failed,
            },
        };
        // A frame on a stream that opened and ended meanwhile still speaks for
        // the peer.
        match reconnect {
            Reconnect::Failed if read.heard(&rx.borrow()) => false,
            Reconnect::Heard | Reconnect::Unresolved => false,
            Reconnect::Failed => true,
            Reconnect::Open => self.open_ends_unheard(&mut rx, read).await != Open::Heard,
        }
    }

    /// How the open stream `rx` reports answers `read`, waited on a tick past
    /// the silence bound of this node's running time.
    async fn open_ends_unheard(
        &self,
        rx: &mut watch::Receiver<PullerStatus>,
        read: Reading,
    ) -> Open {
        let bound = self.silence_bound() + SILENCE_TICK;
        let from = Instant::now();
        let ended = tokio::select! {
            ended = ends_unheard(rx, read) => Some(ended),
            () = self.inner.awake.ran_for(from, bound) => None,
        };
        match ended {
            Some(true) => Open::Ended,
            Some(false) => Open::Heard,
            None if rx.borrow().last_frame_at.is_some_and(|at| at > read.since) => Open::Stuck,
            None => Open::Heard,
        }
    }

    /// Whether a frame from `peer` arrived on the Backup flow after `since`,
    /// a `Noop` stating a router age past [`ROUTER_AGE_BOUND`](crate::repl::ROUTER_AGE_BOUND) not counted.
    /// Pure read; `false` for a peer this node pulls no Backup flow from.
    pub fn heard_from_since(&self, peer: &str, since: Instant) -> bool {
        self.inner
            .peers()
            .get(peer)
            .and_then(|e| e.backup.status_rx.as_ref())
            .is_some_and(|rx| rx.borrow().last_live_frame_at.is_some_and(|at| at > since))
    }

    /// Whether the last connect of the Backup flow from `peer` began at
    /// `since` or after and was refused: whatever process was at `peer`'s
    /// address at `since` is gone, and every frame the flow held of it is
    /// applied. Pure read.
    pub fn refused_since(&self, peer: &str, since: Instant) -> bool {
        self.inner
            .peers()
            .get(peer)
            .and_then(|e| e.backup.status_rx.as_ref())
            .is_some_and(|rx| is_refused_since(&rx.borrow(), since))
    }

    /// Resolves once [`refused_since`](Self::refused_since) holds, asking the
    /// flow for a connect begun since `since`: one serves all who wait, and
    /// they are made one at a time, a backoff floor apart. Never where the
    /// peer's machine answers nothing, a process takes the connection, or no
    /// Backup flow from `peer` runs.
    pub async fn until_refused_since(&self, peer: &str, since: Instant) {
        let flow = self
            .inner
            .peers()
            .get(peer)
            .and_then(|e| Some((e.backup.status_rx.clone()?, e.backup.connect_now.clone()?)));
        let Some((mut rx, connect_now)) = flow else { return std::future::pending().await };
        connect_now.want(since);
        if rx.wait_for(|status| is_refused_since(status, since)).await.is_err() {
            std::future::pending().await
        }
    }

    /// Where the peers take SIP, from now on.
    pub fn set_peer_sip(&self, peer_sip: super::super::PeerSip) {
        *crate::poison::locked(&self.inner.peer_sip, crate::poison::SUPERVISOR_WIRING) = peer_sip;
    }

    /// The SIP address of `peer`, by its Backup flow's last stream where the
    /// peers' SIP address follows it; `None` where it is not known.
    pub fn peer_sip_addr(&self, peer: &str) -> Option<std::net::SocketAddr> {
        let stream_addr = self
            .inner
            .peers()
            .get(peer)
            .and_then(|e| e.backup.status_rx.as_ref())
            .and_then(|rx| rx.borrow().peer_addr);
        crate::poison::locked(&self.inner.peer_sip, crate::poison::SUPERVISOR_WIRING)
            .of(peer, stream_addr)
    }

    /// Whether `peer` spoke on the Backup flow after `since`, as a
    /// confirmation of a verdict naming its incarnation `generation` reads it:
    /// a frame of that incarnation, or a write of another. Pure read; `false`
    /// for a peer this node pulls no Backup flow from.
    pub fn speaks_since(&self, peer: &str, since: Instant, generation: Option<u64>) -> bool {
        let peers = self.inner.peers();
        let read = Reading { since, gen: generation };
        peers
            .get(peer)
            .and_then(|e| e.backup.status_rx.as_ref())
            .is_some_and(|rx| read.heard(&rx.borrow()))
    }

    /// How this node hears `peer` on its Backup flow now, a pure read: a
    /// frame counts as in [`heard_from_since`](Self::heard_from_since). A peer
    /// that left the membership set is read as a member is while its
    /// departure waits: its departure loop alone confirms it, and parks it.
    pub fn hearing(&self, peer: &str) -> Hearing {
        let peers = self.inner.peers();
        let Some(entry) = peers.get(peer) else { return Hearing::NoFlow };
        let Some(rx) = entry.backup.status_rx.as_ref() else { return Hearing::NoFlow };
        let status = rx.borrow();
        let recent = status
            .last_live_frame_at
            .is_some_and(|at| self.inner.awake.ran_since(at) <= HEARD_WITHIN);
        let writer = status.last_write_gen.is_none_or(|gen| status.last_frame_gen == Some(gen));
        if status.streaming && recent && writer {
            Hearing::Heard
        } else {
            Hearing::Unheard
        }
    }

    /// Whether `peer` left the membership set and its departure was
    /// confirmed here: its flows are parked.
    pub fn is_departed(&self, peer: &str) -> bool {
        self.inner.peers().get(peer).is_some_and(|e| e.parked())
    }

    /// The run of the Backup puller this node last spawned from `peer`
    /// (`0`: none yet): another once the flow is spawned again, the peer back
    /// in the set after a park, its binding moved, or its puller respawned;
    /// `None` for a peer this node never listed.
    pub fn backup_run(&self, peer: &str) -> Option<u64> {
        self.inner.peers().get(peer).map(|e| e.backup.run)
    }

    /// The router age `peer`'s last `Noop` on the Backup flow stated, grown
    /// by the time since it arrived: how long ago `peer`'s router last turned,
    /// as this node last heard. `None` before the first `Noop` or for a flow
    /// not running.
    pub fn peer_router_age(&self, peer: &str) -> Option<Duration> {
        let peers = self.inner.peers();
        let rx = peers.get(peer)?.backup.status_rx.as_ref()?;
        let (age, heard_at) = rx.borrow().router_age?;
        Some(age + heard_at.elapsed())
    }

    /// The incarnation generation this node's Backup flow from `peer` last
    /// heard; `None` before its first frame or for a flow not running.
    pub fn heard_generation(&self, peer: &str) -> Option<u64> {
        self.inner
            .peers()
            .get(peer)
            .and_then(|e| e.backup.status_rx.as_ref())
            .and_then(|rx| rx.borrow().last_frame_gen)
    }

    /// Whether a write of a later generation than `generation` arrived on the
    /// Backup flow from `peer`; an older generation's write says nothing of a
    /// later process. A frame is heard before it is applied, so a write this
    /// reads `false` for is not in the store yet.
    pub fn writes_a_later_generation(&self, peer: &str, generation: u64) -> bool {
        self.inner
            .peers()
            .get(peer)
            .and_then(|e| e.backup.status_rx.as_ref())
            .is_some_and(|rx| rx.borrow().last_write_gen.is_some_and(|gen| gen > generation))
    }

    /// The longest an open stream from a peer that went silent stays open:
    /// the pullers' idle bound (ADR-0045).
    pub fn silence_bound(&self) -> Duration {
        Duration::from_millis(self.inner.config.idle_timeout_ms)
    }
}

fn is_refused_since(status: &PullerStatus, since: Instant) -> bool {
    status.refused_from.is_some_and(|from| from >= since)
}

/// How far past the silence bound an open stream must stay open to refute a
/// verdict: the puller's idle end, due at the bound at the latest, comes first.
const SILENCE_TICK: Duration = Duration::from_millis(1);

/// How recent the last frame of an open stream is for its peer to be heard
/// now: one and a half of the server's default `Noop` intervals (500 ms),
/// each `Noop` following the last frame by one interval at most. A peer that
/// vanished meanwhile reads heard for this long after its last frame.
pub const HEARD_WITHIN: Duration = Duration::from_millis(750);

/// How an open stream answered a confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Open {
    /// A frame `Reading` counts arrived, or the stream stayed silent past the
    /// silence bound, its idle end due first.
    Heard,
    /// It ended with no frame `Reading` counts.
    Ended,
    /// It stayed open past the silence bound carrying only `Noop`s stating a
    /// router age past [`ROUTER_AGE_BOUND`](crate::repl::ROUTER_AGE_BOUND):
    /// the peer's router is stuck.
    Stuck,
}

/// How a node hears a peer on its Backup flow, read at one instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hearing {
    /// No Backup flow from the peer runs: none to confirm a reading with.
    NoFlow,
    /// The flow's stream is open, its last frame arrived within
    /// [`HEARD_WITHIN`], and it comes from the incarnation whose writes the
    /// flow last carried, the peer in the membership set or leaving it.
    Heard,
    /// The flow runs, its stream down, reconnecting, or silent.
    Unheard,
}

/// What a verdict reads on the Backup flow's status: frames after `since`,
/// of the incarnation generation `gen` the flow last heard before it.
#[derive(Clone, Copy)]
struct Reading {
    since: Instant,
    gen: Option<u64>,
}

impl Reading {
    /// The peer speaks for its calls after the verdict: a frame of the
    /// verdict's incarnation (with no generation heard before it, any frame is
    /// of that incarnation), or a write of another generation. A restarted
    /// process writes once it recovered its calls, and a takeover copy made
    /// after its reclaim write would never meet that write.
    fn heard(self, s: &PullerStatus) -> bool {
        let writing = s.last_write_gen == s.last_frame_gen;
        s.last_live_frame_at.is_some_and(|at| at > self.since) && (!self.another(s) || writing)
    }

    /// A frame of another generation arrived: the peer restarted, and the
    /// incarnation the verdict named is gone.
    fn another(self, s: &PullerStatus) -> bool {
        matches!((self.gen, s.last_frame_gen), (Some(was), Some(now)) if now != was)
    }

    /// Either settles the verdict.
    fn decided(self, s: &PullerStatus) -> bool {
        self.heard(s) || self.another(s)
    }
}

/// Resolves once the stream `rx` reports ends with no frame of the verdict's
/// incarnation (`true`, a frame of another one included) or such a frame
/// arrives (`false`); a puller that ended reads as the stream's end.
async fn ends_unheard(rx: &mut watch::Receiver<PullerStatus>, read: Reading) -> bool {
    match rx.wait_for(|s| !s.streaming || read.decided(s)).await {
        Ok(status) => !read.heard(&status),
        Err(_) => true,
    }
}
