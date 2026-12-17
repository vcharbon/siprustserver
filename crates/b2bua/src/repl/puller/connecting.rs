//! The puller's connect: resolve the peer fresh (ADR-0012 D3) and connect
//! within the connect bound, racing the bootstrap hard deadline and the
//! cancel signal; a connect asked for at once ([`super::ConnectNow`]) while one is in
//! flight starts afresh, and the outcome answers every request held.
//!
//! One attempt, lookup and connect together, ends within the connect bound of
//! this node's running time ([`crate::repl::Awake`]). A
//! lookup that finds no address falls back on the address kept from the last
//! one that did ([`super::KeptAddr`]), so a name service outage never reads a
//! live peer unreached. With no address kept, an attempt whose lookup finds
//! none waits out the bound and ends [`Attempt::Unresolved`]: nothing was
//! tried, and nothing is read of the peer.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use repl_net::transport::ReplicationConnection;
use tokio::sync::watch;
use tokio::time::Instant;

use super::{cancelled, Asks, Attempt, Puller, RunOutcome};

/// How one connect attempt ended.
enum Reach {
    /// The peer took the connection.
    Open(Box<dyn ReplicationConnection>),
    /// The connect was refused or ran out its bound.
    Failed,
    /// No lookup found an address within the bound and none was kept.
    Unresolved,
}

impl Puller {
    /// One attempt to reach the peer, ended by the connect bound: a fresh
    /// lookup's address when it finds one, else the address kept, else
    /// [`Reach::Unresolved`] at the bound when the lookup found none.
    async fn try_connect(&self) -> Reach {
        let start = Instant::now();
        match self.kept.get() {
            Some(kept) => self.reach_fresh_or_kept(kept, start).await,
            None => match self.look_up_until(start).await {
                Some(addr) => self.connect_by(addr, start).await,
                None => Reach::Unresolved,
            },
        }
    }

    /// `step`, or `None` once this node ran for the connect bound since
    /// `start`.
    async fn within_bound<T>(&self, start: Instant, step: impl Future<Output = T>) -> Option<T> {
        let bound = Duration::from_millis(self.config.connect_timeout_ms);
        tokio::select! {
            out = step => Some(out),
            () = self.awake.ran_for(start, bound) => None,
        }
    }

    /// Connect to `kept` while a fresh lookup runs: an address the lookup
    /// finds elsewhere replaces it, the connect to it taking the rest of the
    /// bound; a lookup that finds nothing, or finds `kept`, leaves the connect
    /// to `kept` to end the attempt. A connect to `kept` that opens before the
    /// lookup answers is the attempt's.
    async fn reach_fresh_or_kept(&self, kept: SocketAddr, start: Instant) -> Reach {
        let at_kept = self.connect_by(kept, start);
        let lookup = self.look_up_by(start);
        tokio::pin!(at_kept, lookup);
        let fresh = tokio::select! {
            biased;
            fresh = &mut lookup => fresh,
            reach = &mut at_kept => match reach {
                Reach::Open(conn) => return Reach::Open(conn),
                failed => match lookup.await {
                    Some(addr) if addr != kept => return self.connect_by(addr, start).await,
                    _ => return failed,
                },
            },
        };
        match fresh {
            Some(addr) if addr != kept => self.connect_by(addr, start).await,
            _ => at_kept.await,
        }
    }

    /// One lookup of the peer, ended by the bound of the attempt begun at
    /// `start`; an address it finds is kept.
    async fn look_up_by(&self, start: Instant) -> Option<SocketAddr> {
        let found = self.within_bound(start, self.resolve.resolve(&self.peer)).await;
        let addr = found.flatten()?;
        self.kept.keep(addr);
        Some(addr)
    }

    /// One lookup of the peer; when it finds no address, `None` once the
    /// bound of the attempt begun at `start` ran out, so an attempt with
    /// nothing to connect to still lasts its bound.
    async fn look_up_until(&self, start: Instant) -> Option<SocketAddr> {
        let found = self.look_up_by(start).await;
        if found.is_none() {
            self.within_bound(start, std::future::pending::<()>()).await;
        }
        found
    }

    /// A connect to `addr`, ended by the bound of the attempt begun at
    /// `start`.
    async fn connect_by(&self, addr: SocketAddr, start: Instant) -> Reach {
        match self.within_bound(start, self.network.connect(addr)).await {
            Some(Ok(conn)) => Reach::Open(conn),
            Some(Err(_)) => Reach::Failed,
            None => {
                tracing::debug!(peer = %self.peer.ordinal, %addr, "repl connect timed out");
                Reach::Failed
            }
        }
    }

    /// Connect, or the outcome that ends this run: the bootstrap hard deadline
    /// tripped mid-connect (best-effort complete, then back off), the connect
    /// failed or found no address, or the puller was cancelled. A connected
    /// stream reads `streaming` before the requests held hear
    /// [`Attempt::Connected`].
    pub(super) async fn connect(
        &self,
        cancel: &mut watch::Receiver<bool>,
        deadline: &mut Option<tokio::time::Instant>,
        asks: &mut Asks,
    ) -> Result<Box<dyn ReplicationConnection>, RunOutcome> {
        // Racing the hard deadline lets a hung connect to an unreachable or
        // stalled peer still let the node go bootstrap-complete. The connect
        // that answers a request starts after it.
        asks.take_queued();
        let reach = loop {
            match *deadline {
                Some(at) => tokio::select! {
                    c = self.try_connect() => break c,
                    _ = tokio::time::sleep_until(at) => {
                        // Hard timer tripped mid-connect: best-effort complete for
                        // readiness, then back off + retry (now warm → no hard
                        // timer). A connect asked for keeps waiting on the next.
                        self.bootstrap_timer_fired(None, "hard timeout while connecting");
                        *deadline = None;
                        return Err(RunOutcome::ConnectFailed);
                    }
                    () = cancelled(cancel) => return Err(RunOutcome::Cancelled),
                    () = asks.next() => {}
                },
                None => tokio::select! {
                    c = self.try_connect() => break c,
                    () = cancelled(cancel) => return Err(RunOutcome::Cancelled),
                    () = asks.next() => {}
                },
            }
            self.note_state("connecting", "a connect is asked for at once: connecting afresh");
        };
        let conn = match reach {
            Reach::Open(conn) => conn,
            unreached => {
                self.status_tx
                    .send_if_modified(|s| !std::mem::replace(&mut s.connect_failed, true));
                asks.answer(match unreached {
                    Reach::Unresolved => Attempt::Unresolved,
                    _ => Attempt::Failed,
                });
                return Err(RunOutcome::ConnectFailed);
            }
        };
        // The peer is reached (readiness no longer reads it unreachable), streaming.
        let peer_addr = conn.peer_addr();
        self.status_tx.send_modify(|s| {
            s.ever_connected = true;
            s.streaming = true;
            s.peer_addr = Some(peer_addr);
        });
        asks.take_queued();
        asks.answer(Attempt::Connected);
        Ok(conn)
    }
}
