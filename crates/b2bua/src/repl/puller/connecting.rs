//! The puller's connect: resolve the peer fresh (ADR-0012 D3) and connect
//! within the connect bound, racing the bootstrap hard deadline and the
//! cancel signal; a connect asked for at once ([`super::ConnectNow`]) while one is in
//! flight starts afresh, and the outcome answers every request held.
//!
//! One attempt, lookup and connect together, ends within the connect bound. A
//! lookup that finds no address falls back on the address kept from the last
//! one that did ([`super::KeptAddr`]), so a name service outage never reads a
//! live peer unreached. With no address kept, the lookup is tried again until
//! the bound runs out, and the attempt ends [`Attempt::Unresolved`]: nothing
//! was tried, and nothing is read of the peer.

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
    /// [`Reach::Unresolved`] once lookups found none within the bound.
    async fn try_connect(&self) -> Reach {
        let deadline = Instant::now() + Duration::from_millis(self.config.connect_timeout_ms);
        match self.kept.get() {
            Some(kept) => self.reach_fresh_or_kept(kept, deadline).await,
            None => match self.look_up_until(deadline).await {
                Some(addr) => self.connect_by(addr, deadline).await,
                None => Reach::Unresolved,
            },
        }
    }

    /// Connect to `kept` while a fresh lookup runs: an address the lookup
    /// finds elsewhere replaces it, the connect to it taking the rest of the
    /// bound; a lookup that finds nothing, or finds `kept`, leaves the connect
    /// to `kept` to end the attempt. A connect to `kept` that opens before the
    /// lookup answers is the attempt's.
    async fn reach_fresh_or_kept(&self, kept: SocketAddr, deadline: Instant) -> Reach {
        let at_kept = self.connect_by(kept, deadline);
        let lookup = self.look_up_by(deadline);
        tokio::pin!(at_kept, lookup);
        let fresh = tokio::select! {
            biased;
            fresh = &mut lookup => fresh,
            reach = &mut at_kept => match reach {
                Reach::Open(conn) => return Reach::Open(conn),
                failed => match lookup.await {
                    Some(addr) if addr != kept => return self.connect_by(addr, deadline).await,
                    _ => return failed,
                },
            },
        };
        match fresh {
            Some(addr) if addr != kept => self.connect_by(addr, deadline).await,
            _ => at_kept.await,
        }
    }

    /// One lookup of the peer, ended by `deadline`; an address it finds is
    /// kept.
    async fn look_up_by(&self, deadline: Instant) -> Option<SocketAddr> {
        let found = tokio::time::timeout_at(deadline, self.resolve.resolve(&self.peer)).await;
        let addr = found.ok().flatten()?;
        self.kept.keep(addr);
        Some(addr)
    }

    /// Lookups of the peer, one per backoff floor, until one finds an
    /// address or `deadline` passes.
    async fn look_up_until(&self, deadline: Instant) -> Option<SocketAddr> {
        let pause = Duration::from_millis(self.config.backoff_init_ms.max(1));
        loop {
            if let Some(addr) = self.look_up_by(deadline).await {
                return Some(addr);
            }
            let next = Instant::now() + pause;
            if next >= deadline {
                tokio::time::sleep_until(deadline).await;
                return None;
            }
            tokio::time::sleep_until(next).await;
        }
    }

    /// A connect to `addr`, ended by `deadline`.
    async fn connect_by(&self, addr: SocketAddr, deadline: Instant) -> Reach {
        match tokio::time::timeout_at(deadline, self.network.connect(addr)).await {
            Ok(Ok(conn)) => Reach::Open(conn),
            Ok(Err(_)) => Reach::Failed,
            Err(_) => {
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
