//! One peer scripted at the replication network's seam, pulled by a real
//! [`ReplicationSupervisor`]: how it answers a connect, when each connect
//! began, and what its streams carry.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use repl_net::frame::{Frame, Op, Partition, Watermark};
use repl_net::transport::{
    ConnectError, ListenError, ReplicationConnection, ReplicationListener, ReplicationNetwork,
    SendError,
};
use sip_clock::Clock;
use tokio::sync::watch;
use tokio::time::Instant;
use topology::{Peer, SimulatedMembership};

use super::test_support::{one_peer, tick};
use super::{
    FnPeerResolver, PeerResolver, PullerConfig, ReplicatingCallStore, ReplicationSupervisor,
    ROUTER_AGE_BOUND,
};

pub(super) const PEER: &str = "w0";

fn peer_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9990))
}

/// How the scripted peer answers a connect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Answer {
    /// It takes the connection: a `Noop` at once, then one every 400 ms.
    Take,
    Refuse,
    /// The connect fails on this node, no descriptor left.
    FailHere,
    /// What is sent to it is dropped, the connect told so.
    Cut,
    /// No answer while it lasts; a connect waiting meanwhile gets the next.
    Silence,
}

/// The peer's side of the network: how it answers, when each connect started,
/// a hang-up that ends every stream it holds, the incarnation generation its
/// frames carry, and whether its streams go quiet.
pub(super) struct Script {
    answer: watch::Sender<Answer>,
    pub(super) connects: Mutex<Vec<Instant>>,
    hang_up: watch::Sender<u64>,
    pub(super) gen: AtomicU64,
    /// Every stream delivers nothing while it is set, open until hung up.
    pub(super) mute: AtomicBool,
    /// A stream's first frame is a write.
    pub(super) writes: AtomicBool,
    /// Every `Noop` states a router age past the bound: the peer's router is
    /// stuck while its replication server runs.
    pub(super) stuck: AtomicBool,
}

impl Script {
    pub(super) fn answer(&self, answer: Answer) {
        self.answer.send_replace(answer);
    }

    pub(super) fn hang_up(&self) {
        self.hang_up.send_modify(|n| *n += 1);
    }

    pub(super) fn last_connect(&self) -> Instant {
        *self.connects.lock().unwrap().last().expect("a connect was made")
    }
}

struct ScriptNet(Arc<Script>);

#[async_trait]
impl ReplicationNetwork for ScriptNet {
    async fn connect(
        &self,
        dst: SocketAddr,
    ) -> Result<Box<dyn ReplicationConnection>, ConnectError> {
        self.0.connects.lock().unwrap().push(Instant::now());
        let mut answer = self.0.answer.subscribe();
        let answered = answer.wait_for(|a| *a != Answer::Silence).await.map(|a| *a);
        match answered {
            Ok(Answer::Take) => {
                let mut hang_up = self.0.hang_up.subscribe();
                hang_up.mark_unchanged();
                Ok(Box::new(Stream {
                    script: self.0.clone(),
                    gen: self.0.gen.load(Ordering::SeqCst),
                    opened: Mutex::new(false),
                    hang_up: Mutex::new(hang_up),
                }))
            }
            Ok(Answer::FailHere) => Err(ConnectError::Io("no descriptor left".into())),
            Ok(Answer::Cut) => Err(ConnectError::Blocked { addr: dst, reason: "dropped".into() }),
            _ => Err(ConnectError::Refused(dst)),
        }
    }

    async fn listen(
        &self,
        _local: SocketAddr,
    ) -> Result<Box<dyn ReplicationListener>, ListenError> {
        unreachable!("the scripted peer is pull-only")
    }
}

/// One stream the scripted peer took.
struct Stream {
    script: Arc<Script>,
    /// The incarnation the peer had when it took the stream.
    gen: u64,
    opened: Mutex<bool>,
    hang_up: Mutex<watch::Receiver<u64>>,
}

#[async_trait]
impl ReplicationConnection for Stream {
    async fn send(&self, _frame: Frame) -> Result<(), SendError> {
        if self.hung_up() {
            return Err(SendError::Closed);
        }
        Ok(())
    }

    async fn recv(&self) -> Option<Frame> {
        let first = !std::mem::replace(&mut *self.opened.lock().unwrap(), true);
        let gap = if first { Duration::from_millis(1) } else { Duration::from_millis(400) };
        let mut hang_up = self.hang_up.lock().unwrap().clone();
        tokio::select! {
            () = async {
                tokio::time::sleep(gap).await;
                while self.script.mute.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            } => (!self.hung_up()).then(|| self.frame(first)),
            _ = hang_up.changed() => None,
        }
    }

    fn peer_addr(&self) -> SocketAddr {
        peer_addr()
    }

    fn local_addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 9991))
    }
}

impl Stream {
    fn hung_up(&self) -> bool {
        self.hang_up.lock().unwrap().has_changed().unwrap_or(true)
    }

    /// A `Noop`, or a write for the stream's first frame when the peer writes.
    fn frame(&self, first: bool) -> Frame {
        let at = Watermark::new(self.gen, 1);
        if self.script.stuck.load(Ordering::SeqCst) {
            let router_age_ms = sip_clock::wall::millis_u64(ROUTER_AGE_BOUND) + 1;
            return Frame::Noop { at, router_age_ms };
        }
        if !first || !self.script.writes.load(Ordering::SeqCst) {
            return Frame::noop(at);
        }
        Frame::Data {
            at,
            op: Op::Delete,
            partition: Partition::Bak,
            call_ref: format!("{PEER}|gone|t"),
            call_gen: 1,
            call_bgen: 0,
            body_ttl_ms: 0,
            origin_now_ms: 0,
            indexes: Vec::new(),
            body: None,
            answered: false,
            incarnation: None,
            discharged: false,
        }
    }
}

/// A supervisor on `w1` backing up `w0`, both flows streaming, and the
/// peer's script.
pub(super) async fn backing_up(config: PullerConfig) -> (ReplicationSupervisor, Arc<Script>) {
    let (sup, script, _membership) = backing_up_in(config).await;
    (sup, script)
}

/// [`backing_up`], with the membership the supervisor follows.
pub(super) async fn backing_up_in(
    config: PullerConfig,
) -> (ReplicationSupervisor, Arc<Script>, Arc<SimulatedMembership>) {
    backing_up_resolved(config, FnPeerResolver(|_: &Peer| peer_addr())).await
}

/// [`backing_up_in`], the peer's address found by `resolve`.
pub(super) async fn backing_up_resolved(
    config: PullerConfig,
    resolve: impl PeerResolver + 'static,
) -> (ReplicationSupervisor, Arc<Script>, Arc<SimulatedMembership>) {
    let script = Arc::new(Script {
        answer: watch::Sender::new(Answer::Take),
        connects: Mutex::default(),
        hang_up: watch::Sender::new(0),
        gen: AtomicU64::new(1),
        mute: AtomicBool::new(false),
        writes: AtomicBool::new(false),
        stuck: AtomicBool::new(false),
    });
    let clock = Clock::test_at(0);
    let store = ReplicatingCallStore::new(1, clock.clone());
    let resolve = Arc::new(resolve);
    let net = Arc::new(ScriptNet(script.clone()));
    let sup = ReplicationSupervisor::with_config("w1", net, store, resolve, config);
    let membership = one_peer(PEER);
    sup.start(membership.clone());
    (sup, script, membership)
}

/// A resolver that finds the peer while `finds` reads `true`, and no address
/// otherwise, as a name lookup during a name service outage.
pub(super) struct Outage(pub(super) Arc<AtomicBool>);

#[async_trait]
impl PeerResolver for Outage {
    async fn resolve(&self, _peer: &Peer) -> Option<SocketAddr> {
        self.0.load(Ordering::SeqCst).then(peer_addr)
    }
}

/// Settle the tasks due at this instant.
pub(super) async fn settle() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

/// The Backup flow's stream ended, its puller backing off between refused
/// connects; the peer then takes connects again.
pub(super) async fn into_a_long_backoff(script: &Script) {
    script.answer(Answer::Refuse);
    script.hang_up();
    tick(1_600).await;
    script.answer(Answer::Take);
}
