//! The control channel: one UDP endpoint toward the relay, the requests
//! awaiting a reply by cookie, and the task that hands each reply to its
//! request by its cookie alone, the request's own reader reading the rest.
//! A datagram from any source but the control address, one with no cookie,
//! and one whose cookie no request awaits are dropped and counted. When the
//! endpoint closes, the channel fails closed: every request awaiting a reply
//! and every later one is answered [`NoReply::Closed`] at once.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lock_poison::Recoveries;
use rtpengine_ng::{frame, Cookie};
use sip_net::{BindError, BindUdpOpts, SignalingNetwork, UdpEndpoint};
use task_restart::Restarts;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::counters::Counters;
use crate::settings::ControlSettings;

/// The locks of this crate.
pub(crate) static LOCKS: Recoveries<2> =
    Recoveries::new(["rtpengine_pending", "rtpengine_cookies"]);

/// The replies queued on the endpoint and not yet read, at most.
const QUEUE_MAX: usize = 1_024;

/// Why an exchange gave no reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoReply {
    /// No reply came within the bound, or the pending bound was reached.
    #[error("rtpengine did not answer")]
    Silent,
    /// The channel's endpoint closed: no reply can come.
    #[error("rtpengine control channel closed")]
    Closed,
}

/// A request's registration.
enum Registered {
    Waiting(Waiter),
    Full,
    Closed,
}

/// How long a request waits for its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Patience {
    /// Up to the settings' send bound.
    Bounded,
    /// As long as it is awaited.
    Awaited,
}

/// A request awaiting its reply, under the generation it was registered at.
type Pending = BTreeMap<String, (u64, oneshot::Sender<Reply>)>;

/// A reply's datagram, wiped on drop: it may hold a key.
pub type Reply = Zeroizing<Vec<u8>>;

/// The control channel.
pub(crate) struct Channel {
    endpoint: Arc<dyn UdpEndpoint>,
    control: SocketAddr,
    retransmits: Vec<Duration>,
    send_bound: Duration,
    pending_max: usize,
    pending: Mutex<Pending>,
    generation: AtomicU64,
    counters: Arc<Counters>,
    closed: watch::Sender<bool>,
}

impl Channel {
    /// The channel `settings` state, bound on `net`, and the task reading
    /// its replies, spawned on the runtime this is called on and made again
    /// after a run that panics ([`task_restart::spawn_restarting`]), counted in
    /// `restarts` under `name`. The task ends when the endpoint closes, the
    /// channel closed with it.
    pub(crate) async fn start<const N: usize>(
        net: &dyn SignalingNetwork,
        settings: &ControlSettings,
        counters: Arc<Counters>,
        restarts: &'static Restarts<N>,
        name: &'static str,
    ) -> Result<(Arc<Channel>, JoinHandle<()>), BindError> {
        let endpoint = net.bind_udp(BindUdpOpts::new(settings.bind, QUEUE_MAX)).await?;
        Ok(Self::over(endpoint, settings, counters, restarts, name))
    }

    /// The channel on `endpoint` and the task reading its replies
    /// ([`start`](Self::start)).
    fn over<const N: usize>(
        endpoint: Box<dyn UdpEndpoint>,
        settings: &ControlSettings,
        counters: Arc<Counters>,
        restarts: &'static Restarts<N>,
        name: &'static str,
    ) -> (Arc<Channel>, JoinHandle<()>) {
        let channel = Arc::new(Channel {
            endpoint: Arc::from(endpoint),
            control: settings.control,
            retransmits: settings.retransmits.clone(),
            send_bound: settings.send_bound,
            pending_max: settings.pending_max,
            pending: Mutex::new(BTreeMap::new()),
            generation: AtomicU64::new(0),
            counters,
            closed: watch::Sender::new(false),
        });
        let run = channel.clone();
        let reader = task_restart::spawn_restarting(restarts, name, move || run.clone().read());
        (channel, reader)
    }

    /// The address the channel's endpoint is bound on.
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.endpoint.local_addr()
    }

    async fn read(self: Arc<Self>) {
        self.read_with(Self::deliver).await;
    }

    /// Each datagram the endpoint receives handed to `dispatch`, contained,
    /// until the endpoint closes, then the channel closed.
    async fn read_with(self: Arc<Self>, dispatch: impl Fn(&Self, SocketAddr, &[u8])) {
        while let Some(packet) = self.endpoint.recv().await {
            self.contained(|| dispatch(&self, packet.src, &packet.raw));
        }
        self.close();
    }

    /// The channel closed: every request awaiting a reply is let go, every
    /// later one refused; counted and logged the first time.
    fn close(&self) {
        let mut pending = LOCKS.mutex(&self.pending, "rtpengine_pending");
        let was_closed = self.closed.send_replace(true);
        pending.clear();
        drop(pending);
        if !was_closed {
            self.counters.channel_closed.fetch_add(1, Ordering::Relaxed);
            tracing::error!("rtpengine: the control endpoint closed, every request refused");
        }
    }

    /// Whether the channel is closed.
    pub(crate) fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    /// Resolves once the channel is closed.
    pub(crate) async fn until_closed(&self) {
        let mut closed = self.closed.subscribe();
        let _ = closed.wait_for(|closed| *closed).await;
    }

    /// `dispatch` of one datagram, a panic of it contained to that datagram,
    /// counted, and logged the first time. Sound because the dispatch leaves
    /// nothing half-written: the pending table's lock recovers from a poison,
    /// and its one change, a waiter taken, is whole or not made.
    fn contained(&self, dispatch: impl FnOnce()) {
        if catch_unwind(AssertUnwindSafe(dispatch)).is_ok() {
            return;
        }
        let before = self.counters.dispatch_panics.fetch_add(1, Ordering::Relaxed);
        if before == 0 {
            tracing::error!("rtpengine: a reply's dispatch panicked, the datagram dropped");
        }
    }

    fn deliver(&self, src: SocketAddr, raw: &[u8]) {
        if src != self.control {
            self.counters.foreign.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Ok(cookie) = frame::cookie_of(raw) else {
            self.counters.malformed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let waiter = LOCKS.mutex(&self.pending, "rtpengine_pending").remove(cookie);
        let delivered = waiter.is_some_and(|(_, reply)| reply.send(raw.to_vec().into()).is_ok());
        if !delivered {
            self.counters.orphans.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// `body` sent under `cookie`, again after each wait of the settings'
    /// schedule while no reply came: the reply's datagram, one of that cookie
    /// from the control address, its body not yet read.
    /// [`NoReply::Silent`] when no reply came within the send bound, or when
    /// the pending bound is reached; with [`Patience::Awaited`], it waits
    /// past the schedule for as long as it is awaited, past the pending
    /// bound too. [`NoReply::Closed`], at once, once the channel is closed.
    pub(crate) async fn exchange(
        self: &Arc<Self>,
        cookie: &Cookie,
        body: &[u8],
        patience: Patience,
    ) -> Result<Reply, NoReply> {
        let mut waiter = match self.register(cookie) {
            Registered::Waiting(waiter) => waiter,
            Registered::Closed => return Err(NoReply::Closed),
            Registered::Full => {
                self.counters.pending_full.fetch_add(1, Ordering::Relaxed);
                return self.no_reply(patience).await;
            }
        };
        let datagram = Zeroizing::new(frame::write(cookie.as_str(), body));
        self.send(&datagram).await;
        let mut waited = Duration::ZERO;
        for wait in &self.retransmits {
            let wait = match patience {
                Patience::Bounded => (*wait).min(self.send_bound.saturating_sub(waited)),
                Patience::Awaited => *wait,
            };
            if wait.is_zero() {
                break;
            }
            match tokio::time::timeout(wait, &mut waiter.reply).await {
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(_)) => return self.no_reply(patience).await,
                Err(_) => {
                    waited = waited.saturating_add(wait);
                    self.counters.retransmits.fetch_add(1, Ordering::Relaxed);
                    self.send(&datagram).await;
                }
            }
        }
        let reply = match patience {
            Patience::Bounded => {
                let left = self.send_bound.saturating_sub(waited);
                match tokio::time::timeout(left, &mut waiter.reply).await {
                    Ok(reply) => reply,
                    Err(_) => return Err(NoReply::Silent),
                }
            }
            Patience::Awaited => (&mut waiter.reply).await,
        };
        match reply {
            Ok(reply) => Ok(reply),
            Err(_) => self.no_reply(patience).await,
        }
    }

    /// The end of a request that has no waiter: refused once the channel is
    /// closed; else silent, or, awaited, until the channel closes.
    async fn no_reply(&self, patience: Patience) -> Result<Reply, NoReply> {
        if self.is_closed() {
            return Err(NoReply::Closed);
        }
        match patience {
            Patience::Bounded => Err(NoReply::Silent),
            Patience::Awaited => {
                self.until_closed().await;
                Err(NoReply::Closed)
            }
        }
    }

    async fn send(&self, datagram: &[u8]) {
        if self.endpoint.send_to(datagram, self.control).await.is_err() {
            self.counters.send_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A waiter for the reply of `cookie`, which replaces one registered
    /// before under it; none past the pending bound, nor once the channel
    /// is closed.
    fn register(self: &Arc<Self>, cookie: &Cookie) -> Registered {
        let generation = self.generation.fetch_add(1, Ordering::Relaxed);
        let (sender, reply) = oneshot::channel();
        let mut pending = LOCKS.mutex(&self.pending, "rtpengine_pending");
        if self.is_closed() {
            return Registered::Closed;
        }
        if pending.len() >= self.pending_max && !pending.contains_key(cookie.as_str()) {
            return Registered::Full;
        }
        pending.insert(cookie.as_str().to_owned(), (generation, sender));
        drop(pending);
        Registered::Waiting(Waiter {
            channel: self.clone(),
            cookie: cookie.as_str().to_owned(),
            generation,
            reply,
        })
    }

    /// The requests awaiting a reply now.
    pub(crate) fn pending(&self) -> usize {
        LOCKS.mutex(&self.pending, "rtpengine_pending").len()
    }
}

/// A request's wait for its reply: dropped, its entry goes, unless a later
/// request registered under the same cookie.
struct Waiter {
    channel: Arc<Channel>,
    cookie: String,
    generation: u64,
    reply: oneshot::Receiver<Reply>,
}

impl Drop for Waiter {
    fn drop(&mut self) {
        let mut pending = LOCKS.mutex(&self.channel.pending, "rtpengine_pending");
        if pending.get(&self.cookie).is_some_and(|(generation, _)| *generation == self.generation) {
            pending.remove(&self.cookie);
        }
    }
}

#[cfg(test)]
mod slow_poll_tests;

#[cfg(test)]
mod tests {
    use rtpengine_ng::CookieMint;
    use sip_net_testkit::SimulatedSignalingNetwork;

    use super::*;

    /// The restarts of the tests' reader.
    pub(super) static RESTARTS: Restarts<1> = Restarts::new(["reader"]);

    #[tokio::test(start_paused = true)]
    async fn a_dispatch_that_panics_in_the_read_drops_its_datagram_counted_logged_once() {
        let (_log_guard, log) = observe_testkit::test_buffer();
        let net = SimulatedSignalingNetwork::new(1);
        let control: SocketAddr = "198.51.100.7:12000".parse().unwrap();
        let bind: SocketAddr = "198.51.100.1:41000".parse().unwrap();
        let relay = net.bind_udp(BindUdpOpts::new(control, 8)).await.unwrap();
        let settings = ControlSettings::new(control, bind, "node-a");
        let counters = Arc::new(Counters::default());
        let (channel, reader) =
            Channel::start(&net, &settings, counters.clone(), &RESTARTS, "reader").await.unwrap();
        reader.abort();
        tokio::task::yield_now().await;
        let probe = |channel: &Channel, src: SocketAddr, raw: &[u8]| {
            assert!(!raw.starts_with(b"probe"), "probe: a dispatch panics");
            channel.deliver(src, raw);
        };
        tokio::spawn(channel.clone().read_with(probe));
        let cookie = CookieMint::new("n", 1).mint();
        let Registered::Waiting(mut waiter) = channel.register(&cookie) else {
            panic!("a waiter registered");
        };
        for datagram in [b"probe 1".as_slice(), b"probe 2"] {
            relay.send_to(datagram, bind).await.unwrap();
        }
        let reply = frame::write(cookie.as_str(), b"de");
        relay.send_to(&reply, bind).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(1), &mut waiter.reply).await;
        assert_eq!(got.expect("the reply after the panics").ok(), Some(reply.into()));
        assert_eq!(counters.snapshot().dispatch_panics, 2);
        assert_eq!(log.matching("dispatch panicked").len(), 1);
    }
}
