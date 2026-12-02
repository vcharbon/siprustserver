//! The control channel: one UDP endpoint toward the relay, the requests
//! awaiting a reply by cookie, and the task that hands each reply to its
//! request. A datagram from any source but the control address, one that
//! is no frame, and one whose cookie no request awaits are dropped and
//! counted.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lock_poison::Recoveries;
use rtpengine_ng::{frame, Cookie};
use sip_net::{BindError, BindUdpOpts, SignalingNetwork, UdpEndpoint};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::counters::Counters;
use crate::settings::Settings;

/// The locks of this crate.
pub(crate) static LOCKS: Recoveries<3> =
    Recoveries::new(["rtpengine_pending", "rtpengine_cookies", "rtpengine_grants"]);

/// The replies queued on the endpoint and not yet read, at most.
const QUEUE_MAX: usize = 1_024;

/// How long a request waits for its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Patience {
    /// Up to the settings' send bound.
    Bounded,
    /// As long as it is awaited.
    Awaited,
}

/// A request awaiting its reply, under the generation it was registered at.
type Pending = BTreeMap<String, (u64, oneshot::Sender<Vec<u8>>)>;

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
}

impl Channel {
    /// The channel `settings` state, bound on `net`, and the task reading
    /// its replies, spawned on the runtime this is called on.
    pub(crate) async fn start(
        net: &dyn SignalingNetwork,
        settings: &Settings,
        counters: Arc<Counters>,
    ) -> Result<(Arc<Channel>, JoinHandle<()>), BindError> {
        let endpoint: Arc<dyn UdpEndpoint> =
            Arc::from(net.bind_udp(BindUdpOpts::new(settings.bind, QUEUE_MAX)).await?);
        let channel = Arc::new(Channel {
            endpoint,
            control: settings.control,
            retransmits: settings.retransmits.clone(),
            send_bound: settings.send_bound,
            pending_max: settings.pending_max,
            pending: Mutex::new(BTreeMap::new()),
            generation: AtomicU64::new(0),
            counters,
        });
        let reader = tokio::spawn(channel.clone().read());
        Ok((channel, reader))
    }

    /// The address the channel's endpoint is bound on.
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.endpoint.local_addr()
    }

    async fn read(self: Arc<Self>) {
        while let Some(packet) = self.endpoint.recv().await {
            self.deliver(packet.src, packet.raw.to_vec());
        }
    }

    fn deliver(&self, src: SocketAddr, raw: Vec<u8>) {
        if src != self.control {
            self.counters.foreign.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let cookie = match frame::read(&raw) {
            Ok(frame) => frame.cookie.to_owned(),
            Err(_) => {
                self.counters.malformed.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let waiter = LOCKS.mutex(&self.pending, "rtpengine_pending").remove(&cookie);
        let delivered = waiter.is_some_and(|(_, reply)| reply.send(raw).is_ok());
        if !delivered {
            self.counters.orphans.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// `body` sent under `cookie`, again after each wait of the settings'
    /// schedule while no reply came: the reply's datagram, a frame of that
    /// cookie from the control address. `None` when no reply came within
    /// the send bound, or when the pending bound is reached; with
    /// [`Patience::Awaited`], it waits past the schedule for as long as it
    /// is awaited, and a request past the pending bound never completes.
    pub(crate) async fn exchange(
        self: &Arc<Self>,
        cookie: &Cookie,
        body: &[u8],
        patience: Patience,
    ) -> Option<Vec<u8>> {
        let Some(mut waiter) = self.register(cookie) else {
            self.counters.pending_full.fetch_add(1, Ordering::Relaxed);
            return match patience {
                Patience::Bounded => None,
                Patience::Awaited => std::future::pending().await,
            };
        };
        let datagram = frame::write(cookie.as_str(), body);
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
                Ok(Ok(reply)) => return Some(reply),
                Ok(Err(_)) if patience == Patience::Awaited => return std::future::pending().await,
                Ok(Err(_)) => return None,
                Err(_) => {
                    waited = waited.saturating_add(wait);
                    self.counters.retransmits.fetch_add(1, Ordering::Relaxed);
                    self.send(&datagram).await;
                }
            }
        }
        match patience {
            Patience::Bounded => {
                let left = self.send_bound.saturating_sub(waited);
                tokio::time::timeout(left, &mut waiter.reply).await.ok()?.ok()
            }
            Patience::Awaited => match (&mut waiter.reply).await {
                Ok(reply) => Some(reply),
                Err(_) => std::future::pending().await,
            },
        }
    }

    async fn send(&self, datagram: &[u8]) {
        if self.endpoint.send_to(datagram, self.control).await.is_err() {
            self.counters.send_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A waiter for the reply of `cookie`, which replaces one registered
    /// before under it; `None` past the pending bound.
    fn register(self: &Arc<Self>, cookie: &Cookie) -> Option<Waiter> {
        let generation = self.generation.fetch_add(1, Ordering::Relaxed);
        let (sender, reply) = oneshot::channel();
        let mut pending = LOCKS.mutex(&self.pending, "rtpengine_pending");
        if pending.len() >= self.pending_max && !pending.contains_key(cookie.as_str()) {
            return None;
        }
        pending.insert(cookie.as_str().to_owned(), (generation, sender));
        drop(pending);
        Some(Waiter {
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
    reply: oneshot::Receiver<Vec<u8>>,
}

impl Drop for Waiter {
    fn drop(&mut self) {
        let mut pending = LOCKS.mutex(&self.channel.pending, "rtpengine_pending");
        if pending.get(&self.cookie).is_some_and(|(generation, _)| *generation == self.generation) {
            pending.remove(&self.cookie);
        }
    }
}
