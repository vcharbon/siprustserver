//! DNS resolution seam for named forward targets ([`HostResolver`] and
//! [`NamedForwarder`]).
//!
//! The recv loop never waits on DNS. An IP literal is sent inline by the core
//! and never reaches this module; a fresh positive cache hit is sent inline
//! here; anything else is handed to a spawned single-flight resolve task.
//!
//! Each lookup is bounded (`lookup_timeout_ms`). At the bound the packets
//! waiting on it are dropped and a negative entry written: a packet leaves
//! within the bound of the lookup it waits on, or never. The lookup's slot
//! stays taken until the lookup itself returns (a getaddrinfo thread cannot be
//! cancelled), so at most `max_in_flight` threads are stuck per forwarder on
//! names with no address yet, and a lookup past its bound starts no further
//! attempt. A lookup counts against the call that opened it, all its legs
//! together, and a call past its share of them (`max_per_call`) has its packet
//! dropped (`dropped_call_share`), so the names one call brings never keep
//! another call's from resolving. A panic of a lookup, or of the send of a
//! packet that waited on it, costs that lookup or that packet: the name is
//! free again. Of a name's addresses the first of the egress socket's family
//! is used and kept for the cache lifetime. Only A/AAAA records are used
//! (ADR-0046 §8, §9).
//!
//! The cache has a positive TTL, a negative TTL and a size cap. A packet that
//! races an in-flight resolve for its name waits for it, behind the packets
//! already waiting, and leaves in arrival order to the address the resolve
//! found, telling its sender that address first ([`OnSent`]), as a cache hit
//! does. The wait is bounded per name (`max_waiting_per_name`), and for each
//! call within it (`max_waiting_per_call`, `dropped_call_share`); a packet past
//! it, or one racing a lookup already past its bound, is dropped
//! (`dropped_in_flight`). Packets waiting on a resolve that fails are each
//! counted under its outcome.
//!
//! A dotted name is queried absolutely qualified (`{host}.`) first, the raw
//! name as the fallback. A positive entry used since its last refresh is
//! re-resolved off-path before its TTL (margin min(ttl/4, 5 s)); an unused one
//! expires. The refresh set is capped at `max_entries`, names pinned by
//! [`NamedForwarder::prewarm`] exempt. A refresh waits behind no new name: it is
//! outside `max_in_flight`, and counts against a call only where that call
//! alone used the name. Refresh and prewarm outcomes are counted
//! in `sip_proxy_resolver_refresh_total{outcome}`; a failed refresh keeps the
//! positive entry and stores no negative one.

mod cache;
mod config;
mod in_flight;
mod lookup;
mod outcomes;

use std::collections::hash_map::RandomState;
use std::collections::HashSet;
use std::future::Future;
use std::hash::BuildHasher;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use futures_util::FutureExt;
use sip_clock::Clock;
use sip_net::stream::PeerName;
use sip_net::{SendErrorKind, UdpEndpoint};

use crate::addr::ProxyAddr;
use crate::observability::ProxyMetrics;
use crate::poison::{locked, RESOLVER_IN_FLIGHT, RESOLVER_PINS, RESOLVER_REFRESHES};
use crate::supervise::{RESOLVER_LOOKUP, RESTARTS};

use cache::{CacheLookup, NameCache, Use};
pub use config::ResolverConfig;
use in_flight::{Holder, InFlight, Packet, Waiting};
#[cfg(test)]
use lookup::{resolution_candidates, resolve_first};
pub use lookup::{HostResolver, SystemResolver};
pub(crate) use outcomes::{outcome, refresh_outcome};

/// Told the address a packet to a name goes to if and only if the packet is
/// handed to the socket, just before it is, whether or not the socket takes
/// it.
pub type OnSent = Arc<dyn Fn(SocketAddr) + Send + Sync>;

/// Told each packet that leaves for nowhere, and the authenticated peer it was for, if any
/// ([`NamedForwarder::tell_unsent`]).
type Unsent = Box<dyn Fn(&[u8], Option<&PeerName>) + Send + Sync>;

struct Inner {
    endpoint: Arc<dyn UdpEndpoint>,
    resolver: Arc<dyn HostResolver>,
    cache: NameCache,
    /// The names with a resolve task currently running: the single-flight set.
    in_flight: Mutex<InFlight>,
    /// Keys a call by its name, which a peer may choose.
    calls: RandomState,
    /// Names pinned by [`NamedForwarder::prewarm`] — refreshed every cycle
    /// regardless of use (permanently warm).
    pinned: Mutex<HashSet<String>>,
    /// Names with a scheduled refresh one-shot — the duplicate-arm guard.
    /// Survives cache eviction on purpose (the pending task is the resource
    /// being guarded, not the entry). Capped at `max_entries` for non-pinned
    /// names (wire-influenceable; see module doc).
    refresh_armed: Mutex<HashSet<String>>,
    metrics: Arc<ProxyMetrics>,
    /// Resolution-failure aggregation keyed by name (ADR-0026): a name that
    /// stops resolving is ONE episode — rising edge, ~5 s summaries, falling
    /// edge with the totals — ended once the name resolves again for the idle
    /// window, so a name flapping does not print a pair of lines per packet.
    /// Names are wire-influenceable, so the set's own key bound is what keeps
    /// this bounded.
    resolve_failures: Arc<observe::WaveSet>,
    /// [`NamedForwarder::tell_unsent`].
    unsent: OnceLock<Unsent>,
}

/// What a packet missing the cache does about its name's resolve.
enum Join {
    /// It starts the resolve, and waits on it first.
    Claimed,
    /// It waits on the resolve already running.
    Waiting,
    /// A resolve published the address since the packet missed the cache.
    Cached(SocketAddr),
    /// A resolve published a failure since the packet missed the cache.
    Negative,
    /// No resolve can take it.
    Refused,
    /// Its call holds its share of the lookups, or of the wait on the name.
    PastShare,
}

/// How the lookup of a refresh or a prewarm ended.
enum Refreshed {
    Found,
    Nothing,
    /// Past its bound, where it was counted and armed again.
    TimedOut,
}

/// What `step`, of a lookup's task, gives; `None` where it panics, which is counted: the task
/// goes on.
async fn caught<T>(step: impl Future<Output = T>) -> Option<T> {
    let done = AssertUnwindSafe(step).catch_unwind().await;
    if done.is_err() {
        let total = RESTARTS.survived(RESOLVER_LOOKUP);
        tracing::error!(total, "a name lookup, or a send that waited on one, panicked");
    }
    done.ok()
}

impl Inner {
    /// Send `bytes` to `dst` now, `on_sent` told first, counting a refusal and
    /// returning its kind.
    async fn send_inline(
        &self,
        bytes: &[u8],
        dst: SocketAddr,
        on_sent: Option<&OnSent>,
    ) -> Option<SendErrorKind> {
        if let Some(on_sent) = on_sent {
            on_sent(dst);
        }
        let refused = self.endpoint.send_to(bytes, dst).await.err()?;
        self.metrics.record_send_failure();
        Some(refused.kind)
    }

    /// Join `packet`, for the name `key`, to that name's resolve: open one
    /// when none runs and the caps allow, else wait on the running one within
    /// the per-name bounds. A packet finding no resolve reads the
    /// cache again first: a resolve publishes its outcome and frees its slot
    /// in one step under this lock ([`release`](Self::release)), so the
    /// packet sees one or the other.
    fn join(&self, key: &str, packet: Packet<'_>) -> Join {
        let mut in_flight = locked(&self.in_flight, RESOLVER_IN_FLIGHT);
        if !in_flight.is_running(key) {
            match self.cache.lookup(key, packet.call) {
                CacheLookup::Hit(dst) => return Join::Cached(dst),
                CacheLookup::NegativeHit => return Join::Negative,
                CacheLookup::Miss => {}
            }
        }
        in_flight.join(key, packet, &self.cache.cfg)
    }

    /// `bytes` leaves for nowhere, as `why` says: counted, and told where asked
    /// ([`NamedForwarder::tell_unsent`]).
    fn give_up(&self, why: &'static str, bytes: &[u8]) {
        self.metrics.record_named_send(why);
        self.told_unsent(bytes);
    }

    fn told_unsent(&self, bytes: &[u8]) {
        if let Some(told) = self.unsent.get() {
            told(bytes, None);
        }
    }

    /// [`give_up`](Self::give_up) each of `waiting`.
    async fn give_up_all(&self, why: &'static str, waiting: Vec<Waiting>) {
        for Waiting { bytes, .. } in waiting {
            tokio::task::consume_budget().await;
            caught(async { self.give_up(why, &bytes) }).await;
        }
    }

    /// Fail the packets waiting on `key`'s lookup, which passed its bound,
    /// each counted `lookup_timed_out`; the slot stays taken until the lookup
    /// returns ([`release`](Self::release)).
    async fn time_out_waiting(&self, key: &str) {
        let waiting = locked(&self.in_flight, RESOLVER_IN_FLIGHT).close(key);
        self.give_up_all(outcome::LOOKUP_TIMED_OUT, waiting).await;
    }

    /// Run `lookup`, which holds the claim on the name `key` and ends by
    /// [`release`](Self::release). Where it panics instead, `None`: the claim is freed, with
    /// what it counts against, and the packets waiting on it are given up.
    async fn holding<T>(&self, key: &str, lookup: impl Future<Output = T>) -> Option<T> {
        let ended = caught(lookup).await;
        if ended.is_none() {
            let waiting = locked(&self.in_flight, RESOLVER_IN_FLIGHT).returned(key);
            self.give_up_all(outcome::RESOLVE_FAILED, waiting).await;
        }
        ended
    }

    /// Settle the packets waiting on `target`'s resolve, then free its slot:
    /// each is sent to `resolved` in arrival order, its `on_sent` told first,
    /// or counted `resolve_failed` without one, packets joining meanwhile
    /// included. Once
    /// the wait is empty the outcome is published (when `publish`) and the
    /// slot freed in one step under the in-flight lock, so no later packet
    /// overtakes a waiting one and none starts a second lookup in between.
    /// Each packet released spends a unit of the task's cooperative budget.
    async fn release(
        self: &Arc<Self>,
        target: &ProxyAddr,
        resolved: Option<SocketAddr>,
        publish: bool,
    ) {
        let key = target.to_string();
        loop {
            let waiting = {
                let mut in_flight = locked(&self.in_flight, RESOLVER_IN_FLIGHT);
                let waiting = in_flight.take_waiting(&key);
                if waiting.is_empty() {
                    if publish {
                        self.store_and_arm(target, resolved);
                    }
                    in_flight.returned(&key);
                    return;
                }
                waiting
            };
            let Some(dst) = resolved else {
                self.give_up_all(outcome::RESOLVE_FAILED, waiting).await;
                continue;
            };
            for packet in waiting {
                tokio::task::consume_budget().await;
                self.send_released(packet, dst).await;
            }
        }
    }

    /// Send to `dst` a packet that waited for it, its `on_sent` told first. A panic costs that
    /// packet, told unsent where it came before the send.
    async fn send_released(&self, Waiting { bytes, on_sent, .. }: Waiting, dst: SocketAddr) {
        self.metrics.record_named_send(outcome::RESOLVED);
        let mut has_left = false;
        let sending = async {
            if let Some(on_sent) = &on_sent {
                on_sent(dst);
            }
            has_left = true;
            if self.endpoint.send_to(&bytes, dst).await.is_err() {
                self.metrics.record_send_failure();
            }
        };
        if caught(sending).await.is_none() && !has_left {
            caught(async { self.told_unsent(&bytes) }).await;
        }
    }

    fn lookup_deadline(&self) -> tokio::time::Instant {
        sip_clock::deadline::from_now(Duration::from_millis(self.cache.cfg.lookup_timeout_ms))
    }

    /// The first of `addrs` the socket it would leave from can send to.
    fn pick(&self, addrs: Vec<SocketAddr>) -> Option<SocketAddr> {
        addrs.into_iter().find(|dst| reaches(self.endpoint.egress_local_addr(*dst), *dst))
    }

    /// Store a resolve outcome (publishing the cache-size gauge) and, for a
    /// positive entry, arm the proactive refresh one-shot.
    fn store_and_arm(self: &Arc<Self>, target: &ProxyAddr, outcome: Option<SocketAddr>) {
        let key = target.to_string();
        let size = self.cache.store(&key, outcome);
        self.metrics.set_resolver_cache_size(size as u64);
        match outcome {
            Some(_) => {
                if self.resolve_failures.is_active() {
                    self.resolve_failures.recovered(&key);
                }
                self.arm_refresh(target);
            }
            None => self.resolve_failures.record(&key, "failures", 1),
        }
    }

    /// The name-resolution failure log. A name flapping is a per-packet event
    /// class, so it is aggregated into an episode per name.
    fn failure_waves() -> Arc<observe::WaveSet> {
        observe::WaveSet::new(|name: &str, r: &observe::WaveReport| {
            tracing::info!(
                node = observe::node(),
                name,
                edge = %r.edge,
                elapsed_ms = r.elapsed_ms,
                totals = %r.tally,
                "name resolution failing"
            );
        })
    }

    /// Schedule the per-name refresh one-shot at `refresh_after_ms` from now.
    /// No-op if one is already scheduled (duplicate guard) or the armed set is
    /// at the flood cap (pinned names are exempt). On firing: a used-or-pinned
    /// name re-resolves off-path and re-arms; an idle name stops refreshing
    /// and its entry expires naturally.
    fn arm_refresh(self: &Arc<Self>, target: &ProxyAddr) {
        let key = target.to_string();
        {
            let pinned = locked(&self.pinned, RESOLVER_PINS).contains(&key);
            let mut armed = locked(&self.refresh_armed, RESOLVER_REFRESHES);
            if !pinned && armed.len() >= self.cache.cfg.max_entries {
                return;
            }
            if !armed.insert(key.clone()) {
                return;
            }
        }
        let (inner, target) = (self.clone(), target.clone());
        crate::supervise::spawn(RESOLVER_LOOKUP, move || {
            inner.clone().refresh_when_due(target.clone(), key.clone())
        });
    }

    async fn refresh_when_due(self: Arc<Self>, target: ProxyAddr, key: String) {
        tokio::time::sleep(Duration::from_millis(self.cache.cfg.refresh_after_ms())).await;
        locked(&self.refresh_armed, RESOLVER_REFRESHES).remove(&key);
        let pinned = locked(&self.pinned, RESOLVER_PINS).contains(&key);
        let holder = match self.cache.take_use(&key) {
            _ if pinned => Holder::Refresh,
            Use::Several => Holder::Refresh,
            Use::By(call) => Holder::RefreshFor(call),
            Use::Nobody => {
                self.metrics.record_resolver_refresh(refresh_outcome::IDLE_STOPPED);
                return;
            }
        };
        let (ok, fail) = (refresh_outcome::REFRESHED, refresh_outcome::FAILED);
        self.resolve_off_path(&target, holder, ok, fail).await;
    }

    /// The lookup of a send that claimed the name's single flight: the
    /// waiting sends are released to what it finds, or timed out with it.
    async fn look_up_and_release(self: Arc<Self>, target: ProxyAddr, key: String) {
        let lookup = async {
            let deadline = self.lookup_deadline();
            let mut lookup = self.resolver.resolve(&target.host, target.port, deadline);
            let Ok(addrs) = tokio::time::timeout_at(deadline, &mut lookup).await else {
                self.store_and_arm(&target, None);
                self.time_out_waiting(&key).await;
                lookup.await;
                return self.release(&target, None, false).await;
            };
            let resolved = self.pick(addrs);
            self.release(&target, resolved, true).await;
        };
        self.holding(&key, lookup).await;
    }

    /// Off-path resolve for refresh/prewarm: claim the single-flight slot,
    /// counted against `holder`, resolve, re-store + re-arm on success
    /// (`ok`); on failure (`fail`) keep the existing positive entry (it stays servable until its TTL — a
    /// transient DNS blip must not cold a warm name) and re-arm for a retry.
    /// If the name is already in flight (a concurrent miss-resolve will store
    /// and re-arm) or the call it counts against holds its share, just re-arm.
    /// Never sends.
    async fn resolve_off_path(
        self: &Arc<Self>,
        target: &ProxyAddr,
        holder: Holder,
        ok: &'static str,
        fail: &'static str,
    ) {
        let key = target.to_string();
        let runs =
            locked(&self.in_flight, RESOLVER_IN_FLIGHT).refresh(&key, holder, &self.cache.cfg);
        if !runs {
            self.arm_refresh(target);
            return;
        }
        match self.holding(&key, self.look_up_off_path(target, &key, fail)).await {
            Some(Refreshed::Found) => self.metrics.record_resolver_refresh(ok),
            Some(Refreshed::TimedOut) => {}
            Some(Refreshed::Nothing) | None => {
                self.metrics.record_resolver_refresh(fail);
                self.resolve_failures.record(&key, "failures", 1);
                self.arm_refresh(target);
            }
        }
    }

    /// The lookup of [`resolve_off_path`](Self::resolve_off_path), for `target`, whose name
    /// `key` it holds the claim on.
    async fn look_up_off_path(
        self: &Arc<Self>,
        target: &ProxyAddr,
        key: &str,
        fail: &'static str,
    ) -> Refreshed {
        let deadline = self.lookup_deadline();
        let mut lookup = self.resolver.resolve(&target.host, target.port, deadline);
        let Ok(addrs) = tokio::time::timeout_at(deadline, &mut lookup).await else {
            self.metrics.record_resolver_refresh(fail);
            self.resolve_failures.record(key, "timeouts", 1);
            self.arm_refresh(target);
            self.time_out_waiting(key).await;
            lookup.await;
            self.release(target, None, false).await;
            return Refreshed::TimedOut;
        };
        let resolved = self.pick(addrs);
        self.release(target, resolved, resolved.is_some()).await;
        if resolved.is_some() {
            Refreshed::Found
        } else {
            Refreshed::Nothing
        }
    }
}

/// A socket bound to `local` can send to `dst`: the same family, since an IPv6
/// socket is IPv6-only ([`sip_net::RealSignalingNetwork`]).
fn reaches(local: SocketAddr, dst: SocketAddr) -> bool {
    local.is_ipv4() == dst.is_ipv4()
}

/// The named-target send path: the inline cache hit and the spawned resolve of
/// the module doc. Cheap to clone.
#[derive(Clone)]
pub struct NamedForwarder(Arc<Inner>);

impl NamedForwarder {
    pub fn new(
        endpoint: Arc<dyn UdpEndpoint>,
        resolver: Arc<dyn HostResolver>,
        cfg: ResolverConfig,
        clock: Clock,
        metrics: Arc<ProxyMetrics>,
    ) -> Self {
        Self(Arc::new(Inner {
            endpoint,
            resolver,
            cache: NameCache::new(clock, cfg),
            in_flight: Mutex::new(InFlight::default()),
            calls: RandomState::new(),
            pinned: Mutex::new(HashSet::new()),
            refresh_armed: Mutex::new(HashSet::new()),
            metrics,
            resolve_failures: Inner::failure_waves(),
            unsent: OnceLock::new(),
        }))
    }

    /// Tell `told` from now on of each packet no address was found for in time. One the
    /// endpoint refuses is its own to tell. The first installed stays.
    pub fn tell_unsent(&self, told: impl Fn(&[u8], Option<&PeerName>) + Send + Sync + 'static) {
        let _ = self.0.unsent.set(Box::new(told));
    }

    /// Pin `targets` permanently warm (`PROXY_RESOLVER_PREWARM`): resolve each
    /// now, off the serving path, and keep it in the proactive-refresh set
    /// regardless of use — so the FIRST send after a deploy / CoreDNS restart
    /// / TTL expiry is a cache hit, not a cold resolve. Never blocks the
    /// caller (boot must not wait on DNS); a failed prewarm stores nothing
    /// (the send path behaves exactly as without prewarm) and retries at the
    /// refresh cadence. Outcomes land in
    /// `sip_proxy_resolver_refresh_total{outcome=prewarmed|prewarm_failed}`.
    pub fn prewarm(&self, targets: Vec<ProxyAddr>) {
        for target in targets {
            locked(&self.0.pinned, RESOLVER_PINS).insert(target.to_string());
            let inner = self.0.clone();
            let (ok, fail) = (refresh_outcome::PREWARMED, refresh_outcome::PREWARM_FAILED);
            crate::supervise::spawn(RESOLVER_LOOKUP, move || {
                let (inner, target) = (inner.clone(), target.clone());
                async move { inner.resolve_off_path(&target, Holder::Refresh, ok, fail).await }
            });
        }
    }

    /// Count `bytes`, a packet for `peer` that no lookup may be made for, as one the socket
    /// refused, and tell it unsent.
    pub(crate) fn refuse(&self, bytes: &[u8], peer: &PeerName) -> SendErrorKind {
        self.0.metrics.record_send_failure();
        if let Some(told) = self.0.unsent.get() {
            told(bytes, Some(peer));
        }
        SendErrorKind::NotConnected
    }

    /// Send `bytes`, a packet of the call named `call`, to a named target.
    /// Cache hits go out inline; a miss spawns
    /// a single-flight resolve-then-send task, or waits on the one running, so
    /// the caller (the recv loop) never waits on DNS. `on_sent` is told the
    /// address the packet goes to before it is handed to the socket ([`OnSent`]),
    /// inline or from the resolve. Every refusal is counted; the kind of one the socket answered
    /// inline is returned, and a send the resolve makes later returns `None`.
    pub async fn send(
        &self,
        bytes: &[u8],
        target: &ProxyAddr,
        call: &str,
        on_sent: Option<OnSent>,
    ) -> Option<SendErrorKind> {
        let inner = &self.0;
        let key = target.to_string();
        let packet = Packet { bytes, call: inner.calls.hash_one(call), on_sent: on_sent.as_ref() };
        match inner.cache.lookup(&key, packet.call) {
            CacheLookup::Hit(dst) => {
                inner.metrics.record_named_send(outcome::CACHED);
                return inner.send_inline(bytes, dst, on_sent.as_ref()).await;
            }
            CacheLookup::NegativeHit => inner.give_up(outcome::DROPPED_NEGATIVE, bytes),
            CacheLookup::Miss => match inner.join(&key, packet) {
                Join::Waiting => {}
                Join::Cached(dst) => {
                    inner.metrics.record_named_send(outcome::CACHED);
                    return inner.send_inline(bytes, dst, on_sent.as_ref()).await;
                }
                Join::Negative => inner.give_up(outcome::DROPPED_NEGATIVE, bytes),
                Join::Refused => inner.give_up(outcome::DROPPED_IN_FLIGHT, bytes),
                Join::PastShare => inner.give_up(outcome::DROPPED_CALL_SHARE, bytes),
                Join::Claimed => {
                    let (inner, target) = (self.0.clone(), target.clone());
                    crate::supervise::spawn(RESOLVER_LOOKUP, move || {
                        inner.clone().look_up_and_release(target.clone(), key.clone())
                    });
                }
            },
        }
        None
    }
}

#[cfg(test)]
mod tests;
