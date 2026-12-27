//! [`LoadBalancerStrategy`] — the production strategy, on a
//! worker's two readiness axes (ADR-0050): liveness routes in-dialog
//! requests, acceptance places new calls.
//!
//! - `select_for_new_dialog`: Call-ID → snapshot the registry → the `Alive`
//!   workers that accept new calls, or every `Alive` one when none accepts (a
//!   refusing worker answers the call itself and writes its record, §6) → for
//!   non-emergency new dialogs, drop `above_critical`-band workers; an
//!   emergency or in-dialog one, with no worker `Alive`, takes the `Slow` ones
//!   (ADR-0069) → rank them
//!   by rendezvous → spend one token from the per-worker AIMD bucket of the
//!   first in rank that has one (ADR-0009 X6) → address. `NoTarget` when the
//!   candidate set is empty; `RateCapExhausted` when no candidate's bucket has
//!   a token (→ the bare 503). Emergency / in-dialog requests take the
//!   rendezvous winner and bypass the bucket (they still record the admit for
//!   the `share` signal); an unobserved worker is admitted (bootstrap-friendly).
//! - `placement_by_rank`: the rendezvous winner among the `Alive` and `Slow`
//!   workers, unfiltered and spending no token, where a request of an admitted
//!   call no memo places goes (ADR-0009 X7, ADR-0069).
//! - `encode_stickiness`: a call the proxy places. Recover the target's
//!   `WorkerId` (= `w_pri`) by address, pick the HRW winner among the other
//!   `Alive` workers that accept new calls, else among the other `Alive` ones,
//!   else among the other ordinals it knows and does not read alive — a
//!   member not read alive, a member whose endpoint is not ready, a departed
//!   address still tombstoned — (= `w_bak`, ADR-0050 §7, ADR-0055 §8; empty
//!   only when it knows no other ordinal), and sign
//!   `v=3|w_pri=…|w_bak=…|e=<0|1>|c=<callId>`
//!   (HMAC-SHA256 truncated to 128 bits, base64url) into
//!   `{w_pri,w_bak,e,v,kid,sig}`.
//! - `encode_originated`: a request a worker originates, from an address
//!   live or tombstoned (an address neither gets no cookie). `w_pri` is the
//!   call's primary the worker states, else the originating worker,
//!   recovered by address, a departed-address tombstone included; `w_bak` is
//!   the backup the worker states, so every leg of a call names the call's
//!   primary and the backup holding its replica, whichever of the two dialled
//!   it (ADR-0055 §8). A dialog a departed worker originates is thus pinned
//!   to the ordinals it names for the dialog's life: the core carries the
//!   cookie on its own Via too, so it outlives the tombstone.
//! - `dialling_mark`: the Via cookie of a leg's dialling INVITE whose worker
//!   states the call's primary carries `dl`, a MAC over the cookie's own
//!   signature under its key, which the response path reads as that INVITE's
//!   (ADR-0055 §8): the far end echoes the worker's Via, so its unsigned `pri`
//!   decides nothing there.
//! - `decode_stickiness`: verify the MAC, then `w_pri` while it is `Alive` or
//!   `Slow`, else `w_bak` while it is `Alive` or `Slow`, else `Unroutable` (§4,
//!   §5, ADR-0069); acceptance is never read. It resolves the primary by ORDINAL, so a departed-address
//!   tombstone (address-keyed, always `Dead` — see `registry::tombstone`)
//!   never reaches it: an ordinal that left membership resolves to nothing and
//!   takes the backup.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sip_clock::Clock;
use sip_message::SipMessage;

use crate::addr::ProxyAddr;
use crate::load_observer::{EluBand, WorkerLoadObserver};
use crate::observability::metrics::ProxyMetrics;
use crate::registry::linked::LinkedRegistry;
use crate::registry::{WorkerEntry, WorkerHealth, WorkerRegistry};
use crate::security::hmac::{HmacKeyProvider, TRUNCATED_MAC_BYTES};
use crate::strategy::{
    DecodeResult, RankPlacement, RouteParams, RoutingStrategy, SelectError, SelectOpts,
    StatedOwners,
};

use super::rendezvous::{rendezvous_rank, rendezvous_select, RendezvousCandidate};

mod cookie;

const COOKIE_VERSION: &str = "3";

/// Emergency RPH classification (RFC 4412) — delegates to the single
/// implementation in [`sip_message::emergency`].
fn is_emergency_invite(msg: &SipMessage) -> bool {
    match msg {
        SipMessage::Request(r) => sip_message::emergency::is_emergency_request(r),
        SipMessage::Response(_) => false,
    }
}

/// An in-dialog request carries a To-tag (AIMD/admission is a new-call knob —
/// never applied to in-dialog traffic).
fn is_in_dialog(msg: &SipMessage) -> bool {
    match msg {
        SipMessage::Request(r) => r.to().tag().is_some(),
        SipMessage::Response(_) => false,
    }
}

fn call_id_of(msg: &SipMessage) -> Option<&str> {
    let id = match msg {
        SipMessage::Request(r) => r.call_id().as_str(),
        SipMessage::Response(r) => r.call_id().as_str(),
    };
    (!id.is_empty()).then_some(id)
}

struct WorkerKey(String);
impl RendezvousCandidate for WorkerKey {
    fn id(&self) -> &str {
        &self.0
    }
}

fn build_stickiness_input(
    primary_id: &str,
    backup_id: &str,
    emergency: &str,
    call_id: &str,
) -> Vec<u8> {
    format!("v={COOKIE_VERSION}|w_pri={primary_id}|w_bak={backup_id}|e={emergency}|c={call_id}")
        .into_bytes()
}

/// The workers a new call may be placed on: those `Alive` and accepting new
/// calls, or, when none accepts, every `Alive` one (ADR-0050 §6, §7).
fn placeable<'w>(workers: impl Iterator<Item = &'w WorkerEntry> + Clone) -> Vec<&'w WorkerEntry> {
    let accepting: Vec<_> = workers.clone().filter(|w| w.accepts_new_calls()).collect();
    if accepting.is_empty() {
        workers.filter(|w| w.is_alive()).collect()
    } else {
        accepting
    }
}

/// A clone places calls over the same state.
#[derive(Clone)]
pub struct LoadBalancerStrategy {
    registry: Arc<dyn WorkerRegistry>,
    hmac: Arc<dyn HmacKeyProvider>,
    observer: Arc<WorkerLoadObserver>,
    metrics: Arc<ProxyMetrics>,
    clock: Clock,
    /// [`placing_on`](LoadBalancerStrategy::placing_on).
    is_linked: Option<IsLinked>,
}

/// Whether what carries the calls of a worker, by its address, is there now.
pub type IsLinked = Arc<dyn Fn(&ProxyAddr) -> bool + Send + Sync>;

impl LoadBalancerStrategy {
    pub fn new(
        registry: Arc<dyn WorkerRegistry>,
        hmac: Arc<dyn HmacKeyProvider>,
        observer: Arc<WorkerLoadObserver>,
        metrics: Arc<ProxyMetrics>,
        clock: Clock,
    ) -> Self {
        Self { registry, hmac, observer, metrics, clock, is_linked: None }
    }

    /// Place new calls on the workers `is_linked` holds for alone, whatever their health.
    /// The calls that exist stay where they are: a link is opened again sooner than a call
    /// is moved, a worker that stops on purpose keeping its own while its link is open.
    pub fn placing_on(mut self, is_linked: IsLinked) -> Self {
        let inner = self.registry;
        self.registry = Arc::new(LinkedRegistry { inner, is_linked: is_linked.clone() });
        self.is_linked = Some(is_linked);
        self
    }

    fn sign(&self, primary: &str, backup: &str, msg: &SipMessage, call_id: &str) -> RouteParams {
        let emergency_flag = if is_emergency_invite(msg) { "1" } else { "0" };
        let input = build_stickiness_input(primary, backup, emergency_flag, call_id);
        let signed = self.hmac.sign(&input);
        let sig = URL_SAFE_NO_PAD.encode(&signed.mac[..TRUNCATED_MAC_BYTES]);
        let mut params = RouteParams::new();
        params.insert("w_pri".into(), primary.to_string());
        params.insert("w_bak".into(), backup.to_string());
        params.insert("e".into(), emergency_flag.to_string());
        params.insert("v".into(), COOKIE_VERSION.to_string());
        params.insert("kid".into(), signed.kid);
        params.insert("sig".into(), sig);
        params
    }

    /// The first of `ranked` whose bucket yields a token, the token spent and
    /// the admit recorded; one past the rendezvous winner counts a spill. With
    /// no token anywhere, `RateCapExhausted` names the winner.
    fn take_token<'w>(&self, ranked: &[&'w WorkerEntry]) -> Result<&'w WorkerEntry, SelectError> {
        let now_ms = self.clock.now_ms();
        for (rank, worker) in ranked.iter().enumerate() {
            if self.observer.try_consume_for(&worker.id, now_ms) {
                if rank > 0 {
                    self.metrics.record_lb_rate_cap_spill();
                }
                self.observer.record_own_admitted(&worker.id);
                return Ok(worker);
            }
        }
        self.metrics.record_overload_rejection("bucket_empty");
        let worker_id = ranked.first().map(|w| w.id.clone()).unwrap_or_default();
        Err(SelectError::RateCapExhausted { worker_id })
    }

    /// The backup a call `call_id` placed on `primary` names: the rendezvous
    /// winner among the other placeable workers, else among the other
    /// ordinals the pool knows and does not read alive, so a call admitted
    /// while its backup restarts names it and the backup's return carries it
    /// (ADR-0055 §8). Empty only when the pool knows no other ordinal: a gone
    /// worker is known while a member lists it or its departed address is
    /// tombstoned, and a call admitted past that has no backup for life.
    fn backup_for(&self, call_id: &str, primary: &str) -> String {
        let snapshot = self.registry.snapshot();
        let others = snapshot.iter().filter(|w| w.id != primary);
        let alive: Vec<WorkerKey> =
            placeable(others.clone()).into_iter().map(|w| WorkerKey(w.id.clone())).collect();
        if let Some(winner) = rendezvous_select(call_id, &alive) {
            return winner.0.clone();
        }
        let away: Vec<WorkerKey> = others
            .map(|w| w.id.clone())
            .chain(self.registry.away_ordinals())
            .filter(|id| id != primary)
            .map(WorkerKey)
            .collect();
        rendezvous_select(call_id, &away).map(|k| k.0.clone()).unwrap_or_default()
    }

    fn serving_address(&self, id: &str) -> Option<ProxyAddr> {
        if id.is_empty() {
            return None;
        }
        self.registry.resolve(id).filter(WorkerEntry::serves_dialogs).map(|w| w.address)
    }
}

impl RoutingStrategy for LoadBalancerStrategy {
    fn name(&self) -> &str {
        "LoadBalancer"
    }

    fn select_for_new_dialog(
        &self,
        msg: &SipMessage,
        opts: SelectOpts,
    ) -> Result<ProxyAddr, SelectError> {
        let call_id = call_id_of(msg).unwrap_or("");
        let is_emergency = opts.emergency_override || is_emergency_invite(msg);
        let in_dialog = is_in_dialog(msg) && !opts.admit_as_new;
        let mut snapshot = self.registry.snapshot();
        if let Some(is_linked) = self.is_linked.as_ref().filter(|_| !in_dialog) {
            snapshot.retain(|worker| is_linked(&worker.address));
        }

        let alive = placeable(snapshot.iter());
        let candidates: Vec<_> = if is_emergency || in_dialog {
            if alive.is_empty() {
                snapshot.iter().filter(|w| w.health == WorkerHealth::Slow).collect()
            } else {
                alive.clone()
            }
        } else {
            alive
                .iter()
                .copied()
                .filter(|w| self.observer.band_for(&w.id) != Some(EluBand::AboveCritical))
                .collect()
        };

        let keys: Vec<WorkerKey> = candidates.iter().map(|w| WorkerKey(w.id.clone())).collect();
        let ranked: Vec<&WorkerEntry> = rendezvous_rank(call_id, &keys)
            .into_iter()
            .filter_map(|key| candidates.iter().copied().find(|w| w.id == key.0))
            .collect();
        let Some(&winner) = ranked.first() else {
            if !is_emergency && !alive.is_empty() {
                self.metrics.record_overload_rejection("no_target_critical_filtered");
            }
            let reason = if snapshot.is_empty() {
                "registry is empty".to_string()
            } else if is_emergency {
                format!("no alive workers among {} entries", snapshot.len())
            } else {
                format!(
                    "all alive workers in above_critical band (snapshot={}, alive={})",
                    snapshot.len(),
                    alive.len()
                )
            };
            return Err(SelectError::NoTarget { reason });
        };

        if is_emergency || in_dialog {
            if is_emergency && !in_dialog {
                self.metrics.record_lb_emergency_bypass();
            }
            self.observer.record_own_admitted(&winner.id);
            return Ok(winner.address.clone());
        }
        self.take_token(&ranked).map(|placed| placed.address.clone())
    }

    /// The rendezvous winner for the call among the workers serving their
    /// dialogs (`Alive` or `Slow`): where a call placed with neither filter
    /// nor spill lives, one placed before its worker turned `Slow` and an
    /// emergency one placed on a `Slow` worker included, and, its primary
    /// gone, the next in rank.
    fn placement_by_rank(&self, msg: &SipMessage) -> RankPlacement {
        let call_id = call_id_of(msg).unwrap_or("");
        let snapshot = self.registry.snapshot();
        let serving: Vec<WorkerKey> = snapshot
            .iter()
            .filter(|w| w.serves_dialogs())
            .map(|w| WorkerKey(w.id.clone()))
            .collect();
        rendezvous_select(call_id, &serving)
            .and_then(|key| snapshot.iter().find(|w| w.id == key.0))
            .map_or(RankPlacement::NoNode, |w| RankPlacement::Node(w.address.clone()))
    }

    fn decode_stickiness(&self, route_param: &RouteParams, msg: &SipMessage) -> DecodeResult {
        let (w_pri, w_bak, is_emergency) = match self.check(route_param, msg) {
            Ok(cookie) => (cookie.w_pri, cookie.w_bak, cookie.is_emergency),
            Err(fault) => {
                self.metrics.record_hmac_failure(fault.metric());
                return fault.decode_result();
            }
        };

        if let Some(target) = self.serving_address(w_pri) {
            return DecodeResult::Forward { target, is_emergency };
        }
        match self.serving_address(w_bak) {
            Some(target) => DecodeResult::ForwardBackup { target, is_emergency },
            None => DecodeResult::Unroutable,
        }
    }

    fn encode_stickiness(&self, target: &ProxyAddr, msg: &SipMessage) -> Option<RouteParams> {
        let call_id = call_id_of(msg)?;
        let primary = self.registry.lookup_by_address(target)?;
        let backup_id = self.backup_for(call_id, &primary.id);
        Some(self.sign(&primary.id, &backup_id, msg, call_id))
    }

    fn encode_originated(
        &self,
        origin: &ProxyAddr,
        msg: &SipMessage,
        stated: &StatedOwners,
    ) -> Option<RouteParams> {
        let call_id = call_id_of(msg)?;
        let sender = self.registry.lookup_by_address(origin)?;
        let primary = if stated.primary.is_empty() { &sender.id } else { &stated.primary };
        let backup = if stated.backup == *primary { "" } else { stated.backup.as_str() };
        Some(self.sign(primary, backup, msg, call_id))
    }

    fn stickiness_primary<'p>(&self, params: &'p RouteParams) -> Option<&'p str> {
        params.get("w_pri").map(String::as_str).filter(|w| !w.is_empty())
    }

    fn stickiness_backup<'p>(&self, params: &'p RouteParams) -> Option<&'p str> {
        params.get("w_bak").map(String::as_str).filter(|w| !w.is_empty())
    }

    fn verified_cookie(&self, params: &RouteParams, msg: &SipMessage) -> Option<RouteParams> {
        self.own_fields(params, msg)
    }

    fn dialling_mark(&self, cookie: &RouteParams) -> Option<(String, String)> {
        self.mark_dialling(cookie)
    }

    fn marks_dialling(&self, params: &RouteParams) -> bool {
        self.dialling_marked(params)
    }
}
