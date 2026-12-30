//! The owner rule on the response path (ADR-0055 §8): a response bound for a
//! worker goes to the owner that holds its transaction; if that owner is not
//! alive, to the call's other owner; a call with one owner goes to it.
//!
//! The owners are read off the cookie of the Via this proxy pushed on the
//! request (`core/request/via_cookie`): the call's primary and backup. Without
//! one there, off the proxy's own Record-Route entry naming the worker the
//! response is for. A response whose Via carries no cookie and names no
//! worker — a stranger's request — follows its Via.
//!
//! The owner holding the transaction is the worker the response's next Via
//! names by its sent-by, when that worker is one of the cookie's; else, the
//! address having stopped naming it, the cookie's primary. An INVITE response
//! whose Via cookie carries the signed dialling mark — a leg's dialling
//! INVITE whose worker stated the call's primary — is held by the cookie's
//! primary, whichever owner sent the INVITE: the primary takes the INVITE's
//! client transaction over from the call record. It goes there while the
//! strategy reads the primary alive, else to the backup, as a request on the
//! cookie does. A CANCEL repeats the Via of its INVITE (RFC 3261 §9.1),
//! whichever owner sends it, and its sender alone awaits the answer: a primary
//! that takes the call back ends its own copy of the CANCEL on the INVITE's
//! final. Its response is held by the owner that sent it, which the `received`
//! and `rport` this proxy stamped on that Via name; where they name neither
//! owner, a translated source address, the sent-by decides. Every other
//! response is held by the owner the sent-by names: a request the other owner
//! sent under that Via is one the named owner takes back with the call. A
//! holder alive at the address its Via names is reached by that Via
//! ([`OwnerRoute::Via`]), at its `received` and `rport`. The holder holds its
//! transaction while the proxy does not read it `Dead`: a departed address
//! reads `Dead` for its window (`registry::tombstone`). At an address it
//! moved to, the holder takes the response once its dialogs are routed to it
//! (`Alive` or `Slow`), or, not yet probed (`Unknown`), once its endpoint
//! reads ready, the node having parked what it reclaims (ADR-0055 §8); a new
//! address not ready holds no transaction of the call. Past that, the
//! strategy places the response as it places a request on the cookie
//! (`RoutingStrategy::decode_stickiness`): the cookie's two workers are the
//! call's two owners, and the one it picks while the holder is not alive is
//! the other.

use sip_message::header::Via;
use sip_message::{Method, SipMessage};

use crate::addr::ProxyAddr;
use crate::headers::{cookie_params, via_cookie_params};
use crate::registry::{WorkerEntry, WorkerHealth};
use crate::strategy::{DecodeResult, RouteParams};

use super::super::ProxyCore;

/// Where a response bound for a worker goes.
pub(super) enum OwnerRoute {
    /// Along its next Via: the owner holding its transaction is there, or no
    /// cookie names the call's owners. `owner_named`: a verified cookie names
    /// that owner, so it is a worker whatever else that Via says.
    Via { owner_named: bool },
    /// To this address: the holder's own, moved since, or the other owner's.
    To(ProxyAddr),
    /// No owner can take it.
    Nowhere,
}

impl ProxyCore {
    /// The owner rule for `msg`, a response whose top Via is `ours` and whose
    /// next Via is `next`. With `for_a_worker` false the registry names nothing:
    /// only a cookie on `ours` can name an owner.
    pub(super) fn owner_route(
        &self,
        msg: &SipMessage,
        ours: &Via,
        next: &Via,
        for_a_worker: bool,
    ) -> OwnerRoute {
        let worker_at = |(host, port): (&str, u16)| {
            let addr = ProxyAddr::new(host, port);
            for_a_worker.then(|| self.registry.lookup_by_address(&addr)).flatten()
        };
        let named = worker_at(next.sent_by().pair());
        let dead = named.as_ref().filter(|n| n.health == WorkerHealth::Dead);
        let cookie = self
            .strategy
            .verified_cookie(&via_cookie_params(ours), msg)
            .or_else(|| self.record_route_cookie(msg, &dead?.id));
        let Some(cookie) = cookie else {
            return match dead {
                Some(dead) => self.moved(dead).map_or(OwnerRoute::Nowhere, OwnerRoute::To),
                None => OwnerRoute::Via { owner_named: false },
            };
        };
        let primary = self.strategy.stickiness_primary(&cookie).unwrap_or_default();
        let backup = self.strategy.stickiness_backup(&cookie).unwrap_or_default();
        let held_by_primary =
            answers(msg, Method::Invite) && self.strategy.marks_dialling(&via_cookie_params(ours));
        if held_by_primary && named.as_ref().is_none_or(|n| n.id != primary) {
            return self.placed_on(&cookie, msg);
        }
        let owner = |n: &WorkerEntry| n.id == primary || n.id == backup;
        let sender =
            answers(msg, Method::Cancel).then(|| worker_at(next.response_target())).flatten();
        let named = sender.filter(owner).or(named);
        let holder = named.as_ref().filter(|n| owner(n)).map_or(primary, |n| n.id.as_str());
        if named.as_ref().is_some_and(|n| n.id == holder && n.health != WorkerHealth::Dead) {
            return OwnerRoute::Via { owner_named: true };
        }
        let at_now = self.registry.resolve(holder).filter(|w| self.takes_responses(w));
        if let Some(holder) = at_now {
            return OwnerRoute::To(holder.address);
        }
        self.placed_on(&cookie, msg)
    }

    /// Where the strategy places `msg` on `cookie`, as it places a request on
    /// it (`RoutingStrategy::decode_stickiness`).
    fn placed_on(&self, cookie: &RouteParams, msg: &SipMessage) -> OwnerRoute {
        match self.strategy.decode_stickiness(cookie, msg) {
            DecodeResult::Forward { target, .. } | DecodeResult::ForwardBackup { target, .. } => {
                OwnerRoute::To(target)
            }
            DecodeResult::Reject { .. }
            | DecodeResult::Unknown { .. }
            | DecodeResult::Unroutable => OwnerRoute::Nowhere,
        }
    }

    /// The address the worker `dead` names holds now, when it is a member at
    /// another address that takes its responses.
    fn moved(&self, dead: &WorkerEntry) -> Option<ProxyAddr> {
        self.registry
            .resolve(&dead.id)
            .filter(|w| w.address != dead.address && self.takes_responses(w))
            .map(|w| w.address)
    }

    /// Whether the owner `w`, at its current address, takes a response for a
    /// transaction it holds: its dialogs are routed to it (`Alive`, `Slow`), or
    /// the probe has not judged it yet (`Unknown`) and its endpoint reads ready.
    fn takes_responses(&self, w: &WorkerEntry) -> bool {
        w.serves_dialogs()
            || (w.health == WorkerHealth::Unknown && !self.registry.away_ordinals().contains(&w.id))
    }

    /// The cookie of the bottommost of the proxy's own Record-Route entries
    /// (whichever its core) whose cookie names `worker` as primary (why the
    /// bottommost: ADR-0009 X1). The strategy verifies it when it places the
    /// response on it.
    fn record_route_cookie(&self, msg: &SipMessage, worker: &str) -> Option<RouteParams> {
        let SipMessage::Response(resp) = msg else { return None };
        resp.list::<sip_message::header::RecordRouteEntry>()
            .unwrap_or_default()
            .iter()
            .rev()
            .filter(|entry| {
                let (host, port) = entry.uri().host_port();
                self.signs.is_own_addr(host, port)
            })
            .map(|entry| cookie_params(entry.uri()))
            .find(|params| self.strategy.stickiness_primary(params) == Some(worker))
    }
}

/// Whether `msg` is a response to a `method`.
fn answers(msg: &SipMessage, method: Method) -> bool {
    matches!(msg, SipMessage::Response(r) if r.cseq().method() == method)
}
