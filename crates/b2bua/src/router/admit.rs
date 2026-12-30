//! The router's rungs of the admission ladder (ADR-0037): a new INVITE is
//! judged at ingress — capacity, shed, panic-ELU, bucket, event queue, in
//! [`LADDER`](crate::admission::LADDER) order — before the dispatch offer, so
//! a refusal opens no per-call queue and waits for no handler permit. An
//! INVITE on the identity of a call a peer discharged is refused ahead of
//! the rungs ([`super::discharged`]). A
//! refused INVITE is answered through its server transaction, which absorbs
//! its retransmissions and the ACK, and is counted once. An admitted one
//! spends its CPS token when the offer queues its turn, and counts against
//! the live-call ceiling as an [`UnbornCall`] until its turn creates the
//! call. A copy of a call that is live or admitted — its INVITE merged back on
//! a new branch, matching its Call-ID, From-tag and CSeq (RFC 3261 §8.2.2.2) —
//! is not a new call and is not judged. An INVITE on the identity with
//! another CSeq is a new request (§8.1.3.5), judged as any other.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use call::Call;
use sip_message::{SipRequest, SipResponse};
use sip_txn::TransactionLayer;

use super::materialise::names_caller_invite;
use super::responses::build_unborn_503;
use super::sender::Sender;
use super::RouterCtx;
use crate::admission::{class_of, first_refusal, Refusals, RouterReadings};
use crate::capacity::{CapacityReading, Occupancy};
use crate::dispatch::DispatchClass;
use crate::new_calls::Refusal;

/// New calls admitted at ingress whose turn has not created their call yet,
/// by `callRef` and INVITE CSeq number. Clone shares them.
#[derive(Debug, Clone, Default)]
pub(crate) struct Unborn {
    inner: Arc<UnbornInner>,
}

#[derive(Debug, Default)]
struct UnbornInner {
    total: AtomicU64,
    by_call: Mutex<ByCall>,
}

/// The admitted INVITEs not born yet of each `callRef`.
type ByCall = HashMap<Arc<str>, Vec<HeldInvite>>;

/// One admitted INVITE not born yet.
#[derive(Debug)]
struct HeldInvite {
    cseq: u32,
    /// The authenticated peer that sent it, or its trust zone, if either is known.
    peer: Option<Arc<str>>,
    holds: u32,
}

impl Unborn {
    /// Admitted calls not born yet.
    pub(crate) fn count(&self) -> u64 {
        self.inner.total.load(Ordering::Acquire)
    }

    /// The live calls `live` reads, plus the admitted ones not born yet.
    /// The unborn count is read first: a birth between the two reads is then
    /// counted twice, never missed.
    pub(crate) fn with_live(&self, live: impl FnOnce() -> u64) -> u64 {
        let unborn = self.count();
        unborn + live()
    }

    /// Whether a new call on `call_ref` whose INVITE carries CSeq `cseq` is
    /// admitted and not born yet.
    pub(super) fn holds(&self, call_ref: &str, cseq: u32) -> bool {
        self.any(call_ref, |held| held.cseq == cseq)
    }

    /// Whether the call [`holds`](Self::holds) tells of is of `peer`, the
    /// authenticated one that sent its INVITE.
    fn holds_of(&self, call_ref: &str, cseq: u32, peer: Option<&str>) -> bool {
        self.any(call_ref, |held| held.cseq == cseq && held.peer.as_deref() == peer)
    }

    /// Whether a new call on `call_ref` is admitted and not born yet, sent by
    /// another authenticated peer than `peer`, one of them being nobody known
    /// included.
    pub(super) fn holds_of_another(&self, call_ref: &str, peer: Option<&str>) -> bool {
        self.any(call_ref, |held| held.peer.as_deref() != peer)
    }

    fn any(&self, call_ref: &str, is: impl Fn(&HeldInvite) -> bool) -> bool {
        self.inner.lock().get(call_ref).is_some_and(|held| held.iter().any(is))
    }

    /// One more admitted call on `call_ref`, its INVITE carrying CSeq `cseq` and
    /// sent by the authenticated `peer`, if any, until the returned hold is dropped.
    pub(super) fn admit(&self, call_ref: &str, cseq: u32, peer: Option<&Arc<str>>) -> UnbornCall {
        let mut by_call = self.inner.lock();
        let call_ref: Arc<str> =
            by_call.get_key_value(call_ref).map_or_else(|| Arc::from(call_ref), |(k, _)| k.clone());
        let held = by_call.entry(call_ref.clone()).or_default();
        match held.iter_mut().find(|held| held.cseq == cseq) {
            Some(held) => held.holds += 1,
            None => held.push(HeldInvite { cseq, peer: peer.cloned(), holds: 1 }),
        }
        drop(by_call);
        self.inner.total.fetch_add(1, Ordering::AcqRel);
        UnbornCall { inner: self.inner.clone(), call_ref, cseq }
    }
}

impl UnbornInner {
    fn lock(&self) -> std::sync::MutexGuard<'_, ByCall> {
        crate::poison::locked(&self.by_call, crate::poison::ADMIT_BY_CALL)
    }
}

/// One new call admitted at ingress and not born yet. Its turn carries it and
/// drops it once the call is created; every other exit — a discard at the
/// offer, the store-fault 500, the identity guard's 500, a reaper gate, an
/// aborted or panicking body — drops it with the turn.
#[derive(Debug)]
pub(crate) struct UnbornCall {
    inner: Arc<UnbornInner>,
    call_ref: Arc<str>,
    cseq: u32,
}

/// Runs while a panicking turn unwinds, so nothing in it panics: a panic
/// there aborts the process.
impl Drop for UnbornCall {
    fn drop(&mut self) {
        let mut by_call = self.inner.lock();
        if let Some(held) = by_call.get_mut(&self.call_ref) {
            if let Some(held) = held.iter_mut().find(|held| held.cseq == self.cseq) {
                held.holds = held.holds.saturating_sub(1);
            }
            held.retain(|held| held.holds > 0);
            if held.is_empty() {
                by_call.remove(&self.call_ref);
            }
        }
        drop(by_call);
        self.inner.total.fetch_sub(1, Ordering::Release);
    }
}

/// Whether the new INVITE `req` of `call_ref` is a copy (RFC 3261 §8.2.2.2)
/// of a new call admitted and not born yet or of the live call: same
/// `callRef` and CSeq number. A copy is offered to that call unjudged. A
/// queue another request opened is no admitted call.
pub(super) fn is_copy(ctx: &RouterCtx, call_ref: &str, req: &SipRequest) -> bool {
    invite_here(ctx, call_ref, req.cseq().seq())
}

/// Whether the INVITE of `call_ref` carrying CSeq `cseq` that `sender` cancels is
/// here, as [`invite_here`] tells, and nobody else's.
pub(super) fn cancelled_here(
    ctx: &RouterCtx,
    call_ref: &str,
    cseq: u32,
    sender: Sender<'_>,
) -> bool {
    let its_own = |call: &Call| copies(call, cseq) && Sender::with(&call.a_leg) == sender;
    ctx.unborn.holds_of(call_ref, cseq, sender.name())
        || ctx.state.resident(call_ref).is_some_and(|call| its_own(&call))
}

/// Whether the INVITE of `call_ref` carrying CSeq `cseq` is here: admitted
/// and not born yet, or the live call's own.
pub(super) fn invite_here(ctx: &RouterCtx, call_ref: &str, cseq: u32) -> bool {
    // The hold is read first: a turn creates its call before dropping its
    // hold, so a birth between the two reads is still seen.
    ctx.unborn.holds(call_ref, cseq)
        || ctx.state.resident(call_ref).is_some_and(|call| copies(&call, cseq))
}

/// Whether an INVITE carrying CSeq `cseq` on `call`'s identity is a copy of
/// `call`'s own: its INVITE carries the same CSeq.
fn copies(call: &Call, cseq: u32) -> bool {
    call.a_leg_invite.cseq == cseq
}

/// Whether `req`, a copy of `call`'s own INVITE, retransmits that INVITE
/// once answered: it names the INVITE's server transaction
/// ([`names_caller_invite`]), which sent its final, so the copy is owed no
/// other (RFC 3261 §17.2.1). Any other copy is judged at its turn
/// (`super::unrestored`).
fn retransmits_answered(call: &Call, req: &SipRequest) -> bool {
    call.a_leg.invite_final_sent().is_some() && names_caller_invite(call, req)
}

/// Whether the new INVITE `req` of `call_ref` retransmits the live call's
/// answered INVITE after its transaction ended ([`retransmits_answered`]):
/// then it is absorbed as it arrives, before any turn. The transaction the
/// layer opened for it, which arms no 100 before a consult (ADR-0070), is
/// relinquished with nothing sent, and the copy is counted refused.
pub(super) async fn absorbs_retransmission(
    ctx: &RouterCtx,
    call_ref: &str,
    req: &SipRequest,
) -> bool {
    let live = ctx.state.resident(call_ref);
    if !live.is_some_and(|call| retransmits_answered(&call, req)) {
        return false;
    }
    if let Some(key) = sip_txn::ServerTxnKey::of(req) {
        let _ = ctx.txn.relinquish_server(key).await;
    }
    ctx.metrics.new_calls().refuse_copy();
    true
}

/// Judge the new INVITE `req` of `call_ref`, from `src` on the home at place
/// `home`, sent by the authenticated `peer`, if any, offered as `dispatch`: refused on the identity of a call a peer
/// discharged ([`super::discharged`]), then on the router rungs. Refused, it
/// is answered from that home and counted here and `None` is returned;
/// admitted, the returned hold counts it until its call is born.
pub(super) async fn admit(
    ctx: &RouterCtx,
    call_ref: &str,
    req: &SipRequest,
    (src, home, peer): (SocketAddr, u8, Option<&Arc<str>>),
    dispatch: DispatchClass,
) -> Option<UnbornCall> {
    if super::discharged::refuses(ctx, req) {
        super::discharged::refuse(ctx, req, (src, home)).await;
        return None;
    }
    match judge(ctx, call_ref, req, dispatch) {
        Some(reason) => {
            answer(&ctx.txn, &ctx.refusals, req, (src, home)).await;
            ctx.metrics.new_calls().reject(reason, class_of(req));
            None
        }
        None => Some(ctx.unborn.admit(call_ref, req.cseq().seq(), peer)),
    }
}

/// The first router rung that refuses the new INVITE `req` of `call_ref`
/// offered as `dispatch`; `None` when every rung admits it.
fn judge(
    ctx: &RouterCtx,
    call_ref: &str,
    req: &SipRequest,
    dispatch: DispatchClass,
) -> Option<Refusal> {
    first_refusal(class_of(req), &Readings { ctx, call_ref, dispatch })
}

/// The router's rung inputs for one new INVITE of `call_ref` offered as
/// `dispatch`.
struct Readings<'a> {
    ctx: &'a RouterCtx,
    call_ref: &'a str,
    dispatch: DispatchClass,
}

impl RouterReadings for Readings<'_> {
    fn capacity(&self) -> CapacityReading {
        self.ctx.capacity.reading(occupancy(self.ctx))
    }
    fn at_threshold(&self) -> bool {
        self.ctx.dispatcher.at_threshold(self.call_ref, self.dispatch)
    }
    fn panic_elu(&self) -> (f64, f64) {
        self.ctx.overload.panic_elu()
    }
    fn holds_token(&self) -> bool {
        self.ctx.overload.holds_token()
    }
    fn event_queue_refusing(&self) -> bool {
        self.ctx.readiness.queue_gate().is_some_and(|gate| gate.read())
    }
}

/// The live calls and transactions a new call is judged against: the calls
/// admitted and not born yet count as calls. Its own INVITE server
/// transaction is not one of them.
fn occupancy(ctx: &RouterCtx) -> Occupancy {
    Occupancy {
        calls: ctx.unborn.with_live(|| ctx.state.active_count() as u64),
        transactions: (ctx.txn.metrics().active_transactions() as u64).saturating_sub(1),
    }
}

/// The new INVITE's turn is queued: it spends a CPS token. The router's run
/// loop is the bucket's only taker, so a normal INVITE finds the token its
/// bucket rung saw; an emergency one spends one only when one is there.
pub(super) fn queued(ctx: &RouterCtx) {
    ctx.overload.spend_token();
}

/// Answer the new INVITE `req` from `src` on the home at place `home`,
/// refused by a rung, through its server transaction
/// ([`reply_to`](super::reply_to::reply_to)). The caller counts it. A request
/// whose lines no response can echo is left to its transaction's lifetime.
pub(super) async fn answer(
    txn: &TransactionLayer,
    refusals: &Refusals,
    req: &SipRequest,
    arrival: (SocketAddr, u8),
) {
    let Ok(resp) = refusals.answer(req) else { return };
    send(txn, resp, req, arrival).await;
}

/// Answer `req`, a new INVITE `arrival` names the sender and the home of,
/// refused for `reason` before any decision and with no call born, the bare
/// 503 through its server transaction, from that home, and count it as a
/// refused new call. Its To-tag is derived from `req`, so every copy draws the
/// same one; a request whose lines no response can echo is left to its
/// transaction's lifetime.
pub(super) async fn refuse_unborn(
    ctx: &RouterCtx,
    req: &SipRequest,
    arrival: (SocketAddr, u8),
    reason: Refusal,
) {
    ctx.metrics.new_calls().reject(reason, class_of(req));
    let minted = ctx.stateless_tagger.for_request(req);
    let advertised = &ctx.config.minted_final_advertisement;
    let Ok(resp) = build_unborn_503(req, minted, advertised) else { return };
    send(&ctx.txn, resp, req, arrival).await;
}

/// Send `resp`, the final refusing the new INVITE `req` from `src` on the
/// home at place `home`, through its server transaction
/// ([`reply_to`](super::reply_to::reply_to)), from that home.
pub(super) async fn send(
    txn: &TransactionLayer,
    resp: SipResponse,
    req: &SipRequest,
    (src, home): (SocketAddr, u8),
) {
    let dest = super::reply_to::reply_to(txn, req, (src, home));
    let _ = txn.send_response_on(resp, dest, sip_txn::HomeId::new(home)).await;
}

#[cfg(test)]
mod tests;
