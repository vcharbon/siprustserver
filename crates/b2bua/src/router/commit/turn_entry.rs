//! A turn's outbox entry (ADR-0055 §3): everything the turn sends off the
//! node, run in one go when the call's outbox releases it. It runs the turn's
//! first provisional of a re-INVITE, the ACK of the non-2xx final it took, the
//! answers to the CANCEL it took, then the transactions it relinquishes, its
//! statements to the media relay, its SIP in emission order, each message from
//! its home ([`super::send_home`]), its limiter releases and its requests to
//! outside services, and marks the turn [`Left`](TurnPoint::Left) last. Each is
//! a step of its own: one that panics keeps none behind it.
//!
//! The relay's statements go first: a description that leaves lets its reader
//! send at once (RFC 3264 §5.1, §6.1). They are queued, not awaited: a relay
//! that answers later than that reader speaks drops what it says meanwhile.

use std::sync::Arc;

use call::{Call, CallModelState, TxnKind};
use sip_message::header::Via;
use sip_message::{Method, SipRequest, SipResponse};
use sip_net::stream::PeerName;
use sip_txn::{HomeId, HomeSendError, NextHop, ServerTxnKey};

use super::held::HeldCancel;
use super::steps::Steps;
use crate::dispatch::HandlerFailure;
use crate::effects::{FireAndForgetEffect, OutboundBody, OutboundSipEffect, OutboundTxnMode};
use crate::router::callouts;
use crate::router::cannot_leave::{self, CannotLeave};
use crate::router::cut_short;
use crate::router::turn_mark::{reach, TurnKind};
use crate::router::wire::{self, Toward};
use crate::router::RouterCtx;
use crate::turn_probe::{EntryStep, Released, TurnPoint};

/// What one turn sends off the node.
pub(super) struct TurnEntry {
    pub ctx: Arc<RouterCtx>,
    pub call_ref: String,
    /// The record the turn landed, shared with the store: what a traced
    /// send and a callout read.
    pub call: Arc<Call>,
    pub now_ms: i64,
    /// The re-INVITE whose first provisional the turn's write records.
    pub trying: Option<SipRequest>,
    /// The branch of the client INVITE whose non-2xx final the turn took:
    /// the layer holds its ACK until this entry releases it.
    pub ack: Option<String>,
    /// The CANCEL the turn took: the layer holds its 200 and the INVITE's
    /// 487 until this entry releases them.
    pub cancel: Option<HeldCancel>,
    /// The Vias of the answered INVITEs whose server transactions go.
    pub relinquish: Vec<Via>,
    pub outbound: Vec<OutboundSipEffect>,
    /// The limiter holds the turn releases.
    pub limiter_releases: Vec<String>,
    /// The turn's requests to outside services.
    pub callouts: Vec<FireAndForgetEffect>,
    /// The turn's `Left` mark: its `(primary, backup)` version at `Logged`,
    /// whether it wrote, and what it was taken on.
    pub mark: ((i64, i64), bool, TurnKind),
}

impl TurnEntry {
    /// An entry of `call`'s turn sending `outbound` and nothing else, marked
    /// `mark` once it left.
    pub fn new(
        ctx: &Arc<RouterCtx>,
        call_ref: &str,
        call: Arc<Call>,
        now_ms: i64,
        outbound: Vec<OutboundSipEffect>,
        mark: ((i64, i64), bool, TurnKind),
    ) -> Self {
        Self {
            ctx: ctx.clone(),
            call_ref: call_ref.to_string(),
            call,
            now_ms,
            trying: None,
            ack: None,
            cancel: None,
            relinquish: Vec::new(),
            outbound,
            limiter_releases: Vec::new(),
            callouts: Vec::new(),
            mark,
        }
    }

    /// Send everything, then mark the turn left, `released` as it was. Never
    /// panics: each thing sent is a step of its own ([`Steps`]), and a panic
    /// is reported once they all ran ([`report_panicked`]), what no other turn
    /// sends again made good first ([`Self::make_good`]); `false` when a step
    /// panicked. [`Released::Superseded`]: the call's backup served the call
    /// since, so none of the turn's SIP, relay statements, limiter releases or
    /// outside requests leaves; the transactions its turn took go as a turn landing nothing
    /// leaves them ([`super::thaw_landing`]).
    pub async fn run(mut self, released: Released) -> bool {
        let mut steps = Steps::default();
        let superseded = released == Released::Superseded;
        let (statements, callouts): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.callouts).into_iter().partition(crate::anchor::is_statement);
        let ctx = &self.ctx;
        let call_ref = self.call_ref.as_str();
        if let Some(reinvite) = &self.trying {
            steps.run(self.answer_trying(reinvite, superseded)).await;
        }
        if let Some(branch) = &self.ack {
            steps.run(self.release_ack(branch)).await;
        }
        if let Some(held) = &self.cancel {
            steps.run(self.release_cancel(held)).await;
        }
        for via in &self.relinquish {
            steps.run(self.relinquish_answered(via)).await;
        }
        if !superseded {
            for eff in statements {
                steps.run(async { self.call_out(eff) }).await;
            }
            for eff in &self.outbound {
                steps.run(self.send(eff)).await;
            }
            for key in &self.limiter_releases {
                steps.run(async { self.release_limiter(key) }).await;
            }
            for eff in callouts {
                steps.run(async { self.call_out(eff) }).await;
            }
        }
        if steps.panicked() && !superseded {
            Box::pin(self.make_good(&mut steps)).await;
        }
        let (version, wrote, kind) = self.mark;
        let left = reach(ctx, call_ref, TurnPoint::Left, version, wrote, kind, Some(released));
        steps.run(left).await;
        report_panicked(ctx, call_ref, steps, released)
    }

    /// Do again, each a step of `steps`, what an entry that panicked may have
    /// kept from leaving and nothing else sends, to no effect where it left:
    /// the non-2xx it carries to the caller's initial INVITE, from the record
    /// whatever that reads ([`cut_short::send_stated_final`]), and the releases
    /// a call the turn ended owes ([`cut_short::release_owed`]). What the layer
    /// holds for the turn leaves at the layer's bound, or with the call.
    async fn make_good(&self, steps: &mut Steps) {
        let (ctx, call_ref) = (&self.ctx, self.call_ref.as_str());
        if self.refuses_the_caller() {
            cut_short::send_stated_final(ctx, call_ref, &self.call, steps).await;
        }
        if self.call.state == CallModelState::Terminated {
            cut_short::release_owed(ctx, call_ref, &self.call, steps).await;
        }
    }

    /// Whether the entry carries a non-2xx final of an INVITE to the caller.
    /// The record states one of her initial INVITE alone.
    fn refuses_the_caller(&self) -> bool {
        self.outbound.iter().any(|eff| match &eff.body {
            OutboundBody::Response(resp) => {
                resp.status() >= 300
                    && *resp.cseq().method() == Method::Invite
                    && eff.leg_id.as_ref() == Some(&self.call.a_leg.leg_id)
            }
            _ => false,
        })
    }

    /// Send the first provisional of `reinvite` or, for a turn its call's backup
    /// `superseded`, let its server transaction go unanswered.
    async fn answer_trying(&self, reinvite: &SipRequest, superseded: bool) {
        self.starts(EntryStep::Trying);
        if !superseded {
            let _ = self.ctx.txn.release_trying(reinvite).await;
        } else if let Some(key) = ServerTxnKey::of(reinvite) {
            let _ = self.ctx.txn.relinquish_unanswered_server(key).await;
        }
    }

    /// Let the server transaction of the answered INVITE received with `via` go.
    async fn relinquish_answered(&self, via: &Via) {
        self.starts(EntryStep::Relinquish);
        if let Some(branch) = via.branch() {
            let sent_by = sip_message::header::SentBy::of(via);
            let key = ServerTxnKey::invite(branch.to_string(), sent_by);
            let _ = self.ctx.txn.relinquish_server(key).await;
        }
    }

    /// Let the layer send the ACK it holds on the client INVITE at `branch`.
    async fn release_ack(&self, branch: &str) {
        self.starts(EntryStep::Ack);
        let _ = self.ctx.txn.release_ack(branch).await;
    }

    /// Let the layer send the answers to the CANCEL `held`.
    async fn release_cancel(&self, held: &HeldCancel) {
        self.starts(EntryStep::Cancel);
        held.release(&self.ctx, &self.call).await;
    }

    /// Tell the turn probe that the entry starts `step`.
    fn starts(&self, step: EntryStep) {
        self.ctx.turn_probe.entry_step(&self.ctx.config.self_ordinal, &self.call_ref, step);
    }

    /// Put the turn's message `eff` on the wire.
    async fn send(&self, eff: &OutboundSipEffect) {
        let (ctx, call_ref) = (&self.ctx, self.call_ref.as_str());
        ctx.turn_probe.send_step(&ctx.config.self_ordinal, call_ref).await;
        emit(ctx, call_ref, &self.call, eff, self.now_ms).await;
    }

    /// Queue the release of the limiter hold `key`.
    fn release_limiter(&self, key: &str) {
        self.starts(EntryStep::LimiterRelease);
        self.ctx.limiter.release(key);
        if crate::trace::sampled(&self.call) {
            crate::trace::emit::limiter(&self.call, self.now_ms, "release queued", key);
        }
    }

    /// Start the turn's request `eff` to an outside service.
    fn call_out(&self, eff: FireAndForgetEffect) {
        self.starts(EntryStep::Callout);
        start_callout(&self.ctx, &self.call, eff);
    }
}

/// Close the `steps` of an entry of `call_ref` released as `released`: a panic
/// is counted once and, on a call that lives on here, strikes it once, as a
/// panicked turn does. A call that ended is released by the turn that ended
/// it, one released here or served by its backup since needs no verdict, and
/// a verdict sent for none of them could meet a later call of its identity.
/// `true` when no step panicked.
pub(super) fn report_panicked(
    ctx: &RouterCtx,
    call_ref: &str,
    steps: Steps,
    released: Released,
) -> bool {
    if !steps.close(ctx, call_ref, "a call's outbox entry") {
        return true;
    }
    let gone = matches!(released, Released::CallReleased | Released::Superseded);
    let live = |state| state != CallModelState::Terminated;
    if !gone && ctx.state.model_state(call_ref).is_some_and(live) {
        ctx.reaper.report(call_ref, HandlerFailure::Panicked);
    }
    false
}

/// Start the off-turn request `eff` of `call` to an outside service, whose
/// answer a later turn takes (see `callouts`).
fn start_callout(ctx: &Arc<RouterCtx>, call: &Call, eff: FireAndForgetEffect) {
    match eff {
        FireAndForgetEffect::ReferAsyncHttp { call_ref, request } => {
            callouts::spawn_refer_callout(ctx, call, call_ref, request);
        }
        FireAndForgetEffect::ServiceHttpRequest {
            call_ref,
            correlation_id,
            endpoint,
            method,
            headers,
            body,
            content_type,
            timeout_ms,
        } => {
            callouts::spawn_service_http_callout(
                ctx,
                callouts::ServiceHttpCallout {
                    to: callouts::Caller::of(call_ref, call),
                    call_id: call.a_leg.call_id.to_string(),
                    correlation_id,
                    endpoint,
                    method,
                    headers,
                    body,
                    content_type,
                    timeout_ms,
                },
            );
        }
        FireAndForgetEffect::FailureAsyncHttp { call_ref, request, limiter, deadline } => {
            callouts::spawn_failure_callout(ctx, call, call_ref, request, limiter, deadline);
        }
        FireAndForgetEffect::ReleaseAsyncHttp { call_ref, request, limiter, deadline } => {
            callouts::spawn_release_callout(ctx, call, call_ref, request, limiter, deadline);
        }
        FireAndForgetEffect::LimiterAdmit {
            call_ref,
            correlation_id,
            key,
            change,
            held,
            entries,
        } => {
            callouts::spawn_limiter_admit_callout(
                ctx,
                callouts::LimiterAdmitCallout {
                    call_ref,
                    correlation_id,
                    key,
                    change,
                    held,
                    entries,
                },
            );
        }
        #[cfg(feature = "media")]
        FireAndForgetEffect::Anchor(command) => {
            if let Some(anchor) = &ctx.anchor {
                anchor.hand_over(command);
            }
        }
        // Taken in the turn: it never leaves the node.
        FireAndForgetEffect::Reenter(_) => {}
    }
}

/// Trace `eff`, a message of the sampled `call` going `out` to `dest`, raw
/// (ADR-0026): a typed message as its image, the datagram the transaction
/// layer sends, a retained one as the bytes it is, never a re-render; one
/// that may not leave as stopped, and what leaves in its place as sent
/// (ADR-0095).
fn trace_out(
    out: &wire::Toward<'_>,
    call: &Call,
    eff: &OutboundSipEffect,
    now_ms: i64,
    dest: std::net::SocketAddr,
) {
    let image: &[u8] = match &eff.body {
        OutboundBody::Request(req) => req.image(),
        OutboundBody::Response(resp) => resp.image(),
        OutboundBody::Datagram(emission) => emission.wire().0,
    };
    if wire::may_leave(out, image) {
        crate::trace::emit::sip_out(call, now_ms, dest, image);
    } else {
        crate::trace::emit::sip_stopped(call, now_ms, dest, image);
        if let Some(stand_in) = wire::stand_in(image) {
            crate::trace::emit::sip_out(call, now_ms, dest, stand_in.image());
        }
    }
}

/// Put the outbound SIP `eff` of `call` on the wire, traced and counted.
pub(in crate::router) async fn emit(
    ctx: &RouterCtx,
    call_ref: &str,
    call: &Call,
    eff: &OutboundSipEffect,
    now_ms: i64,
) {
    let home = super::send_home::home_of(&ctx.config, call, eff);
    let connected = |peer: &PeerName| ctx.txn.address_of(peer, home?);
    let hop = match super::send_home::hop_of(call, eff, connected) {
        Ok(hop) => hop,
        Err(why) => return cannot_leave::fail(ctx, call_ref, call.incarnation(), eff, why),
    };
    let dest = hop.address;
    let Some(home) = home else {
        cannot_leave::fail(ctx, call_ref, call.incarnation(), eff, CannotLeave::UnservedHome);
        return;
    };
    if !ctx.txn.is_over_connections(home) && cannot_leave::too_long(eff, dest) {
        cannot_leave::fail(ctx, call_ref, call.incarnation(), eff, CannotLeave::TooLong);
        return;
    }
    let unserved = || {
        cannot_leave::fail(ctx, call_ref, call.incarnation(), eff, CannotLeave::UnservedHome);
    };
    // Meter outbound requests we originate/relay (the in-dialog keepalive
    // OPTIONS lands here) — pairs with inbound responses_total{OPTIONS,200} to
    // isolate the keepalive round-trip (sent vs answered) on the b2bua itself.
    if let OutboundBody::Request(req) = &eff.body {
        ctx.metrics.record_request_out(req.method().as_str());
    }
    let out = wire::toward(ctx, call, eff.leg_id.as_deref());
    if crate::trace::sampled(call) {
        trace_out(&out, call, eff, now_ms, dest);
    }
    match (&eff.body, &eff.mode) {
        // A retained emission's repeat (RFC 3261 §13.3.1.4 / §13.2.2.4,
        // RFC 3262 §3): the bytes as they are, past every transaction — the
        // server txn that sent the original is `Accepted` and would drop a
        // second final; the ACK never had one. Counted as it leaves, under
        // the label captured when it was retained.
        (OutboundBody::Datagram(emission), _) => {
            let repeated = emission.repeated();
            ctx.metrics.record_retransmit(
                emission.repeat().ladder(),
                repeated.method(),
                repeated.code(),
            );
            let (wire, _) = emission.wire();
            let sent = out.send_raw_on(repeat_call_id(call, eff), wire.to_vec(), hop, home);
            if let Err(HomeSendError::Unserved(_)) = sent.await {
                unserved();
            }
        }
        // A response goes through its server transaction, whatever the mode
        // says: `Raw` is for requests, and the only raw path for response
        // bytes is a retained `Datagram` (ADR-0032 X3). The layer sends the
        // response's image verbatim, so what a rule retained from that
        // same image is what leaves here.
        (OutboundBody::Response(resp), mode) => {
            debug_assert!(
                !matches!(mode, OutboundTxnMode::Raw),
                "a raw response bypass is a retained datagram, never a re-serialized Response: {}",
                eff.label
            );
            // The layer holds the To-tag to the bound one; a rule that
            // retained this image for a repeat must have composed it
            // right, or the repeat and the wire disagree.
            let sent = if refusal_awaiting_ack(call, eff, resp) {
                out.send_refusal_awaiting_ack_on(resp.clone(), dest, home).await
            } else {
                out.send_response_on(resp.clone(), dest, home).await
            };
            match sent {
                Ok(sent) => debug_assert!(
                    sent == *resp.image(),
                    "{}: the response left re-rendered under the bound To-tag",
                    eff.label
                ),
                Err(HomeSendError::Unserved(_)) => unserved(),
                Err(HomeSendError::Closed) => {}
            }
        }
        (OutboundBody::Request(req), OutboundTxnMode::NewClient(kind)) => {
            if let Err(HomeSendError::Unserved(_)) =
                out.send_request_on(req.clone(), hop, *kind, home).await
            {
                unserved();
            }
        }
        (OutboundBody::Request(req), OutboundTxnMode::Raw | OutboundTxnMode::HopAck) => {
            // A CANCEL reuses its INVITE's branch, and the INVITE client txn
            // owns WHEN it may go on the wire (RFC 3261 §9.1: held until the
            // branch's first provisional, dropped at Timer B) — so it goes
            // through `send_request`, whose CANCEL path sends raw once the
            // txn allows it. An ACK goes through it too, raw: the Accepted
            // INVITE client txn of its 2xx keeps it, and replays it to a
            // repeat of that 2xx once this call is released (RFC 6026 §7.2).
            let sent = if matches!(*req.method(), Method::Ack | Method::Cancel) {
                out.send_request_on(req.clone(), hop, TxnKind::Invite, home).await.map(drop)
            } else {
                send_raw_request(&out, req, hop, home).await
            };
            if let Err(HomeSendError::Unserved(_)) = sent {
                unserved();
            }
        }
        (OutboundBody::Request(req), OutboundTxnMode::ServerResponse) => {
            // A request tagged ServerResponse is a misuse; send raw as a fallback.
            if let Err(HomeSendError::Unserved(_)) = send_raw_request(&out, req, hop, home).await {
                unserved();
            }
        }
    }
}

/// Send `req` raw by `out` to `hop` from `home`, counted under its own Call-ID.
async fn send_raw_request(
    out: &Toward<'_>,
    req: &SipRequest,
    hop: NextHop,
    home: HomeId,
) -> Result<(), HomeSendError> {
    out.send_raw_on(req.call_id().as_str(), req.image().to_vec(), hop, home).await
}

/// Whether `resp`, sent on `eff`'s leg, refuses the peer's INVITE whose
/// refusal the landed `call` awaits the ACK of (ADR-0064 §5): its server
/// transaction then hands that ACK up.
fn refusal_awaiting_ack(call: &Call, eff: &OutboundSipEffect, resp: &SipResponse) -> bool {
    let refuses_invite = resp.status() >= 300 && *resp.cseq().method() == Method::Invite;
    let (Some(leg_id), Some(our_tag), Some(peer_tag)) =
        (eff.leg_id.as_deref(), resp.to().tag(), resp.from().tag())
    else {
        return false;
    };
    let id = call::DialogId { our_tag: our_tag.to_string(), peer_tag: peer_tag.to_string() };
    let awaited = call::helpers::refusal_unacknowledged(call, leg_id, &id);
    refuses_invite && awaited == Some(i64::from(resp.cseq().seq()))
}

/// The Call-ID the repeat `eff` of a retained emission counts under: its
/// leg's, which every message of the leg's dialogs carries (RFC 3261 §12).
/// Every repeat names its leg.
fn repeat_call_id<'a>(call: &'a Call, eff: &OutboundSipEffect) -> &'a str {
    let leg = eff.leg_id.as_deref().and_then(|leg_id| call::helpers::find_leg(call, leg_id));
    debug_assert!(leg.is_some(), "a repeat names no leg of its call: {:?}", eff.leg_id);
    leg.map_or("", |leg| leg.call_id.as_str())
}

#[cfg(test)]
#[path = "unserved_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "entry_panic_tests.rs"]
mod panic_tests;

#[cfg(all(test, feature = "media"))]
#[path = "entry_statement_tests.rs"]
mod statement_tests;

#[cfg(test)]
#[path = "entry_final_tests.rs"]
mod final_tests;

#[cfg(all(test, feature = "media"))]
#[path = "entry_release_tests.rs"]
mod release_tests;
