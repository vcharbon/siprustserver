//! Self-generated UAS finals: the synthesized response to its stamped top Via's
//! response target (RFC 3261 §18.2.2, RFC 3581 §4), the refusal of a new request
//! (one 503 for every copy, [`crate::refusals`]), the select-failure → 503
//! mapping, and the rule that an ACK is never answered (RFC 3261 §17): a reject
//! of an ACK drops it. The ACK to a non-2xx final sent here is recognised by its
//! To-tag (`route`), so sending one writes no memo.
//! Relayed responses do NOT live here — see `core/response`.

use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::header::HeaderValue;
use sip_message::types::SipHeader;
use sip_message::{Method, SipRequest, SipResponse};

use crate::cancel_lru::retransmit_key;
use crate::observability::metrics::{Direction, MessageResult, NoTargetDrop, RoutingDecisionKind};
use crate::refusals::Repeat;
use crate::strategy::SelectError;
use crate::trace::emit;
use sip_message::received::{observed_source, response_destination};

use super::super::ProxyCore;
use super::{Arrival, RouteOutcome};

/// The reject reason of a copy of a request this hop answered itself,
/// absorbed past its sender's schedule (ADR-0063 §1).
const COPY_PAST_SCHEDULE: &str = "copy_past_schedule";

/// `value` as a wire header line for the response generator's extra headers.
pub(super) fn extra_header(value: impl HeaderValue) -> SipHeader {
    let name = value.name();
    SipHeader { name: name.as_wire_str().into(), value: value.to_wire().into() }
}

impl ProxyCore {
    /// Reject `req` locally: answer it with `status`, counted under `metric`,
    /// remembered so its copies draw it on their sender's schedule and are
    /// absorbed past it (ADR-0063 §1), counted `copy_past_schedule`. It is remembered only once
    /// it left: a request in that memo has its final ([`has_left_before`](Self::has_left_before)).
    /// An ACK is never answered (RFC 3261 §17), so a rejected ACK is dropped,
    /// counted `ack_not_answered`.
    pub(in crate::core) async fn reply_reject(
        &self,
        req: &SipRequest,
        arrival: Arrival<'_>,
        status: u16,
        reason: &str,
        extra: &[SipHeader],
        metric: &str,
    ) -> RouteOutcome {
        let rejected = RouteOutcome { decision: RoutingDecisionKind::Reject, target: None };
        if req.method() == Method::Ack {
            self.metrics.record_reject("ack_not_answered");
            return rejected;
        }
        let now_ms = self.now_ms();
        let repeat = self.refusals.repeat_reject(req, now_ms);
        if repeat == Some(false) {
            self.metrics.record_reject(COPY_PAST_SCHEDULE);
            return rejected;
        }
        self.reply(req, arrival, status, reason, extra).await;
        if repeat.is_none() {
            self.refusals.remember_reject(req, now_ms);
        }
        self.metrics.record_reject(metric);
        rejected
    }

    /// A request whose forward the socket refused as past the largest UDP
    /// payload: 513 (RFC 3261 §21.5.14), counted `message_too_large` once,
    /// every later copy drawing the same 513 from
    /// [`repeat_refusal`](Self::repeat_refusal) and its CANCEL a 200. An ACK is
    /// dropped.
    pub(super) async fn reply_too_large(
        &self,
        req: &SipRequest,
        arrival: Arrival<'_>,
    ) -> RouteOutcome {
        if req.method() == Method::Ack {
            self.metrics.record_reject("ack_not_answered");
        } else {
            let refused = self.refusals.refuse_too_large(req, arrival.src, self.now_ms());
            if let Ok(resp) = refused {
                self.send_own_final(req, arrival, &resp).await;
            }
            self.metrics.record_reject("message_too_large");
        }
        RouteOutcome { decision: RoutingDecisionKind::Reject, target: None }
    }

    /// A Request-URI this hop cannot read: 400, counted `malformed_request_uri`.
    pub(super) async fn reply_malformed_uri(
        &self,
        req: &SipRequest,
        arrival: Arrival<'_>,
    ) -> RouteOutcome {
        self.reply_reject(req, arrival, 400, "Bad Request", &[], "malformed_request_uri").await
    }

    /// A Request-URI, or the loose Route that is the next hop, whose scheme
    /// names no host this hop can forward to: 416, counted
    /// `unsupported_uri_scheme`.
    pub(super) async fn reply_unsupported_scheme(
        &self,
        req: &SipRequest,
        arrival: Arrival<'_>,
    ) -> RouteOutcome {
        self.reply_reject(
            req,
            arrival,
            416,
            "Unsupported URI Scheme",
            &[],
            "unsupported_uri_scheme",
        )
        .await
    }

    /// Refuse the new request `req` with the bare 503, counted once under
    /// `metric`: every later copy
    /// draws the same 503 from [`repeat_refusal`](Self::repeat_refusal).
    /// A request whose lines no response can echo is counted and left
    /// unanswered.
    pub(in crate::core) async fn refuse_new(
        &self,
        req: &SipRequest,
        arrival: Arrival<'_>,
        metric: &str,
    ) -> RouteOutcome {
        if let Ok(resp) = self.refusals.refuse(req, arrival.src, self.now_ms()) {
            self.send_own_final(req, arrival, &resp).await;
        }
        self.metrics.record_reject(metric);
        RouteOutcome { decision: RoutingDecisionKind::Reject, target: None }
    }

    /// Tell the sender of `req` that its handling panicked, before anything left for it
    /// (ADR-0051 §5): the bare 503 to a new INVITE, whose previous hop reroutes it, and, on a
    /// connection, which brings no copy, what a request nobody takes draws there (ADR-0090
    /// §4). A copy of a request already refused draws that refusal, and one of a request
    /// forwarded or rejected nothing. Any other datagram is dropped for its next copy, and an
    /// ACK is never answered.
    pub(in crate::core) async fn refuse_panicked(&self, req: &SipRequest, arrival: Arrival<'_>) {
        let opens_a_call = *req.method() == Method::Invite && req.to().tag().is_none();
        if *req.method() == Method::Ack || !(opens_a_call || arrival.on.is_some()) {
            return;
        }
        if self.repeat_refusal(req, arrival).await.is_none() {
            if self.has_left_before(req) {
                return;
            }
            self.refuse_undelivered(req, arrival, "handling_panicked").await;
        }
        if opens_a_call {
            self.traces.close(req.call_id().as_str());
        }
    }

    /// Whether something left for an earlier copy of `req`, whose own handling sent nothing: a
    /// reject, or a forward, whose hop is remembered on the point of leaving
    /// ([`route_request`](Self::route_request)). A CANCEL's hop is not remembered: its final
    /// says nothing of its INVITE (RFC 3261 §9.1).
    fn has_left_before(&self, req: &SipRequest) -> bool {
        let from = req.from();
        let key = retransmit_key(
            req.top_via(),
            req.call_id().as_str(),
            from.tag(),
            req.method().as_str(),
            req.cseq().seq(),
        );
        self.refusals.repeat_reject(req, self.now_ms()).is_some()
            || self.cancel_lru.lookup(&key).is_some()
    }

    /// Answer a copy of a refused request with that refusal's bytes on its
    /// sender's schedule, absorb it past that schedule (ADR-0063 §1), judged
    /// and counted no further. `None` when `req` is no such copy.
    pub(super) async fn repeat_refusal(
        &self,
        req: &SipRequest,
        arrival: Arrival<'_>,
    ) -> Option<RouteOutcome> {
        let repeat = self.refusals.repeat(req, arrival.src, self.now_ms())?;
        self.answer_copy(req, arrival, repeat).await;
        Some(RouteOutcome { decision: RoutingDecisionKind::Reject, target: None })
    }

    /// Answer 200 to a CANCEL of an INVITE this hop refused: the proxy is
    /// that INVITE's UAS and its final is already sent (RFC 3261 §9.2), so
    /// the CANCEL goes no further, its copies answered on its own schedule.
    /// `None` when `req` cancels no such INVITE.
    pub(super) async fn cancel_refused(
        &self,
        req: &SipRequest,
        arrival: Arrival<'_>,
    ) -> Option<RouteOutcome> {
        let repeat = self.refusals.cancel(req, arrival.src, self.now_ms())?;
        self.answer_copy(req, arrival, repeat).await;
        Some(RouteOutcome { decision: RoutingDecisionKind::Cancel, target: None })
    }

    async fn answer_copy(&self, req: &SipRequest, arrival: Arrival<'_>, repeat: Repeat) {
        match repeat {
            Repeat::Answer(resp) => self.send_own_final(req, arrival, &resp).await,
            Repeat::Absorbed => self.metrics.record_reject(COPY_PAST_SCHEDULE),
        }
    }

    /// Synthesize a UAS response, the source recorded on its topmost Via (RFC
    /// 3261 §18.2.1, RFC 3581 §4).
    async fn reply(
        &self,
        req: &SipRequest,
        arrival: Arrival<'_>,
        status: u16,
        reason: &str,
        extra: &[SipHeader],
    ) {
        let opts = GenerateResponseOpts {
            to_tag: Some(self.refusals.to_tag(req)),
            extra_headers: extra.to_vec(),
            incoming_source: Some(observed_source(arrival.src)),
            ..Default::default()
        };
        if let Ok(resp) = generate_response(req, status, reason, &opts) {
            self.send_own_final(req, arrival, &resp).await;
        }
    }

    async fn send_own_final(&self, req: &SipRequest, arrival: Arrival<'_>, resp: &SipResponse) {
        self.send_own_final_to(req.call_id().as_str(), arrival, resp).await;
    }

    /// Send `resp`, the proxy's own final to a request of call `call_id`, from
    /// the face that request arrived on (RFC 3581 §4) to the response target of
    /// its stamped top Via, the one address every response to that request
    /// goes to. The request's source where that target names no IP address.
    /// Every final the proxy builds leaves through here, and only here does it
    /// become a traced call's `sip.out`.
    pub(super) async fn send_own_final_to(
        &self,
        call_id: &str,
        arrival: Arrival<'_>,
        resp: &SipResponse,
    ) {
        let (whose, once_closed) = self.whose_own_final(arrival, resp.top_via());
        let answered_at = || response_destination(resp.top_via());
        let dst = once_closed.or_else(answered_at).unwrap_or(arrival.src);
        self.send_response(resp.image(), dst, arrival.face, &whose).await;
        self.metrics.record_message(Direction::Outbound, MessageResult::Responded);
        emit::responded(&self.traces, call_id, self.trace_ms(), dst, resp.image());
    }

    /// Refuse the request a `select_for_new_dialog` failure leaves without a
    /// target, with the bare 503 counted under the failure's reject label.
    /// An ACK is dropped, and so is a datagram with no target before the proxy's first
    /// worker view: its sender's retransmission meets the view (ADR-0050 §5).
    pub(super) async fn reply_select_failure(
        &self,
        req: &SipRequest,
        arrival: Arrival<'_>,
        err: SelectError,
    ) -> RouteOutcome {
        let metric = match &err {
            SelectError::NoTarget { .. } => "no_target_available",
            SelectError::RateCapExhausted { .. } => "worker_rate_capped",
        };
        if req.method() == Method::Ack {
            return self.drop_without_target(NoTargetDrop::of(req));
        }
        if matches!(err, SelectError::NoTarget { .. }) && !self.first_view.is_in() {
            return self.without_target(req, arrival, NoTargetDrop::of(req)).await;
        }
        self.refuse_new(req, arrival, metric).await
    }
}
