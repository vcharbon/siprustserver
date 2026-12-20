//! [`Agent`] — the stateful fake UA: the ONE fallible send/receive core
//! (threaded through the §17.2 receive view) and the basic receive/dispatch
//! primitives. What it mints on what it sends lives in `super::identity`, the
//! tolerant / absorbing receive policies in [`super::tolerant_recv`].

use crate::decoration::Decoration;
use std::collections::VecDeque;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sip_clock::Clock;
use sip_message::generators::{
    generate_in_dialog_request, generate_out_of_dialog_request, GenerateInDialogRequestOpts,
    GenerateOutOfDialogRequestOpts, InDialogMethod, OutOfDialogMethod, StackDialog,
};
use sip_message::header::{self, HeaderValue, NameAddr, Uri};
use sip_message::{serialize, SipHeader, SipMessage, SipRequest, SipResponse, SipStr};
use sip_net::{UdpEndpoint, UdpPacket};

use super::client_txn::{expect_response, Awaited, TxnKey};
use super::dialog::InDialogTxn;
use super::ids::Ids;
use super::out_of_dialog::OutOfDialogRequest;
use super::party::Party;
use super::rr_fold::RecordRouteFold;
use super::server_txn::ServerTxn;
use super::step::{unwrap_step, unwrap_step_at, StepCounter, StepError, StepSite};
use super::Invite;
use crate::absorption::{Absorption, Owner, TwoXxAcks, WireEntry};
use crate::dialogs::{BackwardsCseq, DialogJudge, DialogJudging, DialogVerdict, Sender};

/// The media type a scenario names as text. A value the reader rejects still
/// reaches the wire as the test wrote it — a scenario states the bytes it means
/// to send, including a deliberately awkward one.
pub(super) fn media_type(text: &str) -> header::MediaType {
    header::MediaType::parse(&SipStr::owned(text))
        .unwrap_or_else(|_| header::MediaType::new(SipStr::owned(text)))
}

/// The URI a scenario names as text. A test case states identities as strings (they come from
/// scenario data); the value model is what reaches the wire, and an address no reader accepts is
/// carried whole so the peer sees what the test wrote.
pub(super) fn uri_of(text: &str) -> Uri {
    Uri::parse_or_verbatim(&SipStr::owned(text))
}

/// The address a scenario names, as a name-addr: a bare URI, a bracketed one
/// or a display-name form all read here, so a test states the identity in the
/// spelling its scenario uses and the wire carries it back.
fn addr_of(text: &str) -> NameAddr {
    NameAddr::parse(&SipStr::owned(text)).unwrap_or_else(|_| NameAddr::new(uri_of(text)))
}

/// The From a scenario names: the address plus this UA's local tag.
pub(super) fn from_of(uri: &str, tag: &str) -> header::From {
    header::From::new(addr_of(uri)).with_tag(SipStr::owned(tag))
}

/// The To a scenario names — tag-less, as an out-of-dialog request requires.
pub(super) fn to_of(uri: &str) -> header::To {
    header::To::new(addr_of(uri))
}

/// One inbound SIP message surfaced through the §17.2 receive view — a request (as a UAS-side
/// [`ServerTxn`]) or a response — WITHOUT asserting either the kind or, for a request, the method.
/// The reactive per-endpoint actor ([`crate::actor`]) dispatches on this via [`Agent::recv_any`].
pub enum Inbound {
    /// A received request, wrapped in its UAS-side transaction.
    Request(Box<ServerTxn>),
    /// A received response (to one of our client transactions).
    Response(Box<SipResponse>),
}

/// A stateful fake UA. Cheap to clone (shares the endpoint, the id source, the transaction layer
/// and the dialog table). The per-transaction handles it returns carry what a request is composed
/// from; the UA's RFC 3261 §12 dialog table ([`DialogJudge`]) is fed by every message it sends and
/// sights and judges every in-dialog request it receives: a scripted receive of a request on no
/// dialog, an ended one, or out of CSeq order is a [`StepError::Dialog`], and
/// [`Harness::finish`](super::Harness::finish) fails on any such verdict a `dialog-…` waiver on
/// this UA does not opt out.
#[derive(Clone)]
pub struct Agent {
    // Fields are `pub(crate)` so the Send [`crate::loadbind::AgentBinder`] can construct an `Agent`
    // the same way `Harness::agent_with_roles` does, without the `!Send` `Harness` wrapper. The
    // fluent API is the public surface.
    pub(crate) name: String,
    pub(crate) addr: SocketAddr,
    /// Dialog URI (`sip:name@ip`, no port) — used for From/To.
    pub(crate) uri: String,
    pub(crate) ep: Arc<dyn UdpEndpoint>,
    pub(crate) ids: Arc<Ids>,
    /// How this UA echoes multiple Record-Route rows when it acts as UAS
    /// ([`RecordRouteFold`]). Chosen per-UA at bind time.
    pub(crate) rr_fold: RecordRouteFold,
    /// Per-`recv` wait bound, inherited from the `Harness` (Endpoint config).
    pub(crate) recv_timeout: Duration,
    /// This UA's receive-side transaction layer ([`Absorption`]) — the §17.2
    /// classification, the §17.1.1.3 hop-ACK ledger, and the log both views
    /// project from. Shared across clones: one per logical UA.
    pub(crate) txn: Arc<Absorption>,
    /// The ACKs this UA's core sent to 2xx finals, so a retransmitted 2xx is
    /// answered again (§13.2.2.4). Shared across clones.
    pub(crate) two_xx_acks: Arc<TwoXxAcks>,
    /// Datagrams ALREADY sighted by [`sight_queued`](Agent::sight_queued) and
    /// kept by the TU view, waiting for the body's next pull. Every receive
    /// path drains it first, so sighting early never reorders the stream.
    pub(crate) holdback: Arc<Mutex<VecDeque<Result<SipMessage, StepError>>>>,
    /// This UA's dialog table and the verdicts it recorded. Shared across clones.
    pub(crate) dialogs: Arc<DialogJudge>,
    /// The ordinal source of the run's scripted waits, shared by every agent of one harness.
    pub(crate) steps: StepCounter,
    /// The side this UA stands on when it answers an INVITE: its own CSeq
    /// sequence in that dialog starts at [`Party::first_cseq`].
    pub(crate) answers_as: Party,
    /// The sent-by this UA's requests name in their Via when it is not
    /// its socket ([`behind_nat`](Agent::behind_nat)). Shared across clones.
    pub(crate) advertised: Arc<Mutex<Option<SocketAddr>>>,
    /// The timeline this UA's endpoint stamps arrivals on, when the UA chose
    /// it at its bind: the receive view judges a datagram at its arrival.
    /// `None` where the network keeps its own (a load mux): a datagram is
    /// then judged when it is read.
    pub(crate) arrivals: Option<Clock>,
    /// This UA's media ([`Agent::media`]), unbound until it asks. Shared
    /// across clones.
    pub(crate) voice: super::voice::AgentVoice,
    /// What this UA adds to every message it sends on a dialog
    /// ([`Decoration`]). Shared across clones.
    pub(crate) decoration: Arc<Mutex<Decoration>>,
    /// The form its Contact takes ([`ContactForm`](crate::contact_form::ContactForm)).
    /// Shared across clones.
    pub(crate) contact_form: Arc<Mutex<crate::contact_form::ContactForm>>,
    /// The latest description this UA sent on each call
    /// ([`SentSessions`](super::sent_sessions::SentSessions)); `None` where it
    /// holds no state per call, a load lane's worker. Shared across clones.
    pub(crate) sessions: Option<Arc<super::sent_sessions::SentSessions>>,
}

impl Agent {
    /// Let this UA's dialog table judge what is still queued on its socket,
    /// left unread: what a run never pulled still meets the table, and the
    /// ladder still shows it unconsumed.
    pub(crate) fn judge_unread(&self) {
        if !self.dialogs.is_on() {
            return;
        }
        for pkt in self.ep.peek_queued() {
            if let Ok(msg) = self.parse(&pkt.raw) {
                self.dialogs.sight(&msg, Sender::of(&pkt));
            }
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// This UA as the target of a transfer: its sequence in a dialog it
    /// answers starts at [`Party::TransferTarget`]'s first CSeq.
    pub fn transfer_target(mut self) -> Self {
        self.answers_as = Party::TransferTarget;
        self
    }

    /// The identity of the UA STACK behind this handle: equal for clones of one
    /// agent, distinct for agents that merely share a bound address (the logical
    /// agents of a [`CalleeGroup`](crate::CalleeGroup) each keep their own). A
    /// consumer that must run ONE receive pump per stack groups actors on it.
    pub fn stack_id(&self) -> usize {
        Arc::as_ptr(&self.txn) as *const () as usize
    }

    /// Every datagram this UA received, in arrival order, each tagged with the
    /// view it belongs to (the table in [`crate::absorption`]).
    pub fn wire_view(&self) -> Vec<WireEntry> {
        self.txn.wire_view()
    }

    /// What this UA's transaction user saw: the `SeenBy::Both` subset of
    /// [`wire_view`](Self::wire_view), in the same order.
    pub fn tu_view(&self) -> Vec<WireEntry> {
        self.txn.tu_view()
    }

    /// Whether `prack` names a reliable provisional this UA sent (RFC 3262 §3).
    pub fn prack_names_a_sent_provisional(&self, prack: &SipRequest) -> bool {
        self.dialogs.prack_names_a_sent_provisional(prack)
    }

    /// Whether `request` rides a dialog this UA sent a BYE on that has not
    /// ended yet (RFC 5407 §2, the Mortal state).
    pub fn in_mortal_state(&self, request: &SipRequest) -> bool {
        self.dialogs.mortal(request)
    }

    /// The final this UA answers an in-dialog request it absorbs with: a 481
    /// to a NOTIFY naming no subscription it holds (RFC 6665 §4.1.3), a 200
    /// to anything else.
    pub fn absorbing_answer(&self, request: &SipRequest) -> (u16, &'static str) {
        if self.dialogs.notify_unsubscribed(request) {
            (481, "Subscription Does Not Exist")
        } else {
            (200, "OK")
        }
    }

    /// The verdict this UA's dialog table passed on `request` when it was
    /// sighted (RFC 3261 §12.2.2), whoever answers for it.
    pub fn dialog_verdict(&self, request: &SipRequest) -> Option<DialogVerdict> {
        self.dialogs.verdict_for(request)
    }

    /// A scripted receive's check of `request`: its dialog verdict as a
    /// [`StepError::Dialog`], unless a `dialog-…` waiver on this UA opts it out.
    pub(super) fn dialog_check(&self, request: &SipRequest) -> Result<(), StepError> {
        match self.dialogs.failure_for(request) {
            Some(verdict) => {
                Err(StepError::Dialog { who: self.name.clone(), verdict: Box::new(verdict) })
            }
            None => Ok(()),
        }
    }

    /// A scripted expect's check of `response`: its dialog verdict as a
    /// [`StepError::Dialog`], unless a `dialog-…` waiver on this UA opts it out.
    pub(super) fn response_dialog_check(&self, response: &SipResponse) -> Result<(), StepError> {
        match self.dialogs.response_failure_for(response) {
            Some(verdict) => {
                Err(StepError::Dialog { who: self.name.clone(), verdict: Box::new(verdict) })
            }
            None => Ok(()),
        }
    }

    /// The answer this UA owes `request` instead of a `200` when its dialog
    /// table refuses it (RFC 3261 §12.2.2): `481` or `500`.
    pub(super) fn dialog_refusal(&self, request: &SipRequest) -> Option<(u16, &'static str)> {
        self.dialogs.verdict_for(request).and_then(|v| v.kind.refusal())
    }

    /// Hand this UA's dialog verdicts to a driver that is its stack (a
    /// scenario interpreter): the driver reads each one through
    /// [`dialog_verdict`](Self::dialog_verdict) and the harness gates none.
    /// Affects every clone of this UA.
    pub fn hand_dialogs_to_driver(&self, backwards: BackwardsCseq) {
        self.dialogs.set_judging(DialogJudging::Driver(backwards));
    }

    /// This agent relays requests it is not a party to (a hand-built proxy or
    /// registrar front): it keeps no dialog table. Affects every clone.
    pub fn hold_no_dialogs(&self) {
        self.dialogs.set_judging(DialogJudging::Off);
    }

    /// Stop absorbing duplicates: every repeat reaches this UA's pulls again.
    /// Reach for this only when a body must PULL each repeat itself — reading
    /// [`wire_view`](Self::wire_view) is how a test counts retransmissions now.
    /// Affects every clone of this UA.
    pub fn drop_to_raw_wire(&self) {
        self.txn.disable_dedup();
    }

    /// Panicking veneer over [`try_send`](Agent::try_send).
    pub(super) async fn send(&self, msg: &SipMessage, dst: SocketAddr) {
        unwrap_step(self.try_send(msg, dst).await)
    }

    /// Panicking veneer over [`try_send_wire`](Agent::try_send_wire).
    pub(super) async fn send_wire(&self, wire: &[u8], dst: SocketAddr) {
        unwrap_step(self.try_send_wire(wire, dst).await)
    }

    /// Panicking veneer over [`try_recv`](Agent::try_recv).
    pub(super) async fn recv(&self) -> SipMessage {
        unwrap_step(self.try_recv().await)
    }

    /// Once this UA's endpoint is released, it keeps answering an in-dialog
    /// `OPTIONS` on its dialogs `200` for `hold`, where RFC 3261 §12.2.2 asks
    /// for a `481`. `false` where the endpoint holds nothing past its release
    /// ([`UdpEndpoint::answer_options_after_release`]).
    pub fn answer_options_after_release(&self, hold: Duration) -> bool {
        self.ep.answer_options_after_release(hold)
    }

    /// Add `decoration` to every message this UA sends on a dialog from now
    /// on, in place of the one it had ([`Decoration::apply`]).
    pub fn decorate(&self, decoration: Decoration) {
        *self.decoration.lock().unwrap_or_else(PoisonError::into_inner) = decoration;
    }

    /// `wire` under this UA's decoration.
    fn decorated(&self, wire: Vec<u8>) -> Vec<u8> {
        self.decoration.lock().unwrap_or_else(PoisonError::into_inner).apply(wire)
    }

    /// THE send core: one datagram out, a transport error returned as
    /// [`StepError::Transport`]. The functional lane panics on it via
    /// [`send`](Agent::send); the best-effort teardown helpers
    /// ([`Dialog::bye_best_effort`](super::Dialog::bye_best_effort),
    /// [`CancelHandle`](super::CancelHandle)) the load driver runs on a failed
    /// call swallow it — a send must never abort the worker.
    pub(crate) async fn try_send(
        &self,
        msg: &SipMessage,
        dst: SocketAddr,
    ) -> Result<(), StepError> {
        // Every ACK this UA sends is cached (§13.2.2.4): if the final it
        // answers is retransmitted, the CORE owes the same ACK again. A hop ACK
        // to a non-2xx is cached too and never read — its final is absorbed as a
        // transaction-layer duplicate before the cache is ever consulted.
        self.note_sent(msg);
        let wire = self.decorated(serialize(msg));
        if let SipMessage::Request(r) = msg {
            self.two_xx_acks.remember(r, &wire, dst);
        }
        self.send_bytes(&wire, dst).await
    }

    /// Send `wire`, the emitted form of `msg` (its header names and layout as
    /// the test wrote them) under this UA's decoration, feeding `msg` to the
    /// dialog table.
    pub(crate) async fn try_send_emitted(
        &self,
        msg: &SipMessage,
        wire: &[u8],
        dst: SocketAddr,
    ) -> Result<(), StepError> {
        self.note_sent(msg);
        self.send_bytes(&self.decorated(wire.to_vec()), dst).await
    }

    /// **The datagram seam**, for a driver that owns its own dialog state and
    /// composes through `sip_message::generators` rather than through the
    /// fluent builders: one already-rendered datagram out, recorded exactly as
    /// `try_send` records it.
    ///
    /// Reach for it only when the caller IS the stack — a scenario interpreter
    /// sequencing arbitrary steps across legs cannot use the pull-shaped
    /// transaction handles, because it must dispatch what ARRIVES to whichever
    /// leg claims it. A test driving one call still uses the builders.
    pub async fn try_send_datagram(&self, wire: &[u8], dst: SocketAddr) -> Result<(), StepError> {
        self.try_send_wire(wire, dst).await
    }

    /// Send an ALREADY-rendered datagram. A message this UA froze carries its
    /// own image, and that image is its wire form — sending it needs no second
    /// render. The wire bytes are the recorder's input either way, so the trace
    /// is identical to the [`try_send`](Agent::try_send) path.
    pub(crate) async fn try_send_wire(
        &self,
        wire: &[u8],
        dst: SocketAddr,
    ) -> Result<(), StepError> {
        if self.dialogs.is_on() || self.voice.bound(&self.name) {
            if let Ok(msg) = self.txn.read(wire) {
                self.note_sent(&msg);
            }
        }
        self.send_bytes(wire, dst).await
    }

    /// THE receive core: one SIP datagram surfaced through the §17.2 receive
    /// view ([`Absorption`]). A timeout / closed queue / parse error is a
    /// [`StepError`]; the functional lane panics on it via [`recv`](Agent::recv).
    ///
    /// Every surfaced ACK is also SIGHTED against the §17.1.1.3 obligation
    /// ledger ([`Absorption`]) — fulfilment is recorded here so it happens
    /// on ANY pull path, but the absorb decision stays with the caller
    /// ([`ack_obligation_claims`](Agent::ack_obligation_claims) at the
    /// would-be-error sites), so an explicit `receive("ACK")` keeps working.
    pub(super) async fn try_recv(&self) -> Result<SipMessage, StepError> {
        loop {
            if let Some(held) = self.take_held() {
                return held;
            }
            let pkt = match tokio::time::timeout(self.recv_timeout, self.ep.recv()).await {
                Err(_) => {
                    return Err(StepError::timeout(
                        self.name.clone(),
                        Some(self.recv_timeout),
                        "a datagram",
                    ))
                }
                Ok(None) => return Err(StepError::QueueClosed { who: self.name.clone() }),
                Ok(Some(p)) => p,
            };
            let msg = match self.parse(&pkt.raw) {
                Ok(msg) => msg,
                Err(e) => return Err(e),
            };
            if let Some(msg) = Box::pin(self.surface(&pkt, msg)).await {
                return Ok(msg);
            }
        }
    }

    /// Bring the wire view current WITHOUT pulling: sight every datagram
    /// already queued on this UA's socket, so a retransmission the body will
    /// never pull is still in [`wire_view`](Agent::wire_view). What the TU view
    /// keeps is held back, in arrival order, for the body's next receive.
    pub async fn sight_queued(&self) {
        while let Some(pkt) = self.ep.try_recv() {
            let held = match self.parse(&pkt.raw) {
                Err(e) => Some(Err(e)),
                Ok(msg) => self.surface(&pkt, msg).await.map(Ok),
            };
            if let Some(held) = held {
                self.holdback.lock().unwrap().push_back(held);
            }
        }
    }

    /// The next already-sighted datagram, if `sight_queued` left one.
    fn take_held(&self) -> Option<Result<SipMessage, StepError>> {
        self.holdback.lock().unwrap().pop_front()
    }

    /// The next TU-visible datagram available WITHOUT waiting: the holdback
    /// first, then whatever is queued on the socket, each sighted once.
    /// `None` when nothing is pending — the poll-advance idiom's stop signal.
    pub(crate) async fn take_held_or_queued(&self) -> Option<Result<SipMessage, StepError>> {
        loop {
            if let Some(held) = self.take_held() {
                return Some(held);
            }
            let pkt = self.ep.try_recv()?;
            match self.parse(&pkt.raw) {
                Err(e) => return Some(Err(e)),
                Ok(msg) => {
                    if let Some(msg) = self.surface(&pkt, msg).await {
                        return Some(Ok(msg));
                    }
                }
            }
        }
    }

    fn parse(&self, raw: &[u8]) -> Result<SipMessage, StepError> {
        self.txn
            .read(raw)
            .map_err(|e| StepError::Unparseable { who: self.name.clone(), detail: e.to_string() })
    }

    /// **The absorption seam**: classify one arriving datagram once
    /// ([`Absorption::sight`]) and decide whether this pull sees it.
    /// `None` means the transaction layer kept it — a §17.2 duplicate, or a
    /// final this UA re-ACKed ([`Agent::re_ack`]).
    /// A txn-owned hop ACK still SURFACES here: the pull sites claim it, so an
    /// explicit `receive("ACK")` keeps working. The dialog table sights it
    /// with what the TU sees, and takes it as the caller's sight of this UA's
    /// non-2xx final only when it is the caller's own ACK, not a hop's.
    pub(crate) async fn surface(&self, pkt: &UdpPacket, msg: SipMessage) -> Option<SipMessage> {
        let sighting = self.txn.sight(&pkt.raw, &msg, self.arrived(pkt));
        if let SipMessage::Response(r) = &msg {
            if self.re_ack(r, sighting.repeat).await {
                return None;
            }
        }
        self.send_repeats().await;
        if matches!(sighting.owner, Owner::TxnDuplicate | Owner::TxnCompleted) {
            return None;
        }
        if matches!(sighting.owner, Owner::Tu | Owner::TxnHopAck) && !sighting.repeat {
            self.sight(&msg, Sender::of(pkt));
        }
        Some(msg)
    }

    /// What this UA takes, by whatever pull, meets its dialog table and its
    /// media: what ends its call ends the call's media at the sighting (RFC
    /// 3261 §15).
    pub(super) fn sight(&self, msg: &SipMessage, sender: Sender) {
        self.dialogs.sight(msg, sender);
        self.voice.at_message(&self.name, msg, false);
    }

    /// What this UA sends meets its dialog table and its media: what ends
    /// its call ends the call's media before it leaves.
    fn note_sent(&self, msg: &SipMessage) {
        self.dialogs.note_sent(msg);
        self.voice.at_message(&self.name, msg, true);
        if let Some(sessions) = &self.sessions {
            sessions.note(msg);
        }
    }

    /// This UA's answer on `call_id` to `offer`, out of `own`, its own
    /// description, continuing the latest description it sent on that call
    /// ([`answer_to`](super::answering::answer_to)): what a compliant party
    /// answers, to state in any message that carries it. Panics where `offer`
    /// is no description, or where the answer would reject a stream offered
    /// live: `own` lacks the offered codec.
    #[track_caller]
    pub fn answer_on(&self, call_id: &str, own: &str, offer: &[u8]) -> String {
        let previous = self.sessions.as_ref().and_then(|s| s.latest(call_id));
        let answer = super::answering::answer_to(own, offer, previous.as_deref());
        super::answering::assert_answers_every_live_stream(own, offer, &answer);
        answer
    }

    /// When `pkt` arrived, on the runtime's clock: read off its arrival stamp
    /// where this UA knows the timeline, else now.
    fn arrived(&self, pkt: &UdpPacket) -> tokio::time::Instant {
        let now = tokio::time::Instant::now();
        let Some(clock) = &self.arrivals else { return now };
        let stamped = i64::try_from(pkt.arrival_ms).unwrap_or(i64::MAX);
        let age = u64::try_from(clock.now_ms().saturating_sub(stamped)).unwrap_or(0);
        now.checked_sub(Duration::from_millis(age)).unwrap_or(now)
    }

    /// THE request-receive core: receive the next request and check its method,
    /// returning a UAS-side transaction. A wrong method, an unexpected
    /// response, a timeout — all become a [`StepError`]; the functional lane
    /// panics on them via [`receive`](Agent::receive).
    ///
    /// A txn-owned hop ACK (an armed §17.1.1.3 obligation) that arrives ahead
    /// of the awaited request is absorbed, not an error — the
    /// ACK-before-the-next-INVITE interleave needs no body-side boilerplate.
    pub async fn try_receive(&self, method: &str) -> Result<ServerTxn, StepError> {
        loop {
            let next =
                self.try_recv().await.map_err(|e| e.awaiting(|| self.awaited_request(method)));
            match next? {
                SipMessage::Request(r) => {
                    self.dialog_check(&r)?;
                    if r.method() != method {
                        if self.ack_obligation_claims(&r) {
                            continue;
                        }
                        return Err(StepError::WrongMethod {
                            who: self.name.clone(),
                            expected: method.to_string(),
                            got: r.method().to_string(),
                        });
                    }
                    return Ok(ServerTxn::from_request(self.clone(), r));
                }
                SipMessage::Response(r) if self.repeated_provisional(&r) => continue,
                SipMessage::Response(r) => {
                    return Err(StepError::UnexpectedKind {
                        who: self.name.clone(),
                        detail: format!(
                            "got a {} {} response, expected a {method} request",
                            r.status(),
                            r.reason()
                        ),
                    })
                }
            }
        }
    }

    /// Receive the next inbound message of EITHER kind through the shared §17.2
    /// receive view ([`Absorption`]) — the reactive-actor primitive (the
    /// [`crate::actor`] reactor dispatches on this instead of asserting one
    /// expected message, so a late / reordered / retransmitted datagram is
    /// always consumed). A timeout / closed queue / parse error is a
    /// [`StepError`] exactly as [`try_receive`](Agent::try_receive) returns
    /// (the reactor treats `Timeout` as "loop again", `QueueClosed` as fatal).
    ///
    /// Unlike [`try_receive`](Agent::try_receive) it neither asserts a method
    /// nor auto-answers anything — the reactor's `default_react` owns the answer
    /// policy. A txn-owned §17.1.1.3 hop ACK (an armed obligation) is still
    /// absorbed below the API: it is the transaction layer's to claim, never
    /// the reactor's to see. A NORMAL ACK (to our own 2xx, no armed
    /// obligation) surfaces as `Inbound::Request` so the reactor records it.
    pub async fn recv_any(&self) -> Result<Inbound, StepError> {
        loop {
            match self.try_recv().await? {
                SipMessage::Request(r) => {
                    // An armed non-2xx hop ACK is the txn layer's; a plain 2xx
                    // ACK is not armed and surfaces (idempotent re-sight — the
                    // receive core already sighted it, `note_ack` is a no-op).
                    if self.ack_obligation_claims(&r) {
                        continue;
                    }
                    return Ok(Inbound::Request(Box::new(ServerTxn::from_request(
                        self.clone(),
                        r,
                    ))));
                }
                SipMessage::Response(r) => return Ok(Inbound::Response(Box::new(r))),
            }
        }
    }

    /// Park until the §17.1.1.3 hop ACK for the given INVITE server transaction
    /// (`(Call-ID, top-Via branch)`) has been SIGHTED by the receive core —
    /// the non-pulling twin of [`ServerTxn::expect_ack`], for the reactive
    /// actor: its own `recv_any` claims the ACK below the API (never surfacing
    /// it), and this future is how the actor still observes the fulfilment
    /// (closing its `reject-final` ledger obligation). Never times out; run it
    /// as a bounded `select!` arm.
    pub(crate) async fn hop_ack_fulfilled(&self, call_id: &str, branch: &str) {
        self.txn.hop_ack_fulfilled(call_id, branch).await
    }

    /// Begin an out-of-dialog INVITE to `peer`. Returns a builder; call
    /// [`Invite::send`] (optionally after [`Invite::with_sdp`] / [`Invite::through`]).
    pub fn invite<'a>(&'a self, peer: &'a Agent) -> Invite<'a> {
        Invite::new(self, peer)
    }

    /// Begin a generic **out-of-dialog** request of any [`OutOfDialogMethod`]
    /// (OPTIONS, MESSAGE, SUBSCRIBE, …) addressed to `peer` — the any-method
    /// sibling of [`invite`](Agent::invite). The mechanical SIP layer (Via +
    /// fresh branch, From-tag, Call-ID, CSeq, Contact, Max-Forwards,
    /// Content-Type/Length) is auto-filled exactly like the INVITE path; the
    /// caller supplies only headers/body. Returns a builder; finish with the
    /// fallible [`OutOfDialogRequest::try_send`] (load lane) or the panicking
    /// [`OutOfDialogRequest::send`] (functional tests).
    ///
    /// For a dialog-CREATING INVITE keep using [`invite`](Agent::invite) — this
    /// builder tracks no dialog state (a non-INVITE out-of-dialog transaction
    /// creates none).
    pub fn request<'a>(
        &'a self,
        method: OutOfDialogMethod,
        peer: &'a Agent,
    ) -> OutOfDialogRequest<'a> {
        OutOfDialogRequest::new(self, peer, method)
    }

    /// Receive the next request and assert its method. Returns a UAS-side
    /// transaction handle for sending responses. Panicking veneer over
    /// [`try_receive`](Agent::try_receive): the panic names the step and the
    /// test line that called it.
    #[track_caller]
    pub fn receive<'a>(&'a self, method: &'a str) -> impl Future<Output = ServerTxn> + 'a {
        let site = self.step("receive");
        async move { unwrap_step_at(self.try_receive(method).await, site) }
    }

    /// The next scripted wait of this run, called from the caller's caller.
    #[track_caller]
    pub(super) fn step(&self, verb: &'static str) -> StepSite {
        StepSite::next(&self.steps, verb)
    }

    /// What a receive of a `method` request waits for, with the dialogs this
    /// UA holds: the tags the awaited request should carry.
    pub(super) fn awaited_request(&self, method: &str) -> String {
        match self.dialogs.live_dialogs() {
            held if held.is_empty() => format!("a {method} request (holds no dialog)"),
            held => format!("a {method} request in one of its dialogs: {}", held.join("; ")),
        }
    }

    /// **Best-effort socket drain** — read (and discard) every datagram *currently
    /// queued* at this UA without waiting, asserting nothing about them. Each read
    /// goes through the recording layer, so a message the scenario delivered but
    /// never explicitly `receive`d (a relayed final response the test didn't await,
    /// a retransmit toward a deliberately-silent peer) is recorded as **received**
    /// rather than surfacing as "lost in transit" / a `queueLeak` at bind close.
    ///
    /// This models a real always-on UA: its kernel keeps reading the socket even
    /// after the application is done driving the call. Pair it with a clock pump
    /// (e.g. `FailoverHarness::linger_peers`) so in-flight datagrams first land in
    /// the queue, then drain. Returns the number of datagrams drained. Each
    /// meets this UA's dialog table, which records its verdict; the §17.2
    /// view does not see it, so a later retransmission still surfaces.
    pub async fn drain(&self) -> usize {
        let mut n = 0;
        while let Some(pkt) = self.ep.try_recv() {
            if let Ok(msg) = self.parse(&pkt.raw) {
                self.sight(&msg, Sender::of(&pkt));
            }
            n += 1;
        }
        n
    }

    /// Every TU-visible datagram already queued at this UA, pulled without
    /// waiting and counted. What the §17.2 receive view absorbs — a final the
    /// peer repeats on Timer G, the hop ACK it draws — is read and answered as a
    /// live UA's socket would, and never counted: a body asserting that nothing
    /// further reached its TU reads this, not [`drain`](Agent::drain).
    pub async fn drain_tu(&self) -> usize {
        let mut n = 0;
        while self.take_queued().await.is_some() {
            n += 1;
        }
        n
    }

    /// The next TU-visible datagram already queued at this UA, WITHOUT waiting
    /// — `None` when nothing is pending. For a body that observes what a window
    /// it held open delivered (the rungs of a ladder the peer is still
    /// climbing) rather than expecting one message. Passes the absorption seam
    /// like every receive, so a §17.2 duplicate never surfaces here either.
    /// Panics on an unparseable datagram, as the functional lane does.
    pub async fn take_queued(&self) -> Option<SipMessage> {
        match self.take_held_or_queued().await? {
            Ok(msg) => Some(msg),
            Err(e) => panic!("{} received an unparseable datagram: {e}", self.name),
        }
    }

    /// [`recv_any`](Agent::recv_any) WITHOUT waiting: the next TU-visible
    /// datagram already queued, a request wrapped in its [`ServerTxn`] so the
    /// body can answer it — `None` when nothing is pending. A txn-owned
    /// §17.1.1.3 hop ACK is claimed below the API, as `recv_any` claims it.
    pub async fn take_queued_inbound(&self) -> Option<Inbound> {
        loop {
            match self.take_queued().await? {
                SipMessage::Request(r) => {
                    if self.ack_obligation_claims(&r) {
                        continue;
                    }
                    return Some(Inbound::Request(Box::new(ServerTxn::from_request(
                        self.clone(),
                        r,
                    ))));
                }
                SipMessage::Response(r) => return Some(Inbound::Response(Box::new(r))),
            }
        }
    }

    /// Send an out-of-dialog REFER addressed to `dst` whose To carries a bogus
    /// tag and whose Request-URI carries a `callRef` the B2BUA never minted — so
    /// the router resolves the (non-existent) call, finds no state, and rejects
    /// it 481 (`maybe_reject_orphan`). Used by the out-of-dialog REFER reject
    /// scenario. Returns a client-transaction handle to `expect` the 481 on.
    pub async fn send_out_of_dialog_refer(&self, dst: SocketAddr, refer_to: &str) -> InDialogTxn {
        // A synthetic dialog the B2BUA has never seen: fresh Call-ID, a bogus
        // remote (To) tag, and a remote target carrying a bogus stamped callRef
        // (unreserved chars → no escaping needed; the router reads it verbatim),
        // so resolution succeeds but hydration fails → the orphan 481 path.
        let view = StackDialog {
            call_id: format!("orphan-{}-{}", self.name, self.ids.next()),
            local_tag: self.tag(),
            remote_tag: "bogus-refer-tag".into(),
            local_uri: self.uri.clone(),
            remote_uri: format!("sip:unknown@{}", dst.ip()),
            remote_target: format!(
                "sip:unknown@{}:{};callRef=w0-orphan-bogus;leg=b-1",
                dst.ip(),
                dst.port()
            ),
            local_cseq: 0,
            route_set: vec![],
        };
        let opts = GenerateInDialogRequestOpts {
            via: Some(self.via()),
            contact: Some(self.contact()),
            extra_headers: vec![SipHeader { name: "Refer-To".into(), value: refer_to.into() }],
            ..Default::default()
        };
        let res = generate_in_dialog_request(InDialogMethod::Refer, &view, &opts).expect("a REFER");
        let txn = TxnKey::of(&res.request);
        self.send(&SipMessage::Request(res.request), dst).await;
        InDialogTxn::new(
            self.clone(),
            txn,
            // A REFER's finals take no ACK.
            None,
            dst,
        )
    }

    /// REGISTER this UA's AOR → its own Contact with a `registrar` front proxy,
    /// then wait for the 200 OK. A faithful mimic of a SIP UA's register step
    /// (RFC 3261 §10.2): the AOR is `aor` (the To/From URI), the Contact is this
    /// agent's `sip:name@ip:port`, and `ttl_sec` becomes the `Expires` the
    /// registrar grants. Returns the granted `Expires` (seconds) parsed back off
    /// the 200's `Expires` header, so a caller can assert / schedule a refresh
    /// (re-REGISTER) before it lapses. Out-of-dialog, no dialog is created.
    ///
    /// `aor` is the address-of-record URI (e.g. `sip:bob@example.com`); its
    /// userpart is what the registrar keys the binding on. Send `ttl_sec = 0`
    /// to de-register.
    pub async fn register(&self, registrar: SocketAddr, aor: &str, ttl_sec: u32) -> u32 {
        let call_id = format!("reg-{}-{}@{}", self.name, self.ids.next(), self.addr.ip());
        let opts = GenerateOutOfDialogRequestOpts {
            // The REGISTER Request-URI is the registrar (domain), not a user.
            request_uri: Some(Uri::sip(SipStr::owned(&registrar.ip().to_string()))),
            call_id,
            from: Some(from_of(aor, &self.tag())),
            to: Some(to_of(aor)),
            cseq: 1,
            via: Some(self.via()),
            // The Contact the registrar stores verbatim is this agent's wire
            // address (`sip:name@ip:port`) — the standard generated Contact.
            contact: Some(self.contact()),
            max_forwards: Some(70),
            body: vec![],
            content_type: None,
            // The requested binding lifetime (RFC 3261 §10.2.1.1).
            extra_headers: vec![SipHeader {
                name: "Expires".into(),
                value: ttl_sec.to_string().into(),
            }],
        };
        let req = generate_out_of_dialog_request(OutOfDialogMethod::Register, &opts).unwrap();
        self.send(&SipMessage::Request(req.clone()), registrar).await;
        let resp = expect_response(self, 200, &Awaited::Other(&TxnKey::of(&req))).await;
        // Echo back the Expires the registrar actually granted (RFC 3261 §10.3
        // step 8): the registrar may clamp our request; the UA refreshes on it.
        resp.header::<header::Expires>()
            .and_then(Result::ok)
            .map(|expires| expires.value())
            .unwrap_or(ttl_sec)
    }
}
