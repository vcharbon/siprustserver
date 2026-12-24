//! **TEST-ONLY.** Contract decorators for `SignalingNetwork`: **decorator
//! structs that implement the same trait** (ADR-0004).
//!
//! Two decorators, composed in the canonical order
//! `ParanoidSignalingNetwork(RecordingSignalingNetwork(impl))` (no property
//! decorator for `SignalingNetwork` — `bind_udp` opens a socket and `send_to` is
//! fire-and-forget UDP, so there is no natural input/output domain to assert a
//! per-call property over):
//!
//!   - [`RecordingSignalingNetwork`] — the scoped-audit decorator. Records
//!     every method call onto the typed `layer-harness` channel and runs
//!     per-bind + cross-message RFC rules, surfacing findings on the shared
//!     anomaly ledger at the severity the active [`RunContext`] dictates.
//!   - [`ParanoidSignalingNetwork`] — the paranoid-inputs decorator.
//!     Caller-side precondition checks; a violation is a programmer error
//!     (defect) raised by panic.
//!
//! Production composes the bare `Real`/`Simulated` impl directly. These
//! decorators require a `Recorder` + a `RunContext`, which production does not
//! provide — never compose them into a production network tree.
//!
//! Scope-close semantics. Rules run at two closes: per-bind, then layer.
//! RAII serves the per-bind close
//! (an endpoint's [`Drop`] records its release, checks for a queue leak, and
//! runs its peer rules) and an explicit [`RecordingSignalingNetwork::close`]
//! for the layer close (drain transit, structural invariants, cross-message
//! rules, and the deferred-fail → violation decision). **Drop your endpoints
//! before calling `close()`** so their per-bind findings are on the ledger
//! when `close()` reads it: the inner scope closes first.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use layer_harness::recording::{record_call, CallOutcome};
use layer_harness::time::now_ms;
use layer_harness::{
    lane_key, Channel, LaneKey, RecordedAnomaly, Recorder, RunContext, Severity, Stamped,
};

use rtp_trace::MediaTrace;

use crate::media::{MediaPlane, Settled};
use sip_net::{BindStreamOpts, Recipient, StreamCounters};

use crate::net::{SignalingNetwork, UdpEndpoint};
use crate::rfc_audit::{audit_view, dispatched, judge, rfc_cross_message_rules, Judged, RfcAudit};
use crate::stream_binds::StreamBinds;
use crate::types::{
    all_ua_roles, BindError, BindUdpOpts, RecvDisposition, SendError, SendNote, SendTap, UaRole,
    UdpEndpointCounters, UdpPacket, UndeliveredPacket,
};

/// The `layer-harness` channel key for this layer. The `RunContext` uses the
/// same string to decide whether a `unit-test-of-layer` targets us.
pub const SIGNALING_TAG: &str = "sip-net/SignalingNetwork";

pub use crate::event::{SendOutcome, SignalingNetworkEvent};
pub use crate::wire_stamp::WireStamp;

pub use crate::audit_view::{audit_visible_event, cross_audit_event};
use crate::audit_violation::is_audit_kind;
pub use crate::audit_violation::SignalingAuditViolation;

pub use crate::audit_rules::{CrossMessageAuditRule, PeerAuditRule, PositionedFinding};

use std::collections::HashSet;

/// Predicate: should this bind be audited at all? Returning `false`
/// short-circuits rule evaluation for the peer (events are still recorded):
/// the per-bind escape valve.
pub type ShouldAuditBind = Arc<dyn Fn(&LaneKey) -> bool + Send + Sync>;

/// Options for the recording/audit decorator. It carries no per-test
/// `exceptions` ledger.
#[derive(Default, Clone)]
pub struct ScopedAuditOptions {
    /// Per-bind rules, evaluated at bind drop. The default RFC suite fills none
    /// of these — see [`PeerAuditRule`].
    pub rules: Vec<Arc<dyn PeerAuditRule>>,
    pub cross_message_rules: crate::rfc_audit::CrossMessageRules,
    pub should_audit_bind: Option<ShouldAuditBind>,
    /// The SIP endpoints bound as stream listeners, whatever their caller asked
    /// for: what runs a UDP scenario over connections. A media bind stays on
    /// UDP.
    pub sip_over_streams: Option<StreamBinds>,
}

fn subject_intersects(subject: &HashSet<UaRole>, roles: &HashSet<UaRole>) -> bool {
    subject.iter().any(|r| roles.contains(r))
}

// ---------------------------------------------------------------------------
// RecordingSignalingNetwork (the scoped-audit decorator)
// ---------------------------------------------------------------------------

struct RecordingInner {
    inner: Arc<dyn SignalingNetwork>,
    recorder: Recorder,
    ctx: RunContext,
    channel: Channel<SignalingNetworkEvent>,
    rules: Arc<Vec<Arc<dyn PeerAuditRule>>>,
    cross_rules: crate::rfc_audit::CrossMessageRules,
    should_audit: ShouldAuditBind,
    bind_roles: Mutex<HashMap<LaneKey, HashSet<UaRole>>>,
    closed: AtomicBool,
    /// The cross-message rules' last run over the recording
    /// ([`RecordingSignalingNetwork::rfc_audit`]).
    judged: Mutex<Option<Arc<Judged>>>,
    /// Handed each `SendLost` once recorded ([`RecordingSignalingNetwork::watch_losses`]).
    loss_watch: Arc<Mutex<Option<LossWatch>>>,
    /// The media binds and where the datagrams between them go instead of
    /// the SIP events.
    media: Arc<MediaPlane>,
    sip_over_streams: Option<StreamBinds>,
    /// The datagrams the fabric could not deliver, taken from it by
    /// [`RecordingSignalingNetwork::settle_released_media`] and not settled
    /// there: what `close` reports.
    undelivered: Mutex<Vec<UndeliveredPacket>>,
}

/// What a recording hands each `SendLost` it records.
type LossWatch = Arc<dyn Fn(&SignalingNetworkEvent) + Send + Sync>;

/// Which plane a bind of the recording is on: what a media bind exchanges
/// with another media bind is media, and everything an outside media bind
/// exchanges; everything else is SIP (ADR-0081 §1).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindPlane {
    Sip,
    Media,
    /// A media bind whose far parties are outside the recording: a relay
    /// in another process.
    MediaOutside,
}

/// A media bind's hold on the recording's media plane.
#[derive(Clone)]
struct BindMedia {
    plane: Arc<MediaPlane>,
    /// Whether every datagram of the bind is media, its far party a bind of
    /// the recording or not.
    outside: bool,
}

/// The media plane of a bind, when it is a media bind, if `peer` is a
/// media bind too or the bind is an outside one: where a datagram between
/// them is recorded.
fn media_between(media: &Option<BindMedia>, peer: SocketAddr) -> Option<&BindMedia> {
    media.as_ref().filter(|m| m.outside || m.plane.binds(peer))
}

/// Records every call onto the typed channel and runs the audit rules. Clone
/// shares the same recorder + channel, so a clone kept for `close()` sees the
/// same ledger the wrapped network wrote to.
#[derive(Clone)]
pub struct RecordingSignalingNetwork(Arc<RecordingInner>);

impl RecordingSignalingNetwork {
    pub fn new(
        inner: Arc<dyn SignalingNetwork>,
        recorder: Recorder,
        ctx: RunContext,
        opts: ScopedAuditOptions,
    ) -> Self {
        let channel = recorder.for_tag::<SignalingNetworkEvent>(SIGNALING_TAG);
        let should_audit = opts.should_audit_bind.unwrap_or_else(|| Arc::new(|_: &LaneKey| true));
        let media = Arc::new(MediaPlane::new(recorder.clone()));
        Self(Arc::new(RecordingInner {
            inner,
            recorder,
            ctx,
            channel,
            rules: Arc::new(opts.rules),
            cross_rules: opts.cross_message_rules,
            should_audit,
            bind_roles: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            judged: Mutex::default(),
            loss_watch: Arc::default(),
            media,
            sip_over_streams: opts.sip_over_streams,
            undelivered: Mutex::default(),
        }))
    }

    /// Settle on the media plane each datagram the fabric could not deliver
    /// that is a media datagram sent toward a media bind released within
    /// the grace before ([`crate::media::release_grace_ms`] of the fabric's
    /// hop), as [`Settled::Released`]: a call's last packets, not a fault.
    /// Every other undelivered datagram is kept for `close`, which reports
    /// it as before. A fabric that reports no transit delay is left alone.
    pub async fn settle_released_media(&self) {
        let Some(transit) = self.0.inner.transit_delay_ms() else { return };
        let undelivered = self.0.inner.drain_undeliverable().await;
        if undelivered.is_empty() {
            return;
        }
        let grace = crate::media::release_grace_ms(transit);
        let faults = self.0.media.settle_released(undelivered, grace);
        self.0.undelivered.lock().unwrap().extend(faults);
    }

    /// The media trace so far: one record per datagram between two of the
    /// recording's media binds.
    pub fn media(&self) -> MediaTrace {
        self.0.media.trace()
    }

    /// Hand `watch` each `SendLost` recorded from now on, right after it is
    /// recorded: inside the send its endpoint's loss model dropped, or, for a
    /// re-send made below the recording, outside any recorded send
    /// ([`crate::report::lost_in_their_call`] tells the two apart); replaces
    /// an earlier watch. `watch` must not send.
    pub fn watch_losses(&self, watch: impl Fn(&SignalingNetworkEvent) + Send + Sync + 'static) {
        *self.0.loss_watch.lock().unwrap() = Some(Arc::new(watch));
    }

    /// The send-side twin of the bind `bind_key`'s delivery tap: what its
    /// endpoint does below this decorator goes on the channel, a re-emitted
    /// recovery frame as `ReEmit` (on the ladder, judged by no rule), a
    /// datagram its loss model dropped as `SendLost`, then handed to the loss
    /// watch. A datagram from the media bind at `from` to another media
    /// bind goes to the bind's `media` plane instead, as a send or as the
    /// loss of its send, and never to the loss watch.
    fn send_tap(&self, bind_key: LaneKey, from: SocketAddr, media: Option<BindMedia>) -> SendTap {
        let channel = self.0.channel.clone();
        let loss_watch = self.0.loss_watch.clone();
        Arc::new(move |raw: &[u8], to, note| {
            if let Some(media) = media_between(&media, to) {
                media.plane.below(from, to, raw, note);
                return;
            }
            let event = SignalingNetworkEvent::sent_below(bind_key.clone(), to, raw.to_vec(), note);
            let watch = loss_watch.lock().unwrap().clone();
            match watch.filter(|_| note == SendNote::LossModel) {
                Some(watch) => {
                    channel.record(event.clone());
                    watch(&event);
                }
                None => channel.record(event),
            }
        })
    }

    /// The recorder this decorator writes to — for snapshot/anomaly assertions.
    pub fn recorder(&self) -> Recorder {
        self.0.recorder.clone()
    }

    /// The typed channel, for tests/projectors that read the raw event log
    /// (e.g. a SIP-wire derivation).
    pub fn channel(&self) -> Channel<SignalingNetworkEvent> {
        self.0.channel.clone()
    }

    /// [`evaluate_rfc_audit`](crate::evaluate_rfc_audit) over `events`, a
    /// snapshot of this recording: a finding names its message by its place in
    /// it. A recording that audits with the default rule list keeps the run,
    /// and [`close`](Self::close) judges no event again unless one was recorded
    /// since.
    pub fn rfc_audit(&self, events: &[Stamped<SignalingNetworkEvent>]) -> RfcAudit {
        let events = audit_view(events.iter().cloned());
        let rules = rfc_cross_message_rules();
        if Arc::ptr_eq(&rules, &self.0.cross_rules) {
            return dispatched(&events, &self.judged(&events));
        }
        dispatched(&events, &judge(&rules, &events))
    }

    /// The recording's own rules run over `events`, its audit view: the last
    /// run where that judged the same events.
    fn judged(&self, events: &[Stamped<SignalingNetworkEvent>]) -> Arc<Judged> {
        let mut last = self.0.judged.lock().unwrap();
        if let Some(run) = last.as_ref().filter(|run| run.events == events.len()) {
            return run.clone();
        }
        let run = Arc::new(judge(&self.0.cross_rules, events));
        *last = Some(run.clone());
        run
    }

    /// Layer-close finalizer. Drains in-memory transit, runs the structural
    /// invariants (in-flight balance, undeliverable packets, residual queue
    /// leaks — simulated impl only) and the cross-message rules, then fails
    /// with the first non-advisory finding if the active `RunContext` is not
    /// `real-run`. Idempotent.
    pub async fn close(&self) -> Result<(), SignalingAuditViolation> {
        if self.0.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let inner = &self.0.inner;

        // Structural checks only make sense for the in-memory fabric; the real
        // impl reports `transit_delay_ms() == None` and stubs the accessors.
        if inner.transit_delay_ms().is_some() {
            inner.await_in_flight(Duration::from_millis(200)).await;

            let in_flight = inner.in_flight();
            if in_flight != 0 {
                self.push_layer_anomaly(
                    "inFlightImbalance",
                    "A1_inFlightImbalance",
                    format!("{in_flight} transit tasks still in flight at layer close"),
                    None,
                );
            }

            self.settle_released_media().await;
            let undelivered = std::mem::take(&mut *self.0.undelivered.lock().unwrap());
            for pkt in undelivered {
                self.push_layer_anomaly(
                    "undeliverable",
                    "A2_undeliverable",
                    format!("{} → {} never delivered (no endpoint bound)", pkt.src, pkt.dst),
                    Some(lane_key(pkt.dst)),
                );
            }

            for (addr, depth) in inner.queue_depths() {
                if depth == 0 {
                    continue;
                }
                self.push_layer_anomaly(
                    "queueLeak",
                    "A3_queueLeak",
                    format!("{depth} packets queued at layer close"),
                    Some(lane_key(addr)),
                );
            }

            for (addr, detail) in crate::stream_losses::found(inner.stream_counters()) {
                self.push_layer_anomaly(
                    "streamLoss",
                    "A4_streamLoss",
                    detail,
                    Some(lane_key(addr)),
                );
            }
        }

        // Cross-message rules — one pass over the whole channel (consumption
        // markers out; modeled-loss arrivals in as evidence only).
        if !self.0.cross_rules.is_empty() {
            let judged = self.judged(&audit_view(self.0.channel.snapshot()));
            let bind_roles = self.0.bind_roles.lock().unwrap().clone();
            for (rule, (found, _)) in self.0.cross_rules.iter().zip(&judged.rules) {
                for (bind_key, detail, ..) in found {
                    if !(self.0.should_audit)(bind_key) {
                        continue;
                    }
                    let roles = bind_roles.get(bind_key).cloned().unwrap_or_else(all_ua_roles);
                    if !subject_intersects(&rule.subject(), &roles) {
                        continue;
                    }
                    let severity = if rule.force_advisory() {
                        Severity::Advisory
                    } else {
                        self.0.ctx.severity_for(SIGNALING_TAG, false)
                    };
                    self.push_anomaly(
                        "signalingAudit",
                        rule.name(),
                        detail.clone(),
                        severity,
                        Some(bind_key.clone()),
                    );
                }
            }
        }

        // Fail with the first non-advisory audit finding (per-bind findings
        // were pushed by endpoint Drop; layer + cross-message findings just
        // now). `real-run` never fails.
        if self.0.ctx.rules_enabled() {
            for a in self.0.recorder.anomalies() {
                if is_audit_kind(a.kind) && a.severity.fails() {
                    return Err(SignalingAuditViolation {
                        check: a.check,
                        detail: a.detail,
                        bind_key: a.bind_key,
                    });
                }
            }
        }
        Ok(())
    }

    /// Records a layer-close structural finding: deferred-fail in a recorder
    /// test, advisory in a real run.
    fn push_layer_anomaly(
        &self,
        kind: &'static str,
        check: &'static str,
        detail: String,
        bind_key: Option<LaneKey>,
    ) {
        let severity = self.0.ctx.severity_for(SIGNALING_TAG, false);
        self.push_anomaly(kind, check, detail, severity, bind_key);
    }

    fn push_anomaly(
        &self,
        kind: &'static str,
        check: impl Into<String>,
        detail: impl Into<String>,
        severity: Severity,
        bind_key: Option<LaneKey>,
    ) {
        let seq = self.0.recorder.sequencer().next();
        self.0.recorder.record_anomaly(RecordedAnomaly::new(
            kind,
            check,
            detail,
            severity,
            bind_key,
            seq,
            now_ms(),
        ));
    }
}

impl RecordingSignalingNetwork {
    /// Bind `opts` on `plane`: a SIP bind records everything it exchanges
    /// as SIP events; a media bind records what it exchanges with another
    /// media bind on the media plane, and the rest as a SIP bind does.
    pub(crate) async fn bind_on(
        &self,
        opts: BindUdpOpts,
        plane: BindPlane,
    ) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let bind = opts.clone();
        let streams = self.0.sip_over_streams.as_ref().filter(|_| plane == BindPlane::Sip);
        let endpoint = match streams.and_then(|streams| streams.opts_for(&opts)) {
            Some(opts) => self.0.inner.bind_stream(opts).await?,
            None => self.0.inner.bind_udp(opts).await?,
        };
        Ok(self.recorded(endpoint, &bind, plane))
    }

    /// `endpoint`, bound with `opts`, recorded on `plane` from here on.
    fn recorded(
        &self,
        endpoint: Box<dyn UdpEndpoint>,
        opts: &BindUdpOpts,
        plane: BindPlane,
    ) -> Box<dyn UdpEndpoint> {
        let (roles, label, mut summary) =
            (opts.effective_roles(), opts.lane_label.clone(), opts.summary());
        // The lane is the socket the bind was GIVEN (port 0 resolved); a
        // labelled bind records under `ip:port#<label>` so endpoints sharing a
        // socket stay distinct columns. `report::lane_addr` recovers the address.
        let local = endpoint.local_addr();
        let media = match plane {
            BindPlane::Media | BindPlane::MediaOutside => {
                self.0.media.bound(local);
                let outside = plane == BindPlane::MediaOutside;
                Some(BindMedia { plane: self.0.media.clone(), outside })
            }
            BindPlane::Sip => {
                self.0.media.bound_for_sip(local);
                None
            }
        };
        summary.addr = local;
        let key = lane_key(local);
        let bind_key = label.map_or_else(|| key.clone(), |label| format!("{key}#{label}"));
        self.0.bind_roles.lock().unwrap().insert(bind_key.clone(), roles.clone());
        self.0
            .channel
            .record(SignalingNetworkEvent::BindAcquire { bind_key: bind_key.clone(), summary });
        // Delivery-time recording: arrivals are recorded
        // the moment the inner inbox accepts (or overflows/refuses) them, so a
        // packet the body never reads is still on the trace. Falls back to
        // recv-time recording on impls with no tappable inbox.
        let tap_channel = self.0.channel.clone();
        let tap_key = bind_key.clone();
        // Per-bind §17.2 tables: the tap classifies every arrival at delivery
        // (shared with the recv-time fallback below, which runs instead of it).
        let repeat_tables = Arc::new(crate::repeat::RepeatTables::default());
        let tap_tables = repeat_tables.clone();
        let tap_media = media.clone();
        let tapped = endpoint.install_recv_tap(Arc::new(move |pkt, disposition| {
            if let Some(media) = media_between(&tap_media, pkt.src) {
                media.plane.arrived(pkt.src, local, &pkt.raw, disposition);
                return;
            }
            tap_channel.record_with(|seq| SignalingNetworkEvent::RecvItem {
                bind_key: tap_key.clone(),
                packet: pkt.clone(),
                disposition,
                wire: WireStamp::classify(&tap_tables, &pkt.raw, seq),
            });
        }));
        endpoint.install_send_tap(self.send_tap(bind_key.clone(), local, media.clone()));
        Box::new(RecordedEndpoint {
            inner: endpoint,
            local,
            media,
            channel: self.0.channel.clone(),
            recorder: self.0.recorder.clone(),
            ctx: self.0.ctx,
            bind_key,
            roles,
            rules: self.0.rules.clone(),
            should_audit: self.0.should_audit.clone(),
            tapped,
            repeat_tables,
        })
    }
}

#[async_trait]
impl SignalingNetwork for RecordingSignalingNetwork {
    /// A SIP bind: what crosses it is recorded as SIP, whatever its bytes.
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        self.bind_on(opts, BindPlane::Sip).await
    }

    /// A stream listener, recorded message by message as a UDP bind is.
    async fn bind_stream(&self, opts: BindStreamOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let bind = opts.bind.clone();
        let endpoint = self.0.inner.bind_stream(opts).await?;
        Ok(self.recorded(endpoint, &bind, BindPlane::Sip))
    }

    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        self.0.inner.drain_undeliverable().await
    }
    fn transit_delay_ms(&self) -> Option<u64> {
        self.0.inner.transit_delay_ms()
    }
    fn in_flight(&self) -> i64 {
        self.0.inner.in_flight()
    }
    fn bump_in_flight(&self, delta: i64) {
        self.0.inner.bump_in_flight(delta)
    }
    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        self.0.inner.queue_depths()
    }
    async fn await_in_flight(&self, timeout: Duration) {
        self.0.inner.await_in_flight(timeout).await
    }
}

struct RecordedEndpoint {
    inner: Box<dyn UdpEndpoint>,
    /// The address the bind was given, the source of what it sends.
    local: SocketAddr,
    /// The recording's media plane for a media bind, `None` for a SIP bind.
    media: Option<BindMedia>,
    channel: Channel<SignalingNetworkEvent>,
    recorder: Recorder,
    ctx: RunContext,
    bind_key: LaneKey,
    roles: HashSet<UaRole>,
    rules: Arc<Vec<Arc<dyn PeerAuditRule>>>,
    should_audit: ShouldAuditBind,
    /// Whether the inner endpoint accepted the delivery tap. `true` → arrivals
    /// are recorded at delivery and `recv` records only consumption; `false` →
    /// legacy fallback, `recv` records arrival + consumption adjacently.
    tapped: bool,
    /// The bind's §17.2 tables — the tap's, so whichever path records the
    /// arrival classifies against the same fresh images per key
    /// (ADR-0072 §4).
    repeat_tables: Arc<crate::repeat::RepeatTables>,
}

impl RecordedEndpoint {
    fn record_read(&self, p: &UdpPacket) {
        if let Some(media) = media_between(&self.media, p.src) {
            if !self.tapped {
                media.plane.arrived(p.src, self.local, &p.raw, RecvDisposition::Delivered);
            }
            return;
        }
        if !self.tapped {
            self.channel.record_with(|seq| SignalingNetworkEvent::RecvItem {
                bind_key: self.bind_key.clone(),
                packet: p.clone(),
                disposition: RecvDisposition::Delivered,
                wire: WireStamp::classify(&self.repeat_tables, &p.raw, seq),
            });
        }
        self.channel.record(SignalingNetworkEvent::RecvConsumed {
            bind_key: self.bind_key.clone(),
            packet: p.clone(),
        });
    }

    /// Send `buf` to `dst` on the bind's media plane: its send recorded
    /// before the network takes it, a failed send refused. A send to an
    /// address no media bind of the recording holds stays in flight: its
    /// taker is outside the recording.
    async fn send_media(
        &self,
        media: &BindMedia,
        buf: &[u8],
        dst: SocketAddr,
    ) -> Result<(), SendError> {
        let plane = &media.plane;
        plane.sent(self.local, dst, buf);
        let sent = self.inner.send_to(buf, dst).await;
        match &sent {
            Err(_) => plane.settled_on_send(self.local, dst, buf, Settled::Refused),
            Ok(()) if !plane.binds(dst) => plane.left(self.local, dst, buf),
            Ok(()) => {}
        }
        sent
    }

    /// `send`, putting `buf` toward `dst`, on the trace with its outcome.
    async fn record_send(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        send: impl std::future::Future<Output = Result<(), SendError>> + Send,
    ) -> Result<(), SendError> {
        let bind_key = self.bind_key.clone();
        record_call(
            &self.channel,
            SignalingNetworkEvent::SendCalled {
                bind_key: bind_key.clone(),
                to: dst,
                msg: buf.to_vec(),
            },
            |outcome: CallOutcome<'_, (), SendError>| {
                let kind = match outcome {
                    CallOutcome::Ok(_) => SendOutcome::Ok,
                    CallOutcome::Err(_) => SendOutcome::Err,
                };
                Some(SignalingNetworkEvent::SendResult {
                    bind_key: bind_key.clone(),
                    outcome: kind,
                })
            },
            send,
        )
        .await
    }
}

#[async_trait]
impl UdpEndpoint for RecordedEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        if let Some(media) = media_between(&self.media, dst) {
            return self.send_media(media, buf, dst).await;
        }
        self.record_send(buf, dst, self.inner.send_to(buf, dst)).await
    }

    async fn send_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        recipient: &Recipient,
    ) -> Result<(), SendError> {
        let to = self.inner.reached_on(recipient, dst);
        self.record_send(buf, to, self.inner.send_on(buf, dst, recipient)).await
    }
    fn reached_on(&self, recipient: &Recipient, dst: SocketAddr) -> SocketAddr {
        self.inner.reached_on(recipient, dst)
    }
    fn peer_at(&self, dst: SocketAddr) -> Option<sip_net::stream::PeerName> {
        self.inner.peer_at(dst)
    }
    async fn recv(&self) -> Option<UdpPacket> {
        let pkt = self.inner.recv().await;
        if let Some(p) = &pkt {
            self.record_read(p);
        }
        pkt
    }

    fn try_recv(&self) -> Option<UdpPacket> {
        let pkt = self.inner.try_recv();
        if let Some(p) = &pkt {
            self.record_read(p);
        }
        pkt
    }

    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.inner.peek_queued()
    }

    fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }
    fn queue_depth(&self) -> usize {
        self.inner.queue_depth()
    }
    fn queue_wait(&self) -> std::time::Duration {
        self.inner.queue_wait()
    }
    fn arrival_age(&self, arrival_ms: u64) -> std::time::Duration {
        self.inner.arrival_age(arrival_ms)
    }
    fn queue_max(&self) -> usize {
        self.inner.queue_max()
    }
    fn counters(&self) -> UdpEndpointCounters {
        self.inner.counters()
    }
    fn transport(&self) -> sip_message::Transport {
        self.inner.transport()
    }
    fn stream_counters(&self) -> Option<StreamCounters> {
        self.inner.stream_counters()
    }

    fn install_unreached_tap(&self, tap: sip_net::UnreachedTap) -> bool {
        self.inner.install_unreached_tap(tap)
    }
    fn socket_buffers(&self) -> Option<crate::types::SocketBuffers> {
        self.inner.socket_buffers()
    }
    fn answer_options_after_release(&self, hold: std::time::Duration) -> bool {
        self.inner.answer_options_after_release(hold)
    }
}

impl Drop for RecordedEndpoint {
    /// The per-bind scope close.
    fn drop(&mut self) {
        self.channel.record(SignalingNetworkEvent::BindRelease { bind_key: self.bind_key.clone() });
        if let Some(media) = &self.media {
            media.plane.released(self.local);
        }

        // Queue-leak: capture depth BEFORE the inner endpoint drops and closes
        // its queue. Advisory — many fixtures release a bind with packets
        // still queued (uncollected keepalive replies, ...).
        let depth = self.inner.queue_depth();
        if depth > 0 {
            let seq = self.recorder.sequencer().next();
            self.recorder.record_anomaly(RecordedAnomaly::new(
                "queueLeak",
                "queueLeak",
                format!("{depth} packets queued at bind close"),
                Severity::Advisory,
                Some(self.bind_key.clone()),
                seq,
                now_ms(),
            ));
        }

        // Per-bind rules.
        if !self.ctx.rules_enabled() || self.rules.is_empty() {
            return;
        }
        if !(self.should_audit)(&self.bind_key) {
            return;
        }
        let slice: Vec<Stamped<SignalingNetworkEvent>> = self
            .channel
            .snapshot()
            .into_iter()
            .filter(|s| s.event.bind_key() == &self.bind_key && audit_visible_event(&s.event))
            .collect();
        for rule in self.rules.iter() {
            if !subject_intersects(&rule.subject(), &self.roles) {
                continue;
            }
            for v in rule.check(&slice, &self.bind_key) {
                let severity = if rule.force_advisory() {
                    Severity::Advisory
                } else {
                    self.ctx.severity_for(SIGNALING_TAG, false)
                };
                let seq = self.recorder.sequencer().next();
                self.recorder.record_anomaly(RecordedAnomaly::new(
                    "signalingAudit",
                    rule.name(),
                    v,
                    severity,
                    Some(self.bind_key.clone()),
                    seq,
                    now_ms(),
                ));
            }
        }
    }
}

pub use crate::paranoid::ParanoidSignalingNetwork;

// ---------------------------------------------------------------------------
// Canonical composition forwarder
// ---------------------------------------------------------------------------

/// A wrapped network plus the recording handle needed to drive the layer-close
/// audit. `network` is what consumers use (the outer decorator); `recording`
/// is the inner recording handle for `close()` / recorder assertions.
pub struct WrappedNetwork {
    pub network: Arc<dyn SignalingNetwork>,
    pub recording: RecordingSignalingNetwork,
}

/// Compose the contract decorators in canonical order
/// `ParanoidSignalingNetwork(RecordingSignalingNetwork(impl))`. Set
/// `paranoid = false` to skip the precondition layer (perf benches,
/// deliberate-violation tests).
pub fn with_all_contracts(
    impl_: Arc<dyn SignalingNetwork>,
    recorder: Recorder,
    ctx: RunContext,
    opts: ScopedAuditOptions,
    paranoid: bool,
) -> WrappedNetwork {
    let recording = RecordingSignalingNetwork::new(impl_, recorder, ctx, opts);
    let recording_handle = recording.clone();
    let network: Arc<dyn SignalingNetwork> = if paranoid {
        Arc::new(ParanoidSignalingNetwork::new(Arc::new(recording)))
    } else {
        Arc::new(recording)
    };
    WrappedNetwork { network, recording: recording_handle }
}
