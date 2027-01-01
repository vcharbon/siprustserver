//! What a puller is handed beside its stream: the router's command sink and
//! what it tells the router of the peer, the memory admission gate and the
//! refusal it tells the primary there, and the turn-point seam it reports
//! applied writes to.

use repl_net::frame::{Frame, Op, Watermark};
use repl_net::transport::ReplicationConnection;

use super::apply::{ApplyMode, ApplyOutcome};
use super::{Puller, RouterSink};

impl Puller {
    /// Attach the router command sink (ADR-0011 X11 fail-back). A puller built
    /// without it (sim + unit tests, which assert on the store directly) sends no
    /// router commands.
    pub fn with_repl_sink(mut self, sink: impl Into<RouterSink>) -> Self {
        self.repl_tx = Some(sink.into());
        self
    }

    /// Attach the memory admission gate whose backup ceilings this puller
    /// applies (ADR-0037).
    pub fn with_capacity(mut self, gate: crate::capacity::CapacityGate) -> Self {
        self.capacity = Some(gate);
        self
    }

    /// State this worker's `identity` on every flow it opens (ADR-0055 §6).
    pub fn with_identity(mut self, identity: Option<String>) -> Self {
        self.identity = identity;
        self
    }

    /// Count `awake`, this node's running time, toward the idle and connect
    /// bounds.
    pub fn with_awake(mut self, awake: crate::repl::Awake) -> Self {
        self.awake = awake;
        self
    }

    /// Answer `fence` on the Reclaim flow (ADR-0045 item 12); a Backup
    /// puller ignores it.
    pub fn with_thaw_fence(mut self, fence: crate::repl::ThawFence) -> Self {
        self.thaw = self.is_reclaim().then_some(fence);
        self
    }

    /// The catch-up a Reclaim stream about to send its request answers.
    pub(super) fn opening_catch_up(&self) -> Option<u64> {
        self.thaw.as_ref().map(|fence| fence.stream_opening(self.peer_ordinal()))
    }

    /// Hand the router the answer to the catch-up `asked`, behind every
    /// command the stream sent before it.
    pub(super) fn caught_up(&self, asked: u64) {
        if let Some(sink) = &self.repl_tx {
            let peer = self.peer_ordinal().to_string();
            sink.send(crate::router::ReplCommand::CaughtUp { peer, asked });
        }
    }

    /// Read the peer's incarnation off `frame`, on a stream resumed from
    /// `since`, before `frame` is applied: on the Backup flow resumed warm, a
    /// frame of a later incarnation than `since`'s tells the router the peer
    /// restarted, and when. Whether `frame` states one, which every later
    /// frame of the stream shares.
    pub(super) fn read_incarnation(&self, since: Watermark, frame: &Frame) -> bool {
        let (Frame::Data { at, .. } | Frame::Noop { at, .. }) = frame else { return false };
        let warm = since != Watermark::new(0, 0);
        if warm && at.gen > since.gen && !self.is_reclaim() {
            if let Some(sink) = &self.repl_tx {
                let peer = self.peer_ordinal().to_string();
                let heard_at_ms = self.store.now_ms();
                sink.send(crate::router::ReplCommand::PeerRestarted { peer, heard_at_ms });
            }
        }
        true
    }

    /// Resolves once a catch-up later than `opened` is asked of this peer;
    /// never with no fence or no stream opened on one.
    pub(super) async fn asked_past(&self, opened: Option<u64>) {
        match (&self.thaw, opened) {
            (Some(fence), Some(opened)) => fence.asked_past(self.peer_ordinal(), opened).await,
            _ => std::future::pending().await,
        }
    }

    /// The last catch-up asked of this peer; `None` with no fence.
    pub(super) fn asked_now(&self) -> Option<u64> {
        self.thaw.as_ref().map(|fence| fence.asked(self.peer_ordinal()))
    }

    /// Report every write of a primary this puller applies to `probe`
    /// (ADR-0055 §13).
    pub fn with_turn_probe(mut self, probe: crate::turn_probe::TurnProbes) -> Self {
        self.turn_probe = probe;
        self
    }

    /// Report a primary's write this backup applied to the turn-point seam
    /// (ADR-0055 §13).
    pub(super) async fn report_applied(
        &self,
        mode: ApplyMode,
        outcome: ApplyOutcome,
        op: Op,
        call_ref: &str,
        version: (i64, i64),
    ) {
        if mode != ApplyMode::Forward || outcome != ApplyOutcome::Applied {
            return;
        }
        self.turn_probe
            .at(|| crate::turn_probe::TurnMark {
                node: &self.self_ordinal,
                call_ref,
                point: crate::turn_probe::TurnPoint::Applied,
                version,
                wrote: true,
                removed: matches!(op, Op::Delete),
                on_request: false,
                on_answer: false,
                called_out: false,
                resent: false,
                reasked: false,
                released: None,
                backed: false,
            })
            .await;
    }

    /// Refuse the replica of call `incarnation` on `call_ref`, one past this
    /// backup's ceiling (ADR-0037 item 4) or whose record's handling panicked,
    /// and tell the primary, whose write at `at` it was. `false` when the frame
    /// could not be sent.
    pub(super) async fn refuse(
        &self,
        conn: &dyn ReplicationConnection,
        at: Watermark,
        call_ref: &str,
        incarnation: Option<&str>,
    ) -> bool {
        self.store.refuse_replica(call_ref, self.peer_ordinal(), incarnation);
        let frame = Frame::ReplicaRefused {
            at,
            call_ref: call_ref.to_string(),
            incarnation: incarnation.map(str::to_string),
        };
        self.send(conn, frame).await
    }
}
