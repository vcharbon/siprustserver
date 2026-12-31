//! [`RecordedEndpoint`]: a bind of the recording.

use super::*;

/// An endpoint of a [`RecordingSignalingNetwork`](super::RecordingSignalingNetwork):
/// each call of it recorded, its peer rules run as it is dropped.
pub(super) struct RecordedEndpoint {
    pub(super) inner: Box<dyn UdpEndpoint>,
    /// The address the bind was given, the source of what it sends.
    pub(super) local: SocketAddr,
    /// The recording's media plane for a media bind, `None` for a SIP bind.
    pub(super) media: Option<BindMedia>,
    pub(super) channel: Channel<SignalingNetworkEvent>,
    pub(super) recorder: Recorder,
    pub(super) ctx: RunContext,
    pub(super) bind_key: LaneKey,
    pub(super) roles: HashSet<UaRole>,
    pub(super) rules: Arc<Vec<Arc<dyn PeerAuditRule>>>,
    pub(super) should_audit: ShouldAuditBind,
    /// Whether the inner endpoint accepted the delivery tap. `true` → arrivals
    /// are recorded at delivery and `recv` records only consumption; `false` →
    /// legacy fallback, `recv` records arrival + consumption adjacently.
    pub(super) tapped: bool,
    /// The bind's §17.2 tables — the tap's, so whichever path records the
    /// arrival classifies against the same fresh images per key
    /// (ADR-0072 §4).
    pub(super) repeat_tables: Arc<crate::repeat::RepeatTables>,
    pub(super) sip_watch: SipWatch,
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
            self.sip_watch.delivered(self.local, &p.raw);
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
        self.sip_watch.sent(self.local, buf);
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

    async fn pass_on(
        &self,
        buf: &[u8],
        dst: SocketAddr,
        origin: Origin<'_>,
        other: Option<SocketAddr>,
    ) -> Result<(), SendError> {
        self.record_send(buf, dst, self.inner.pass_on(buf, dst, origin, other)).await
    }
    async fn leave(&self) -> bool {
        self.inner.leave().await
    }
    async fn close(&self) {
        self.inner.close().await
    }
    fn reached_on(&self, recipient: &Recipient, dst: SocketAddr) -> SocketAddr {
        self.inner.reached_on(recipient, dst)
    }
    fn connection_of(
        &self,
        number: u64,
        peer: Option<&sip_net::stream::PeerName>,
    ) -> Option<sip_net::ConnectionId> {
        self.inner.connection_of(number, peer)
    }
    fn peer_at(&self, dst: SocketAddr) -> Option<sip_net::stream::PeerName> {
        self.inner.peer_at(dst)
    }
    fn traffic(&self) -> Option<std::sync::Arc<sip_net::Traffic>> {
        self.inner.traffic()
    }
    fn address_of(&self, name: &sip_net::stream::PeerName) -> Option<SocketAddr> {
        self.inner.address_of(name)
    }
    fn is_open_to(&self, name: &sip_net::stream::PeerName, at: sip_net::types::OpenAt) -> bool {
        self.inner.is_open_to(name, at)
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

    fn install_peer_tap(&self, tap: sip_net::PeerTap) -> bool {
        self.inner.install_peer_tap(tap)
    }
    fn close_connections(&self, which: sip_net::Closed) {
        self.inner.close_connections(which)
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
