//! A binder's media: endpoints bound for RTP whose far parties are outside
//! the recording (a system under test in another process relaying the
//! media), the media trace they leave, and what the recorded SIP negotiated
//! for it, on the recording's one clock.

use std::net::SocketAddr;
use std::sync::Arc;

use rtp_rules::{Formats, Signalling};
use rtp_trace::MediaTrace;
use sip_net::{BindError, BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::{Beneath, ParanoidSignalingNetwork, SipSeen};

use super::AgentBinder;

/// The inbound queue of a media bind.
const MEDIA_QUEUE_MAX: usize = 1024;

impl AgentBinder {
    /// A media endpoint at `addr`: on a recording binder, through the
    /// recording's outside media view, so every datagram it sends or takes
    /// is a record of the media trace and none is SIP; on another, the bare
    /// network.
    pub async fn media_bind(&self, addr: SocketAddr) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let opts = BindUdpOpts::new(addr, MEDIA_QUEUE_MAX);
        match &self.recording {
            Some(recording) => {
                let view = ParanoidSignalingNetwork::new(Arc::new(recording.media_view_outside()));
                view.bind_udp(opts).await
            }
            None => self.network.bind_udp(opts).await,
        }
    }

    /// [`media_bind`](Self::media_bind), `beneath` standing between the
    /// record of the endpoint and its socket.
    pub async fn media_bind_over(
        &self,
        addr: SocketAddr,
        beneath: Beneath,
    ) -> Result<Box<dyn UdpEndpoint>, BindError> {
        let opts = BindUdpOpts::new(addr, MEDIA_QUEUE_MAX);
        match &self.recording {
            Some(recording) => {
                let view = recording.media_view_outside().over(beneath);
                ParanoidSignalingNetwork::new(Arc::new(view)).bind_udp(opts).await
            }
            None => self.network.bind_udp(opts).await.map(|endpoint| beneath(endpoint)),
        }
    }

    /// Hand `watch` each SIP datagram an agent sends or is delivered from now
    /// on, as the recording tells it
    /// ([`watch_sip`](sip_net_testkit::RecordingSignalingNetwork::watch_sip));
    /// nothing on a binder that does not record.
    pub fn watch_sip(&self, watch: impl Fn(SipSeen<'_>) + Send + Sync + 'static) {
        if let Some(recording) = &self.recording {
            recording.watch_sip(watch);
        }
    }

    /// The media trace of the recording so far: every datagram of its media
    /// binds; empty on a binder that does not record.
    pub fn media_trace(&self) -> MediaTrace {
        match &self.recorder {
            Some(recorder) => sip_net_testkit::media_trace(recorder),
            None => MediaTrace::new(Vec::new()),
        }
    }

    /// What the recorded SIP negotiated for its media, one session per
    /// Call-ID, and the formats its `rtpmap`s bind; `None` on a binder that
    /// does not record or where no message carried a session description.
    pub fn negotiated_media(&self) -> Option<(Signalling, Formats)> {
        let recording = self.recording.as_ref()?;
        let entries = sip_net_testkit::audit_wire_entries(&recording.channel().snapshot());
        crate::agent::media_signalling::negotiated(&entries)
    }
}
