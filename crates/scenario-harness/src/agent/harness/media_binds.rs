//! The media endpoints of a run: binds on the recording's media view, so
//! what two of them exchange is the run's media plane (ADR-0071 §1), how
//! the run's artifacts read its RTP streams, and how its media rules check
//! them at `finish`.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use layer_harness::{NetworkTag, Stamped};
use rtp_rules::Tolerance;
use rtp_trace::StreamOptions;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::{ParanoidSignalingNetwork, SignalingNetworkEvent};

use super::super::media_gate::{media_gate, Checked, MediaGate};
use super::super::waiver::WaiverState;
use super::element_binds::ElementBinds;
use super::{Harness, SUT_QUEUE_MAX};

impl Harness {
    /// The network a scene binds an element's media ports through (a
    /// relay's): the recording's media view under the paranoid decorator. A
    /// datagram between two media binds is a media record; a bind made
    /// anywhere else is a SIP bind. Each bind made through it is an element
    /// that does not touch RTP: at `finish`, every packet out of it must
    /// equal a packet in (ADR-0072).
    pub fn media_network(&self) -> Arc<dyn SignalingNetwork> {
        Arc::new(ElementBinds {
            inner: self.media_view_network(),
            bound: self.element_addresses.clone(),
        })
    }

    /// The recording's media view under the paranoid decorator.
    fn media_view_network(&self) -> Arc<dyn SignalingNetwork> {
        Arc::new(ParanoidSignalingNetwork::new(Arc::new(self.recording.media_view())))
    }

    /// Bind a raw media endpoint for a SIMULATED party (an RTP player) at
    /// `addr` on the recording's media view, as no element: a UA-role
    /// (`{Uac, Uas}`) bind on an `Ext` lane named `name`, as
    /// [`bind_peer`](Self::bind_peer) binds.
    pub async fn bind_media_peer(
        &self,
        name: impl Into<String>,
        addr: &str,
    ) -> (Box<dyn UdpEndpoint>, SocketAddr) {
        let addr: SocketAddr = addr.parse().unwrap_or_else(|e| panic!("bad addr {addr:?}: {e}"));
        self.addrs.note_bound(addr);
        self.recorder.register_lane(addr, name.into(), NetworkTag::Ext);
        let roles = HashSet::from([sip_net::UaRole::Uac, sip_net::UaRole::Uas]);
        let opts = BindUdpOpts::new(addr, SUT_QUEUE_MAX).with_roles(roles);
        let network = self.media_view_network();
        let ep = network.bind_udp(opts).await.unwrap_or_else(|e| panic!("bind {addr} failed: {e}"));
        (ep, addr)
    }

    /// Read the run's RTP streams with `options` in its artifacts and its
    /// failure dump, and check them with its telephone-event payload type:
    /// the one its session negotiated, a gap other than the default.
    pub fn read_streams_with(&self, options: StreamOptions) {
        self.stream_options.set(options);
    }

    /// Check the run's media plane at `finish` within `tolerance`:
    /// [`Tolerance::CAPTURE`] for a run on the real clock. The paused
    /// clock's default is [`Tolerance::EXACT`].
    pub fn media_tolerance(&self, tolerance: Tolerance) {
        self.media_tolerance.set(tolerance);
    }

    /// The media rules over the run so far, its SIP `events` read for its
    /// signalling, `waivers` applied; `None` for a run with no media plane.
    pub(in crate::agent) fn media_gate(
        &self,
        events: &[Stamped<SignalingNetworkEvent>],
        waivers: &[WaiverState],
    ) -> Option<MediaGate> {
        let (tolerance, streams) = (self.media_tolerance.get(), self.stream_options.get());
        let ports = self.element_addresses.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let elements =
            ports.into_iter().fold(rtp_rules::Elements::none(), rtp_rules::Elements::with_port);
        let checked = Checked { tolerance, streams, elements };
        media_gate(&self.recorder, events, checked, waivers)
    }
}
