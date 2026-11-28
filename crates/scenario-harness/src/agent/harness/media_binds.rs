//! The media endpoints of a run: binds on the recording's media view, so
//! what two of them exchange is the run's media plane (ADR-0071 §1), and how
//! the run's artifacts read its RTP streams.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use layer_harness::NetworkTag;
use rtp_trace::StreamOptions;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::ParanoidSignalingNetwork;

use super::{Harness, SUT_QUEUE_MAX};

impl Harness {
    /// The network a scene binds its media endpoints through (a relay's
    /// ports): the recording's media view under the paranoid decorator. A
    /// datagram between two binds made through it is a media record; a bind
    /// made anywhere else is a SIP bind.
    pub fn media_network(&self) -> Arc<dyn SignalingNetwork> {
        Arc::new(ParanoidSignalingNetwork::new(Arc::new(self.recording.media_view())))
    }

    /// Bind a raw media endpoint for a SIMULATED party (an RTP player) at
    /// `addr` on [`media_network`](Self::media_network): a UA-role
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
        let network = self.media_network();
        let ep = network.bind_udp(opts).await.unwrap_or_else(|e| panic!("bind {addr} failed: {e}"));
        (ep, addr)
    }

    /// Read the run's RTP streams with `options` in its artifacts and its
    /// failure dump: the telephone-event payload type its session
    /// negotiated, a gap other than the default.
    pub fn read_streams_with(&self, options: StreamOptions) {
        self.stream_options.set(options);
    }
}
