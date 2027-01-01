//! Where a cell's shape-mode endpoints bind and what their media leaves: the
//! hosted lane's binder on real sockets, or the harness of a simulated
//! lane's fabric. Each binds an endpoint where its run records every
//! datagram as media, hands back the media trace of those binds, and reads
//! what the run's recorded SIP negotiated for the media.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use rtp_rules::{Formats, Signalling};
use rtp_trace::MediaTrace;
use scenario_harness::{AgentBinder, Harness};
use sip_net::{BindError, UdpEndpoint};
use sip_net_testkit::Beneath;

/// A media endpoint's bind, as a [`MediaPlane`] answers it.
pub type MediaBinding<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn UdpEndpoint>, BindError>> + 'a>>;

/// What a cell's shape-mode endpoints bind on and are judged off.
pub trait MediaPlane {
    /// A media endpoint at `addr`, every datagram it sends or takes a record
    /// of the plane's media trace; the network's refusal where refused.
    fn media_bind(&self, addr: SocketAddr) -> MediaBinding<'_>;

    /// [`media_bind`](Self::media_bind), `beneath` standing between the
    /// record of the endpoint and its socket.
    fn media_bind_over(&self, addr: SocketAddr, beneath: Beneath) -> MediaBinding<'_>;

    /// The media trace of the plane's binds so far.
    fn media_trace(&self) -> MediaTrace;

    /// What the run's recorded SIP negotiated for its media; `None` where no
    /// message carried a session description.
    fn negotiated_media(&self) -> Option<(Signalling, Formats)>;
}

impl MediaPlane for AgentBinder {
    fn media_bind(&self, addr: SocketAddr) -> MediaBinding<'_> {
        Box::pin(AgentBinder::media_bind(self, addr))
    }

    fn media_bind_over(&self, addr: SocketAddr, beneath: Beneath) -> MediaBinding<'_> {
        Box::pin(AgentBinder::media_bind_over(self, addr, beneath))
    }

    fn media_trace(&self) -> MediaTrace {
        AgentBinder::media_trace(self)
    }

    fn negotiated_media(&self) -> Option<(Signalling, Formats)> {
        AgentBinder::negotiated_media(self)
    }
}

impl MediaPlane for Harness {
    fn media_bind(&self, addr: SocketAddr) -> MediaBinding<'_> {
        Box::pin(Harness::media_bind(self, addr))
    }

    fn media_bind_over(&self, addr: SocketAddr, beneath: Beneath) -> MediaBinding<'_> {
        Box::pin(Harness::media_bind_over(self, addr, beneath))
    }

    fn media_trace(&self) -> MediaTrace {
        Harness::media_trace(self)
    }

    fn negotiated_media(&self) -> Option<(Signalling, Formats)> {
        Harness::negotiated_media(self)
    }
}
