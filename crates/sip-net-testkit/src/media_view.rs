//! The media view of a recording: the network a scene binds its media
//! endpoints through (a relay's ports, a player's), so that a datagram
//! between two of them is on the recording's media plane. Every other bind
//! of the recording is a SIP bind. ADR-0071 §1.

use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;

use crate::contracts::{BindPlane, RecordingSignalingNetwork};
use crate::net::{SignalingNetwork, UdpEndpoint};
use crate::types::{BindError, BindUdpOpts, UndeliveredPacket};

/// The recording seen as the network of its media binds: each bind made
/// through it is a media bind of the recording; everything else is the
/// recording's.
#[derive(Clone)]
pub struct MediaView(RecordingSignalingNetwork);

impl RecordingSignalingNetwork {
    /// The view a scene binds its media endpoints through.
    pub fn media_view(&self) -> MediaView {
        MediaView(self.clone())
    }
}

#[async_trait]
impl SignalingNetwork for MediaView {
    /// A media bind of the recording: what crosses it to another media bind is on
    /// the media plane.
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        self.0.bind_on(opts, BindPlane::Media).await
    }

    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        self.0.drain_undeliverable().await
    }

    fn transit_delay_ms(&self) -> Option<u64> {
        self.0.transit_delay_ms()
    }

    fn in_flight(&self) -> i64 {
        self.0.in_flight()
    }

    fn bump_in_flight(&self, delta: i64) {
        self.0.bump_in_flight(delta)
    }

    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        self.0.queue_depths()
    }

    async fn await_in_flight(&self, timeout: Duration) {
        self.0.await_in_flight(timeout).await
    }
}
