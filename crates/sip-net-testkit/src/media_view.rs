//! The media view of a recording: the network a scene binds its media
//! endpoints through (a relay's ports, a player's), so that a datagram
//! between two of them is on the recording's media plane; its outside
//! form, for endpoints whose far parties are outside the recording (a relay
//! in another process), puts every datagram of its binds on that plane.
//! Every other bind of the recording is a SIP bind. ADR-0081 §1.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::contracts::{BindPlane, RecordingSignalingNetwork};
use crate::net::{SignalingNetwork, UdpEndpoint};
use crate::types::{BindError, BindUdpOpts, UndeliveredPacket};

/// The recording seen as the network of its media binds: each bind made
/// through it is a media bind of the recording; everything else is the
/// recording's.
#[derive(Clone)]
pub struct MediaView {
    recording: RecordingSignalingNetwork,
    plane: BindPlane,
    beneath: Option<Beneath>,
}

/// What stands between a media bind's record and its socket: the record
/// holds each datagram as the bind's holder sends it and takes it, the
/// socket what this makes of it. One that takes no delivery tap has its
/// arrivals recorded as they are read.
pub type Beneath = Arc<dyn Fn(Box<dyn UdpEndpoint>) -> Box<dyn UdpEndpoint> + Send + Sync>;

impl MediaView {
    /// This view, `beneath` standing beneath the record of each bind made
    /// through it.
    pub fn over(self, beneath: Beneath) -> Self {
        Self { beneath: Some(beneath), ..self }
    }
}

impl RecordingSignalingNetwork {
    /// The view a scene binds its media endpoints through.
    pub fn media_view(&self) -> MediaView {
        MediaView { recording: self.clone(), plane: BindPlane::Media, beneath: None }
    }

    /// The view of media endpoints whose far parties no bind of the
    /// recording holds: every datagram a bind made through it sends or
    /// takes is media, its send to a far party outside the recording in
    /// flight for good, its arrival from one a record of its own.
    pub fn media_view_outside(&self) -> MediaView {
        MediaView { recording: self.clone(), plane: BindPlane::MediaOutside, beneath: None }
    }
}

#[async_trait]
impl SignalingNetwork for MediaView {
    /// A media bind of the recording: what crosses it to another media bind
    /// (or, on the outside view, to any address) is on the media plane.
    async fn bind_udp(&self, opts: BindUdpOpts) -> Result<Box<dyn UdpEndpoint>, BindError> {
        self.recording.bind_on(opts, self.plane, self.beneath.as_ref()).await
    }

    async fn drain_undeliverable(&self) -> Vec<UndeliveredPacket> {
        self.recording.drain_undeliverable().await
    }

    fn transit_delay_ms(&self) -> Option<u64> {
        self.recording.transit_delay_ms()
    }

    fn in_flight(&self) -> i64 {
        self.recording.in_flight()
    }

    fn bump_in_flight(&self, delta: i64) {
        self.recording.bump_in_flight(delta)
    }

    fn queue_depths(&self) -> Vec<(SocketAddr, usize)> {
        self.recording.queue_depths()
    }

    async fn await_in_flight(&self, timeout: Duration) {
        self.recording.await_in_flight(timeout).await
    }
}
