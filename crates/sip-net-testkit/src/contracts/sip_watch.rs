//! What follows a recording's SIP as it goes: each datagram handed on as a
//! bind sends it or is delivered it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use super::RecordingSignalingNetwork;

/// A SIP datagram as one bind of a recording saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SipSeen<'a> {
    /// The address of the bind.
    pub at: SocketAddr,
    /// Whether the bind sent it; else it was delivered there.
    pub sent: bool,
    pub wire: &'a [u8],
}

type Watch = Arc<dyn Fn(SipSeen<'_>) + Send + Sync>;

/// The one watch of a recording, shared with each of its binds.
#[derive(Clone, Default)]
pub(super) struct SipWatch(Arc<Mutex<Option<Watch>>>);

impl SipWatch {
    pub(super) fn sent(&self, at: SocketAddr, wire: &[u8]) {
        self.tell(SipSeen { at, sent: true, wire });
    }

    pub(super) fn delivered(&self, at: SocketAddr, wire: &[u8]) {
        self.tell(SipSeen { at, sent: false, wire });
    }

    fn tell(&self, seen: SipSeen<'_>) {
        let watch = self.0.lock().unwrap().clone();
        if let Some(watch) = watch {
            watch(seen);
        }
    }
}

impl RecordingSignalingNetwork {
    /// Hand `watch` each SIP datagram a bind of the recording sends or is
    /// delivered from now on: a send before its network takes it, a delivery
    /// once it is recorded; replaces an earlier watch. What a bind re-sends
    /// below the recording is not told. `watch` must not send.
    pub fn watch_sip(&self, watch: impl Fn(SipSeen<'_>) + Send + Sync + 'static) {
        *self.0.sip_watch.0.lock().unwrap() = Some(Arc::new(watch));
    }
}
