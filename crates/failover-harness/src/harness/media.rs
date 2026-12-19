//! The media plane of a failover run: a relay's ports and each party's RTP
//! endpoint bound on the recording's media view, as a single-node run binds
//! them ([`Harness::media_element`], [`Harness::bind_media_peer`]), the
//! media rules judging what crossed them when the run drops, and what each
//! worker counted of its relay.

use std::net::SocketAddr;

use scenario_harness::{Harness, ListenerQuality, MediaElement};

use super::{FailoverHarness, HarnessHandle};

#[cfg(feature = "media")]
impl super::ReplicatedB2buaSut {
    /// What this worker counted of the media relay it was given
    /// (`B2buaCore::relay_counts`); `None` for a worker given none, and
    /// while crashed.
    pub fn relay_counts(&self) -> Option<b2bua::anchor::RelayCounts> {
        self.core.as_ref().and_then(|c| c.relay_counts())
    }
}

impl FailoverHarness {
    /// An element named `name` (a relay) whose ports bind on the run's media
    /// view ([`Harness::media_element`]).
    pub fn media_element(&self, name: &str) -> MediaElement {
        self.harness.with(|h| h.media_element(name))
    }

    /// The strict quality of a run whose relay is simulated
    /// ([`Harness::simulated_relay`]).
    pub fn simulated_relay(&self) {
        self.harness.with(Harness::simulated_relay);
    }

    /// What the run's media measure accepts, from now
    /// ([`Harness::measure_quality`]).
    pub fn measure_quality(&self, quality: ListenerQuality) {
        self.harness.with(|h| h.measure_quality(quality));
    }

    /// A simulated party's RTP endpoint named `name`, bound at `addr` on the
    /// run's media view ([`Harness::bind_media_peer`]).
    pub async fn bind_media_peer(
        &self,
        name: &str,
        addr: &str,
    ) -> (Box<dyn sip_net::UdpEndpoint>, SocketAddr) {
        let h = self.harness.take();
        let bound = h.bind_media_peer(name, addr).await;
        self.harness.put(h);
        bound
    }

    /// The failure the media rules find over the run's media plane; `None`
    /// for a run that bound none.
    pub(super) fn media_gate_failure(&self) -> Option<String> {
        self.harness.inner.lock().ok()?.as_ref()?.media_gate_failure()
    }
}

impl HarnessHandle {
    fn with<R>(&self, read: impl FnOnce(&Harness) -> R) -> R {
        read(self.inner.lock().unwrap().as_ref().expect("harness taken (already finished?)"))
    }

    fn take(&self) -> Harness {
        self.inner.lock().unwrap().take().expect("harness taken (already finished?)")
    }

    fn put(&self, harness: Harness) {
        *self.inner.lock().unwrap() = Some(harness);
    }
}
