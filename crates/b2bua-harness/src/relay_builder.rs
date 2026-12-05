//! The media relay a SUT's builder gives its worker: the port, the worker's
//! bounds on it, where the relay's notices come from and where the worker's
//! media records go.

use std::num::NonZeroUsize;
use std::sync::Arc;

use crate::spawn_core::NoticeSource;
use crate::B2buaSutBuilder;

impl B2buaSutBuilder {
    /// Anchor every call the SUT routes on the media relay `anchor`
    /// (`B2buaCore::spawn_anchored`). Default: none.
    pub fn anchor(mut self, anchor: Arc<dyn b2bua::anchor::AnchorPort>) -> Self {
        self.anchor = Some(anchor);
        self
    }

    /// Hold the SUT to `bounds` on the media relay it is anchored on, given
    /// before or after it ([`anchor`](Self::anchor)). Default:
    /// `RelayBounds::default()`.
    pub fn relay_bounds(mut self, bounds: b2bua::anchor::RelayBounds) -> Self {
        self.relay.bounds = bounds;
        self
    }

    /// Deliver the media relay's notices to the SUT through the inbox
    /// `source` makes for the SUT's notice address, given before or after
    /// the relay ([`anchor`](Self::anchor)). Default: no notice reaches it.
    pub fn relay_notices(mut self, source: NoticeSource) -> Self {
        self.relay.notices = Some(source);
        self
    }

    /// Write the SUT's media records to `sink` through a buffer of `bound`
    /// records (`MediaRelay::with_records`), given before or after the relay
    /// ([`anchor`](Self::anchor)). Default: no record is written.
    pub fn relay_records(
        mut self,
        sink: Arc<dyn b2bua::anchor::MediaRecordSink>,
        bound: NonZeroUsize,
    ) -> Self {
        self.relay.records = Some((sink, bound));
        self
    }
}
