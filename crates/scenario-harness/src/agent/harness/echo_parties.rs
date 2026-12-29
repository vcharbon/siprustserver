//! The echo parties of a harness ([`echo`](crate::echo)): which party echoes
//! at what pace, and the handle on each one bound.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use sip_net::UdpEndpoint;

use super::super::echo::{waivers, EchoEndpoint, EchoHandle, EchoTally};
use super::Harness;

/// The parties made echo peers, by name, each with its pace, and the handle
/// on each one bound.
#[derive(Default)]
pub(super) struct EchoParties {
    paces: RefCell<HashMap<String, Duration>>,
    handles: RefCell<Vec<(String, EchoHandle)>>,
}

impl Harness {
    /// Make the party `name`, once bound, an echo peer of `pace`
    /// ([`echo`](crate::echo)): a non-compliant party whose findings are its
    /// own, waived on it alone ([`waivers`]). Call before the party is bound.
    pub fn echo_party(&self, name: &str, pace: Duration) {
        self.echoes.paces.borrow_mut().insert(name.to_string(), pace);
        for waiver in waivers(name) {
            self.waive(waiver);
        }
    }

    /// End every echo party's echoes, and take what each one's run came to.
    pub fn end_echoes(&self) -> Vec<(String, EchoTally)> {
        self.echoes.handles.borrow().iter().map(|(name, h)| (name.clone(), h.end())).collect()
    }

    /// `ep`, the endpoint of the party `name`, as an echo peer's when
    /// [`echo_party`](Self::echo_party) made it one.
    pub(super) fn echoing(&self, name: &str, ep: Arc<dyn UdpEndpoint>) -> Arc<dyn UdpEndpoint> {
        let Some(pace) = self.echoes.paces.borrow().get(name).copied() else { return ep };
        let (ep, handle) = EchoEndpoint::wrap(ep, pace);
        self.echoes.handles.borrow_mut().push((name.to_string(), handle));
        Arc::new(ep)
    }
}
