//! The parties of a run whose media is secured by SRTP, by the address of
//! their media binds, and the recording's media view that secures them: the
//! run records what is above their SRTP.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use media_harness::player::SecuredMedia;
use sip_net::UdpEndpoint;
use sip_net_testkit::{MediaView, RecordingSignalingNetwork};

use super::run::lock;

/// The secured parties of a run, shared by every media view it binds through.
#[derive(Clone, Default)]
pub(crate) struct SecuredParties(Arc<Mutex<Parties>>);

#[derive(Default)]
struct Parties {
    secured: HashMap<SocketAddr, SecuredMedia>,
    bound: HashSet<SocketAddr>,
}

impl SecuredParties {
    /// The media binds made from now at `at`, and at the port above it, are
    /// secured by `media`.
    #[track_caller]
    pub(crate) fn secure(&self, at: SocketAddr, media: &SecuredMedia) {
        let mut parties = lock(&self.0);
        let above = at.port().checked_add(1).map(|port| SocketAddr::new(at.ip(), port));
        for at in [Some(at), above].into_iter().flatten() {
            assert!(
                !parties.bound.contains(&at),
                "a party's media is secured only before its media bind, and {at} is bound"
            );
            parties.secured.insert(at, media.clone());
        }
    }

    /// The media view of `recording`, its outside one where `outside`, that
    /// secures these parties below what it records.
    pub(crate) fn view(&self, recording: &RecordingSignalingNetwork, outside: bool) -> MediaView {
        let view = match outside {
            true => recording.media_view_outside(),
            false => recording.media_view(),
        };
        let parties = self.clone();
        view.over(Arc::new(move |endpoint| parties.beneath(endpoint)))
    }

    fn beneath(&self, endpoint: Box<dyn UdpEndpoint>) -> Box<dyn UdpEndpoint> {
        let mut parties = lock(&self.0);
        let at = endpoint.local_addr();
        parties.bound.insert(at);
        match parties.secured.get(&at) {
            Some(media) => Box::new(media.secure(endpoint)),
            None => endpoint,
        }
    }
}
