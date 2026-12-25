//! Two copy taps told alike: a call's own loss store and a run-wide watcher
//! of what the network did to each copy.

use std::net::SocketAddr;
use std::sync::Arc;

use rfc_rules::loss::Fate;

use super::datagram::Datagram;
use super::taps::{CopyTap, Lane};

/// `first` and `then`, each told every copy in that order; a received
/// copy takes the place `first` gives it.
pub struct TeeTap {
    first: Arc<dyn CopyTap>,
    then: Arc<dyn CopyTap>,
}

impl TeeTap {
    pub fn new(first: Arc<dyn CopyTap>, then: Arc<dyn CopyTap>) -> Self {
        TeeTap { first, then }
    }
}

impl CopyTap for TeeTap {
    fn sent(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr, fate: Fate) {
        self.first.sent(lane, d, peer, fate);
        self.then.sent(lane, d, peer, fate);
    }

    fn received(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr, fate: Fate) -> Option<u64> {
        let place = self.first.received(lane, d, peer, fate);
        self.then.received(lane, d, peer, fate);
        place
    }

    fn departed(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr) {
        self.first.departed(lane, d, peer);
        self.then.departed(lane, d, peer);
    }

    fn arrived(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr) {
        self.first.arrived(lane, d, peer);
        self.then.arrived(lane, d, peer);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// A tap that notes each event it is told, under its name, and gives a
    /// received copy the place `place`.
    struct Noting {
        name: &'static str,
        place: u64,
        log: Arc<Mutex<Vec<String>>>,
    }

    impl Noting {
        fn note(&self, event: &str, fate: Option<Fate>) {
            self.log.lock().unwrap().push(format!("{} {event} {fate:?}", self.name));
        }
    }

    impl CopyTap for Noting {
        fn sent(&self, _: &Lane, _: &Datagram<'_>, _: SocketAddr, fate: Fate) {
            self.note("sent", Some(fate));
        }
        fn received(&self, _: &Lane, _: &Datagram<'_>, _: SocketAddr, fate: Fate) -> Option<u64> {
            self.note("received", Some(fate));
            Some(self.place)
        }
        fn departed(&self, _: &Lane, _: &Datagram<'_>, _: SocketAddr) {
            self.note("departed", None);
        }
        fn arrived(&self, _: &Lane, _: &Datagram<'_>, _: SocketAddr) {
            self.note("arrived", None);
        }
    }

    /// Every event reaches both taps, the first one first; a received copy
    /// takes the first tap's place.
    #[test]
    fn both_taps_are_told_and_the_first_places_a_received_copy() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let tap = |name, place| Arc::new(Noting { name, place, log: log.clone() });
        let tee = TeeTap::new(tap("store", 7), tap("watcher", 9));
        let (peer, d) = ("127.0.0.1:5080".parse().unwrap(), Datagram::sniff(b"BYE sip:b SIP/2.0"));
        let lane = Lane::new("127.0.0.1:7000".parse().unwrap(), None, None);
        tee.sent(&lane, &d, peer, Fate::Held);
        assert_eq!(tee.received(&lane, &d, peer, Fate::Lost), Some(7));
        tee.departed(&lane, &d, peer);
        tee.arrived(&lane, &d, peer);
        let told = log.lock().unwrap().clone();
        let expected: Vec<String> =
            ["sent Some(Held)", "received Some(Lost)", "departed None", "arrived None"]
                .iter()
                .flat_map(|e| [format!("store {e}"), format!("watcher {e}")])
                .collect();
        assert_eq!(told, expected);
    }
}
