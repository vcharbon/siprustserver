//! The lane's media plane: what a rewritten SDP body carries
//! (`PCAP2TEST_PIVOT_V3.md` §8.3, tokens `c=addr` and `m=port`).
//!
//! One source answers both tokens — the address every rewritten `c=` line takes
//! and the port every rewritten `m=` line takes — so a replayed offer never
//! advertises an address the lane holds beside a port it does not.
//!
//! A port is BOOKED, never invented: the i-th active `m=` line of a leg draws
//! the i-th port reserved for that leg, and re-rendering that leg's body draws
//! the same one. The lane holds ports without sending media (`legs[].media.rtp`
//! names the lane as the source); nothing here opens a socket.
//!
//! A lane that exercises no media books nothing: its [`Booking::verbatim`]
//! answers neither token, so every session description rides as stored and the
//! tokens label the body's content only. Which plane ran is a run-level fact,
//! [`MediaMode`], stated into the bundle's run configuration.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub use pivot_schema::bundle::MediaMode;

/// The message a description rides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier<'a> {
    /// A request of this method.
    Request(&'a str),
    /// A response to a request of this method.
    Response(&'a str),
}

/// What writes the profile and the keys of each leg's media (RFC 4568) into
/// the descriptions the lane sends, where the lane holds the endpoints.
pub trait DescribesLegs: Send + Sync {
    /// `sdp`, which `leg` sends in a `carrier`, its address and ports the
    /// lane's already, as its media travels.
    fn described(&self, leg: &str, carrier: Carrier<'_>, sdp: String) -> String;
}

/// The lane's media booking.
pub struct Booking {
    plane: Plane,
    describer: Option<Arc<dyn DescribesLegs>>,
}

enum Plane {
    /// No address, no port: a token finds nothing to write.
    Verbatim,
    /// An address for every rewritten `c=` (a leg's own where the lane states
    /// one), ports handed out from a book.
    Rebooked { addr: String, by_leg: BTreeMap<String, String>, ports: Mutex<Ports> },
}

struct Ports {
    next: u16,
    held: BTreeMap<(String, usize), u16>,
    /// The RTP port of each further socket of a leg, by name.
    sockets: BTreeMap<(String, String), u16>,
    /// The book hands out no port past those held: every port is one the
    /// lane bound.
    closed: bool,
}

impl Booking {
    /// A booking that writes `addr` into every rewritten `c=` line and hands out
    /// even RTP ports from `base` upward.
    pub fn new(addr: impl Into<String>, base: u16) -> Self {
        Booking {
            describer: None,
            plane: Plane::Rebooked {
                addr: addr.into(),
                by_leg: BTreeMap::new(),
                ports: Mutex::new(Ports {
                    next: base,
                    held: BTreeMap::new(),
                    sockets: BTreeMap::new(),
                    closed: false,
                }),
            },
        }
    }

    /// This booking with `leg`'s rewritten `c=` lines at `addr`, and the
    /// first active `m=` line of `leg` at `port`, an RTP port the lane holds
    /// already (an endpoint it bound there sends and takes that leg's
    /// media). A verbatim booking stays verbatim.
    #[must_use]
    pub fn with_leg(mut self, leg: &str, addr: impl Into<String>, port: u16) -> Self {
        if let Plane::Rebooked { by_leg, ports, .. } = &mut self.plane {
            by_leg.insert(leg.to_string(), addr.into());
            let ports = ports.get_mut().expect("the media booking is never poisoned");
            ports.held.insert((leg.to_string(), 0), port);
        }
        self
    }

    /// This booking with the `index`-th active `m=` line of `leg` at `port`,
    /// an RTP port the lane holds already. A verbatim booking stays
    /// verbatim.
    #[must_use]
    pub fn with_stream(mut self, leg: &str, index: usize, port: u16) -> Self {
        if let Plane::Rebooked { ports, .. } = &mut self.plane {
            let ports = ports.get_mut().expect("the media booking is never poisoned");
            ports.held.insert((leg.to_string(), index), port);
        }
        self
    }

    /// This booking with `leg`'s further socket `name` at `port`, an RTP
    /// port the lane holds already. A verbatim booking stays verbatim.
    #[must_use]
    pub fn with_socket(mut self, leg: &str, name: &str, port: u16) -> Self {
        if let Plane::Rebooked { ports, .. } = &mut self.plane {
            let ports = ports.get_mut().expect("the media booking is never poisoned");
            ports.sockets.insert((leg.to_string(), name.to_string()), port);
        }
        self
    }

    /// The RTP port of `leg`'s further socket `name`, where the lane holds
    /// one; a description naming another states the leg's own.
    pub fn socket_port(&self, leg: &str, name: &str) -> Option<u16> {
        let Plane::Rebooked { ports, .. } = &self.plane else { return None };
        let ports = ports.lock().expect("the media booking is never poisoned");
        ports.sockets.get(&(leg.to_string(), name.to_string())).copied()
    }

    /// This booking handing out no port it does not hold: an `m=` line of a
    /// `(leg, index)` the lane bound no port for keeps its stored port, and
    /// no port is ever one the lane does not hold.
    #[must_use]
    pub fn holding_only(mut self) -> Self {
        if let Plane::Rebooked { ports, .. } = &mut self.plane {
            ports.get_mut().expect("the media booking is never poisoned").closed = true;
        }
        self
    }

    /// This booking, `by` writing the profile and the keys of each leg's
    /// media into the descriptions it rewrites. A verbatim booking stays
    /// verbatim.
    #[must_use]
    pub fn described_by(self, by: Arc<dyn DescribesLegs>) -> Self {
        Self { describer: Some(by), ..self }
    }

    /// `sdp`, its address and ports written, as `leg` sends it in a
    /// `carrier`.
    pub(crate) fn described(&self, leg: &str, carrier: Carrier<'_>, sdp: String) -> String {
        match &self.describer {
            Some(by) if self.mode() == MediaMode::Rebooked => by.described(leg, carrier, sdp),
            _ => sdp,
        }
    }

    /// The booking of a lane without media: it answers no token, so every
    /// session description the lane sends is the stored one byte for byte, and
    /// its port book stays empty for the whole run.
    pub fn verbatim() -> Self {
        Booking { plane: Plane::Verbatim, describer: None }
    }

    /// Which plane this booking is, as the bundle states it.
    pub fn mode(&self) -> MediaMode {
        match self.plane {
            Plane::Verbatim => MediaMode::Verbatim,
            Plane::Rebooked { .. } => MediaMode::Rebooked,
        }
    }

    /// The address a rewritten `c=` line of `leg` carries: the leg's own
    /// where the lane stated one ([`with_leg`](Self::with_leg)), else the
    /// booking's; `None` leaves the line as stored.
    pub fn addr(&self, leg: &str) -> Option<&str> {
        match &self.plane {
            Plane::Verbatim => None,
            Plane::Rebooked { addr, by_leg, .. } => Some(by_leg.get(leg).unwrap_or(addr)),
        }
    }

    /// The RTP port the `index`-th active `m=` line of `leg` carries, reserving
    /// it on first ask; `None` leaves the line as stored and books nothing.
    /// `pairs` is the stream's `<port>/<count>` port-pair count (RFC 4566
    /// §5.14), which widens the reservation and never the port. Idempotent per
    /// `(leg, index)`: a re-rendered body stamps the same port. A port the
    /// book hands out is never one a leg holds already; a booking
    /// [`holding_only`](Self::holding_only) hands out none.
    pub fn port(&self, leg: &str, index: usize, pairs: u16) -> Option<u16> {
        let Plane::Rebooked { ports, .. } = &self.plane else { return None };
        let mut ports = ports.lock().expect("the media booking is never poisoned");
        if let Some(&held) = ports.held.get(&(leg.to_string(), index)) {
            return Some(held);
        }
        if ports.closed {
            return None;
        }
        while ports.held.values().any(|held| *held == ports.next) {
            ports.next = ports.next.saturating_add(2);
        }
        let port = ports.next;
        ports.next = ports.next.saturating_add(2u16.saturating_mul(pairs.max(1)));
        ports.held.insert((leg.to_string(), index), port);
        Some(port)
    }

    /// The port already held for the `index`-th active `m=` line of `leg`, if
    /// one is — the evidence a caller needs to assert on a booking it did not
    /// make itself.
    pub fn held(&self, leg: &str, index: usize) -> Option<u16> {
        let Plane::Rebooked { ports, .. } = &self.plane else { return None };
        ports
            .lock()
            .expect("the media booking is never poisoned")
            .held
            .get(&(leg.to_string(), index))
            .copied()
    }
}

impl std::fmt::Debug for Booking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let addr = match &self.plane {
            Plane::Verbatim => None,
            Plane::Rebooked { addr, .. } => Some(addr),
        };
        f.debug_struct("Booking")
            .field("mode", &self.mode())
            .field("addr", &addr)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_booking_is_idempotent_per_leg_and_stream_and_steps_by_a_port_pair() {
        let booking = Booking::new("127.0.0.1", 40000);
        assert_eq!(booking.mode(), MediaMode::Rebooked);
        assert_eq!(booking.addr("A"), Some("127.0.0.1"));
        assert_eq!(booking.held("A", 0), None, "nothing is held before it is asked for");
        let a0 = booking.port("A", 0, 1);
        assert_eq!(a0, Some(40000));
        assert_eq!(booking.port("A", 0, 1), a0, "re-rendering a leg stamps the port it holds");
        assert_eq!(booking.port("A", 1, 1), Some(40002), "a second stream takes its own pair");
        assert_eq!(booking.port("B", 0, 1), Some(40004), "another leg takes its own pair");
        assert_eq!(booking.held("A", 1), Some(40002));
    }

    /// A verbatim booking answers no token and holds nothing, however often it
    /// is asked.
    #[test]
    fn a_verbatim_booking_answers_neither_token_and_books_nothing() {
        let booking = Booking::verbatim();
        assert_eq!(booking.mode(), MediaMode::Verbatim);
        assert_eq!(booking.addr("A"), None);
        assert_eq!(booking.port("A", 0, 1), None);
        assert_eq!(booking.port("A", 0, 1), None, "asking again books nothing either");
        assert_eq!(booking.held("A", 0), None);
    }

    /// A `<port>/<count>` stream reserves `count` contiguous pairs, so the next
    /// stream starts past all of them (RFC 4566 §5.14).
    #[test]
    fn a_multi_pair_stream_reserves_every_pair_it_names() {
        let booking = Booking::new("127.0.0.1", 40000);
        assert_eq!(booking.port("A", 0, 2), Some(40000));
        assert_eq!(booking.port("A", 1, 1), Some(40004), "the /2 stream held 40000 and 40002");
    }

    /// A further socket of a leg has the port the lane bound for it, and a
    /// socket it bound none for has none.
    #[test]
    fn a_further_socket_of_a_leg_has_its_own_port() {
        let booking = Booking::new("127.0.0.1", 40000)
            .with_leg("A", "127.0.0.2", 40010)
            .with_socket("A", "moved", 40012);
        assert_eq!(booking.socket_port("A", "moved"), Some(40012));
        assert_eq!(booking.socket_port("A", "other"), None);
        assert_eq!(booking.socket_port("B", "moved"), None);
        assert_eq!(booking.port("A", 0, 1), Some(40010), "the leg's own stays");
        assert_eq!(
            Booking::verbatim().with_socket("A", "moved", 40012).socket_port("A", "moved"),
            None
        );
    }

    /// A booking holding only the ports the lane bound hands each stream the
    /// port held for it, and a stream it holds none for no port at all.
    #[test]
    fn a_booking_holding_only_hands_out_the_ports_held_and_no_other() {
        let booking = Booking::new("127.0.0.1", 40000)
            .with_leg("A", "127.0.0.2", 40010)
            .with_stream("A", 1, 40020)
            .holding_only();
        assert_eq!(booking.port("A", 0, 1), Some(40010));
        assert_eq!(booking.port("A", 1, 1), Some(40020));
        assert_eq!(booking.port("A", 2, 1), None, "a stream held no port keeps its stored one");
        assert_eq!(booking.port("B", 0, 1), None);
        assert_eq!(
            Booking::new("127.0.0.1", 40000).with_stream("A", 1, 40020).port("A", 0, 1),
            Some(40000)
        );
    }

    /// A leg the lane bound media for writes its own address and the port
    /// it holds into its first stream, and the book hands that port to no
    /// other stream; another leg takes the booking's address.
    #[test]
    fn a_leg_with_its_own_address_and_port_keeps_them_and_the_book_passes_over_the_port() {
        let booking = Booking::new("127.0.0.1", 40000).with_leg("A", "127.0.0.2", 40000);
        assert_eq!(booking.addr("A"), Some("127.0.0.2"));
        assert_eq!(booking.addr("B"), Some("127.0.0.1"));
        assert_eq!(booking.port("A", 0, 1), Some(40000));
        assert_eq!(booking.port("B", 0, 1), Some(40002), "40000 is held by leg A");
        assert_eq!(booking.port("A", 1, 1), Some(40004));
        assert_eq!(Booking::verbatim().with_leg("A", "127.0.0.2", 40000).addr("A"), None);
    }
}
