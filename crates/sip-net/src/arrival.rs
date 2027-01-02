//! One datagram on the receive path, before it is queued: its bytes, and the
//! parse a pre-ingress hook made of them. The parse is made at most once and
//! travels with the queued [`UdpPacket`], so the consumer takes it instead of
//! parsing the datagram again.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::parser::Framing;
use sip_message::{Bytes, SipParser, Transport};
use tokio::time::Instant;

use crate::parse_guard::{parse_datagram, ParseOutcome};
use crate::stream::PeerIdentity;
use crate::types::UdpPacket;

/// A received datagram and, once a hook asked for it, its parse. The parse
/// is boxed: a message is a few kilobytes, and the packet that carries it
/// through the queue stays a few words.
#[derive(Debug)]
pub struct Arrival {
    raw: Bytes,
    parsed: Option<Box<ParseOutcome>>,
    connection: Option<Carrier>,
}

/// The connection a message was read from.
#[derive(Debug)]
struct Carrier {
    transport: Transport,
    peer: Option<Arc<PeerIdentity>>,
}

impl Arrival {
    /// The datagram `raw`, not parsed yet.
    pub fn new(raw: Bytes) -> Self {
        Self { raw, parsed: None, connection: None }
    }

    /// The message `raw` read from a connection over `transport` to `peer`, `None`
    /// where nobody is authenticated, not parsed yet.
    pub fn on_connection(
        raw: Bytes,
        transport: Transport,
        peer: Option<Arc<PeerIdentity>>,
    ) -> Self {
        Self { connection: Some(Carrier { transport, peer }), ..Self::new(raw) }
    }

    /// Whether it came on a connection: its sender sends no copy, and it waits
    /// where it is instead of being lost at a full queue.
    pub fn came_once(&self) -> bool {
        self.connection.is_some()
    }

    /// The authenticated peer that sent it, if any.
    pub fn peer(&self) -> Option<&Arc<PeerIdentity>> {
        self.connection.as_ref()?.peer.as_ref()
    }

    pub fn transport(&self) -> Transport {
        self.connection.as_ref().map_or(Transport::Udp, |carrier| carrier.transport)
    }

    /// The datagram's bytes.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// The datagram's parse: made by `parser` on the first call, with a
    /// parser panic contained to it, and returned unchanged by every later
    /// call. A process's hook and its consumer hold one configured parser, so
    /// the reading is the same whichever stage made it. The message shares the
    /// datagram's buffer.
    pub fn parse(&mut self, parser: &dyn SipParser) -> &ParseOutcome {
        let (raw, framing) = (&self.raw, framing_of(self.came_once()));
        self.parsed.get_or_insert_with(|| {
            Box::new(parse_datagram(raw.clone(), |b| parser.parse_framed(b, framing)))
        })
    }

    /// The parse a hook made, if one did.
    pub fn parsed(&self) -> Option<&ParseOutcome> {
        self.parsed.as_deref()
    }

    /// The queued packet: the datagram from `src`, arrived at `arrived`, with
    /// its parse when one was made.
    pub fn into_packet(self, src: SocketAddr, arrived: Instant) -> UdpPacket {
        let peer = self.connection.and_then(|carrier| carrier.peer);
        UdpPacket { parsed: self.parsed, peer, ..UdpPacket::unparsed(self.raw, src, Some(arrived)) }
    }
}

/// How a message is delimited, `on_connection` or by its datagram.
pub fn framing_of(on_connection: bool) -> Framing {
    if on_connection {
        Framing::Stream
    } else {
        Framing::Datagram
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sip_message::{CustomParser, SipMessage, SipParseError};

    use super::*;

    const OPTIONS: &[u8] = b"OPTIONS sip:bob@192.0.2.20 SIP/2.0\r\n\
        Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-arrival\r\n\
        Max-Forwards: 70\r\n\
        From: <sip:alice@example.com>;tag=a1\r\n\
        To: <sip:bob@example.com>\r\n\
        Call-ID: arrival@192.0.2.10\r\n\
        CSeq: 1 OPTIONS\r\n\
        Content-Length: 0\r\n\r\n";

    #[derive(Default)]
    struct Counting(AtomicUsize);

    impl SipParser for Counting {
        fn name(&self) -> &str {
            "counting"
        }

        fn parse(&self, raw: &[u8]) -> Result<SipMessage, SipParseError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            CustomParser::new().parse(raw)
        }
    }

    fn src() -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 10], 5060))
    }

    #[test]
    fn a_datagram_is_parsed_once_and_its_parse_travels_with_the_packet() {
        let parser = Counting::default();
        let mut arrival = Arrival::new(Bytes::from_static(OPTIONS));
        assert!(arrival.parsed().is_none());
        assert!(matches!(arrival.parse(&parser), Ok(Ok(SipMessage::Request(_)))));
        assert!(matches!(arrival.parse(&parser), Ok(Ok(SipMessage::Request(_)))));
        assert_eq!(parser.0.load(Ordering::Relaxed), 1, "one parse per datagram");
        let now = Instant::now();
        let packet = arrival.into_packet(src(), now);
        assert_eq!(packet.arrived, Some(now));
        assert_eq!(&packet.raw[..], OPTIONS);
        assert!(matches!(packet.parsed.as_deref(), Some(Ok(Ok(SipMessage::Request(_))))));
    }

    #[test]
    fn a_message_of_a_connection_states_its_length() {
        let unstated = std::str::from_utf8(OPTIONS).unwrap().replace("Content-Length: 0\r\n", "");
        assert_ne!(unstated.as_bytes(), OPTIONS);
        let raw = Bytes::from(unstated);
        let parser = CustomParser::new();
        assert!(matches!(Arrival::new(raw.clone()).parse(&parser), Ok(Ok(_))));
        assert!(matches!(
            Arrival::on_connection(raw, Transport::Tcp, None).parse(&parser),
            Ok(Err(_))
        ));
    }

    #[test]
    fn a_datagram_no_hook_parsed_is_queued_unparsed() {
        let packet = Arrival::new(Bytes::from_static(OPTIONS)).into_packet(src(), Instant::now());
        assert_eq!(packet.parsed, None);
    }
}
