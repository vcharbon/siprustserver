//! The owner's inbound packet dispatch: a datagram's parse — the one its
//! receive path made, else one made here with a parser panic contained to it
//! ([`sip_net::parse_guard`]) — a refused one answered or dropped
//! (`parse_refusal`), a response arriving off its transaction's home or from
//! another peer than its request went to dropped,
//! a message under a muted Call-ID dropped (`budget_gate`),
//! and the message handed to the server or the client side with the home it
//! arrived on, a request with the instant its datagram arrived there.

use std::sync::atomic::Ordering::Relaxed;

use sip_message::SipMessage;
use sip_net::{parse_datagram, ParserPanicked, UdpPacket};
use tokio::time::Instant;

use super::home::{HomeId, Homes};
use super::owner::Owner;

impl Owner {
    pub(super) async fn handle_packet(&mut self, homes: &Homes, packet: UdpPacket, home: HomeId) {
        let UdpPacket { raw, src, parsed, arrival_ms, .. } = packet;
        let arrived = arrived_at(homes, home, arrival_ms);
        // The receive buffer is handed to the parser, not lent: the message's
        // `raw`/`body` then share it and no packet byte is copied.
        let parsed = match parsed {
            Some(parsed) => *parsed,
            None => {
                let framing = sip_net::framing_of(self.is_reliable(home));
                parse_datagram(raw, |b| self.parser.parse_framed(b, framing))
            }
        };
        let parsed = match parsed {
            Ok(Ok(m)) => m,
            Ok(Err(error)) => {
                self.refuse_unparsed(homes, &error, (src, home)).await;
                return;
            }
            Err(ParserPanicked) => {
                self.metrics.parse_panics.fetch_add(1, Relaxed);
                return;
            }
        };
        self.count_in(&parsed, (homes, home));
        let is_no_answer =
            self.response_off_home(homes, &parsed, home) || self.is_answer_of_another_peer(&parsed);
        if is_no_answer || !self.admits_inbound(&parsed, home) {
            return;
        }

        match parsed {
            SipMessage::Request(req) => {
                self.handle_inbound_request(homes, req, (src, home), arrived).await
            }
            SipMessage::Response(resp) => {
                self.handle_inbound_response(homes, resp, (src, home)).await
            }
        }
    }
}

/// The instant a datagram stamped `arrival_ms` arrived on `home`: now less its
/// age on the clock that endpoint stamps arrivals on. Now, for one with no
/// stamp.
fn arrived_at(homes: &Homes, home: HomeId, arrival_ms: u64) -> Instant {
    let now = Instant::now();
    let served = homes.get(home);
    let age = served.map(|s| s.endpoint().arrival_age(arrival_ms)).unwrap_or_default();
    now.checked_sub(age).unwrap_or(now)
}
