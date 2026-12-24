//! The responses an expect read as its own transaction's (RFC 3261 §17.1.3),
//! for 64·T1 after the read: a byte-identical copy that another
//! transaction's expect reads later, such as a 2xx retransmission while the
//! UAC holds back its ACK (§13.3.1.4), tells the UAC core nothing new. The
//! record is kept at the read, never at the arrival, so a copy set aside
//! unread is never taken for a repeat of itself.

use std::sync::Mutex;

use sip_message::SipResponse;
use tokio::time::Instant;

use crate::rfc_timers::SIXTY_FOUR_T1;

/// The responses read, each as its bytes and when it is let go.
#[derive(Default)]
pub(super) struct ReadResponses {
    read: Mutex<Vec<Read>>,
}

type Read = (Box<[u8]>, Instant);

fn release_expired(read: &mut Vec<Read>, now: Instant) {
    read.retain(|(_, until)| *until > now);
    read.shrink_to_fit();
}

impl ReadResponses {
    /// Note `r`, read as its transaction's response.
    pub(super) fn note(&self, r: &SipResponse) {
        let now = Instant::now();
        let mut read = self.read.lock().unwrap();
        release_expired(&mut read, now);
        read.push((r.image().as_ref().into(), now + SIXTY_FOUR_T1));
    }

    /// Let go of every response past its 64·T1.
    pub(super) fn release_expired(&self) {
        release_expired(&mut self.read.lock().unwrap(), Instant::now());
    }

    /// Whether `r` is byte-identical to a response read within 64·T1.
    pub(super) fn holds(&self, r: &SipResponse) -> bool {
        let now = Instant::now();
        let read = self.read.lock().unwrap();
        read.iter().any(|(bytes, until)| *until > now && **bytes == *r.image().as_ref())
    }
}

#[cfg(test)]
mod tests {
    use sip_message::parser::custom::CustomParser;
    use sip_message::{SipMessage, SipParser};

    use super::*;

    /// A response read is held for 64·T1; an endpoint that idles past it holds
    /// no byte of it.
    #[tokio::test(start_paused = true)]
    async fn an_idle_endpoint_lets_a_read_response_go_past_64_t1() {
        let ok = "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-i\r\n\
                  From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>;tag=b\r\nCall-ID: c1\r\n\
                  CSeq: 1 BYE\r\nContent-Length: 0\r\n\r\n";
        let msg = CustomParser::new().parse(ok.as_bytes()).expect("a test message");
        let SipMessage::Response(ok) = msg else { unreachable!() };
        let read = ReadResponses::default();
        read.note(&ok);
        tokio::time::advance(SIXTY_FOUR_T1 - std::time::Duration::from_millis(1)).await;
        read.release_expired();
        assert!(read.holds(&ok), "a repeat within 64·T1 is recognised");
        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        read.release_expired();
        assert_eq!(read.read.lock().unwrap().capacity(), 0);
    }
}
