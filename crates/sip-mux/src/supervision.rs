//! The OPTIONS an endpoint sends outside any call, as a trunk's peer supervises the other
//! end (RFC 3261 §11): what keeps a connection with no call on it open.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Weak;
use std::time::Duration;

use super::datagram::Datagram;
use super::{MuxCore, MuxSocket};

/// What the Call-ID of such a request begins with.
const CALL_ID: &str = "mux-supervision-";

impl MuxCore {
    /// From now on, the endpoint requested at `from` sends an OPTIONS to each of `to`, now
    /// and `every` so often. Its answers are for nobody, and no orphans.
    pub fn supervise(&self, from: SocketAddr, to: Vec<SocketAddr>, every: Duration) {
        let bound = self.local_addr(from).and_then(|at| self.endpoints.get(&at));
        if let Some(socket) = bound.filter(|_| !to.is_empty()) {
            tokio::spawn(sends(std::sync::Arc::downgrade(socket), to, every));
        }
    }
}

/// Sends them until the endpoint is gone. One that cannot leave is not repeated: the next
/// one follows.
async fn sends(socket: Weak<MuxSocket>, to: Vec<SocketAddr>, every: Duration) {
    static SENT: AtomicU64 = AtomicU64::new(0);
    loop {
        for dst in &to {
            let Some(socket) = socket.upgrade() else { return };
            let endpoint = socket.endpoint.as_ref();
            let nth = SENT.fetch_add(1, Ordering::Relaxed);
            let request = options(socket.addr, *dst, endpoint.transport().in_via(), nth);
            let _ = endpoint.send_to(request.as_bytes(), *dst).await;
        }
        tokio::time::sleep(every).await;
    }
}

fn options(from: SocketAddr, to: SocketAddr, transport: &str, nth: u64) -> String {
    format!(
        "OPTIONS sip:{to} SIP/2.0\r\n\
         Via: SIP/2.0/{transport} {from};branch=z9hG4bK{CALL_ID}{nth}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:{from}>;tag={nth}\r\n\
         To: <sip:{to}>\r\n\
         Call-ID: {CALL_ID}{nth}@{from}\r\n\
         CSeq: 1 OPTIONS\r\n\
         Accept: application/sdp\r\n\
         Content-Length: 0\r\n\r\n"
    )
}

/// Whether `d` answers one of them.
pub(crate) fn is_answer(d: &Datagram<'_>) -> bool {
    d.is_response() && d.id().call_id.is_some_and(|id| id.starts_with(CALL_ID))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sip_message::{CustomParser, SipParser};

    #[test]
    fn it_is_a_request_the_stack_reads_and_its_answer_is_known() {
        let (from, to) = ("192.0.2.1:6000", "192.0.2.9:5060");
        let sent = options(from.parse().unwrap(), to.parse().unwrap(), "TLS", 7);
        CustomParser::new().parse(sent.as_bytes()).expect("reads");
        let answer = sip_message::sniff::response_to(sent.as_bytes(), 200, "OK", "t").unwrap();
        assert!(is_answer(&Datagram::sniff(&answer)));
        assert!(!is_answer(&Datagram::sniff(sent.as_bytes())));
        let of_a_call = String::from_utf8(answer).unwrap().replace(CALL_ID, "call-");
        assert!(!is_answer(&Datagram::sniff(of_a_call.as_bytes())));
    }
}
