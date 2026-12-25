//! Reading out what waits on an agent's socket once its body is done with it.

use sip_message::{Method, SipMessage, SipRequest};

use super::ua::Agent;
use crate::dialogs::Sender;

impl Agent {
    /// **Best-effort socket drain** — read (and discard) every datagram *currently
    /// queued* at this UA without waiting, asserting nothing about them. Each read
    /// goes through the recording layer, so a message the scenario delivered but
    /// never explicitly `receive`d (a relayed final response the test didn't await,
    /// a retransmit toward a deliberately-silent peer) is recorded as **received**
    /// rather than surfacing as "lost in transit" / a `queueLeak` at bind close.
    ///
    /// This models a real always-on UA: its kernel keeps reading the socket even
    /// after the application is done driving the call. Pair it with a clock pump
    /// (e.g. `FailoverHarness::linger_peers`) so in-flight datagrams first land in
    /// the queue, then drain. Returns the number of datagrams drained. Each
    /// meets this UA's dialog table, which records its verdict; the §17.2
    /// view does not see it, so a later retransmission still surfaces. A
    /// request no copy will follow is counted and kept for the body's next receive.
    pub async fn drain(&self) -> usize {
        let mut n = 0;
        while let Some(pkt) = self.ep.try_recv() {
            n += 1;
            let read = self.parse(&pkt.raw);
            if let Ok(SipMessage::Request(req)) = &read {
                if self.comes_once(req) {
                    if let Some(msg) = self.surface(&pkt, SipMessage::Request(req.clone())).await {
                        self.holdback.lock().unwrap().push_back(Ok(msg));
                    }
                    continue;
                }
            }
            if let Ok(msg) = read {
                self.sight(&msg, Sender::of(&pkt));
            }
        }
        n
    }

    /// Whether no copy of `req` will follow should this UA discard it: over
    /// connections nothing is sent twice hop by hop (RFC 3261 §17.1).
    fn comes_once(&self, req: &SipRequest) -> bool {
        self.ep.stream_counters().is_some() && *req.method() != Method::Ack
    }
}
