//! What a leg over connections sends once. A reliable transport carries no copy of a
//! request (RFC 3261 §17.1.1.2, §17.1.2.2) nor of a non-2xx final to an INVITE (§17.2.1);
//! a final to another request is repeated on a copy of that request alone (§17.2.2), so it
//! goes once too. A 2xx to an INVITE (§13.3.1.4) and a reliable provisional (RFC 3262 §3)
//! belong to the transaction user and are repeated on every transport.

use sip_message::sniff;
use sip_retransmit::Schedule;

use super::{schedule_of, Repeats};

/// Whether whoever sends `raw` over a connection sends it once.
pub(super) fn goes_once(raw: &[u8]) -> bool {
    match sniff::resp_status(raw) {
        Some(status) if sniff::cseq_method_label(raw) == "INVITE" => status >= 300,
        Some(status) => status >= 200,
        None => sniff::req_method(raw).is_some_and(|method| method != "ACK"),
    }
}

impl Repeats {
    /// The legs `connected` are over connections.
    pub fn over_connections(self, connected: impl IntoIterator<Item = String>) -> Repeats {
        Repeats { connected: connected.into_iter().collect(), ..self }
    }

    /// Whether `leg` carries `raw` once: no copy of it is sent, and none is owed.
    pub(super) fn sent_once(&self, leg: &str, raw: &[u8]) -> bool {
        self.connected.contains(leg) && goes_once(raw)
    }

    /// What paces the copies a document states of `wire`, sent on `leg`:
    /// [`schedule_of`](super::schedule_of), or no copy where the leg carries it once.
    pub fn schedule_on(
        &self,
        leg: &str,
        wire: &[u8],
        measured: &[u64],
    ) -> Result<Schedule, String> {
        if self.sent_once(leg, wire) {
            return Ok(Schedule::once());
        }
        schedule_of(wire, measured)
    }
}
