//! A run's SIP messages as their dialog's two ends saw them, whatever hops
//! carried them: every copy of one message (a proxy's forward, a
//! retransmission) folded into one, sent when its author first sent it and
//! known when its taker first received it.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use rtp_rules::Instants;
use sip_message::sniff;
use sip_net_testkit::RecordedSipEntry;

/// One message: the bytes of its first copy, and its instants end to end.
#[derive(Debug, Clone, Copy)]
pub(super) struct Message<'a> {
    pub raw: &'a [u8],
    pub at: Instants,
}

/// What every copy of one message shares: its Call-ID, CSeq, start line,
/// tags, RSeq and body.
type Identity = (Option<String>, String, String, String, String, Option<u64>, Vec<u8>);

fn identity(raw: &[u8]) -> Identity {
    (
        sniff::call_id(raw),
        sniff::cseq_value(raw),
        sniff::resp_status(raw)
            .map_or_else(|| sniff::req_method(raw).unwrap_or_default(), |s| s.to_string()),
        sniff::from_tag(raw),
        sniff::to_tag(raw),
        sniff::rseq_of(raw),
        sniff::body(raw).unwrap_or_default().to_vec(),
    )
}

/// The messages of `entries` in the order their first copies were sent.
/// A message's author sent the copy no other copy reached; its taker took
/// the copy that reached no one who sent another.
pub(super) fn messages(entries: &[RecordedSipEntry]) -> Vec<Message<'_>> {
    let mut groups: BTreeMap<Identity, Vec<&RecordedSipEntry>> = BTreeMap::new();
    let mut order: Vec<Identity> = Vec::new();
    for entry in entries {
        let id = identity(&entry.raw);
        let copies = groups.entry(id.clone()).or_default();
        if copies.is_empty() {
            order.push(id);
        }
        copies.push(entry);
    }
    order
        .iter()
        .filter_map(|id| {
            let copies = groups.get(id)?;
            let first = copies.first()?;
            let senders: Vec<SocketAddr> = copies.iter().map(|c| c.from).collect();
            let takers: Vec<SocketAddr> = copies.iter().map(|c| c.to).collect();
            let sent_ms = copies
                .iter()
                .filter(|c| !takers.contains(&c.from))
                .map(|c| c.sent_ms)
                .min()
                .unwrap_or(first.sent_ms);
            let delivered_ms = copies
                .iter()
                .filter(|c| !senders.contains(&c.to))
                .filter_map(|c| c.received_ms)
                .min();
            Some(Message { raw: &first.raw, at: Instants { sent_ms, delivered_ms } })
        })
        .collect()
}
