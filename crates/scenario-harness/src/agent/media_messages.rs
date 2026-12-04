//! A run's SIP messages as their dialog's two ends saw them, whatever hops
//! carried them: every copy of one message (a proxy's forward, a
//! retransmission) folded into one, sent when its author first sent it and
//! known when its taker first received it, the bytes of its first copy
//! kept; a sender's later message of other bytes is another message.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use media_signalling::Message;
use rtp_rules::Instants;
use sip_message::sniff;
use sip_net_testkit::RecordedSipEntry;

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
/// the copy that reached no one who sent another. A copy whose sender sent
/// another copy of other bytes is a message of its own ([`another_send`]).
pub(super) fn messages(entries: &[RecordedSipEntry]) -> Vec<Message<'_>> {
    let mut latest: BTreeMap<Identity, usize> = BTreeMap::new();
    let mut groups: Vec<Vec<&RecordedSipEntry>> = Vec::new();
    for entry in entries {
        let id = identity(&entry.raw);
        let joined = latest.get(&id).and_then(|&at| groups.get_mut(at));
        match joined {
            Some(copies) if !another_send(copies, entry) => copies.push(entry),
            _ => {
                latest.insert(id, groups.len());
                groups.push(vec![entry]);
            }
        }
    }
    groups
        .iter()
        .filter_map(|copies| {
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

/// Whether `entry` is another message than the one `copies` carry: its
/// sender sent one of them with other bytes. A retransmission repeats its
/// bytes and a forward leaves another sender, so two provisionals of one
/// dialog alike but for a header (`P-Early-Media`) stay two messages.
fn another_send(copies: &[&RecordedSipEntry], entry: &RecordedSipEntry) -> bool {
    copies.iter().any(|copy| copy.from == entry.from && copy.raw != entry.raw)
}

#[cfg(test)]
mod tests;
