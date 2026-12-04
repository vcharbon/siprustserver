//! A run's SIP messages as their dialog's two ends saw them, whatever hops
//! carried them: every copy of one message (a proxy's forward, a
//! retransmission) folded into one, sent when its author first sent it and
//! known when its taker first received it, the bytes of its first copy
//! kept; a sender's later message of other bytes is another message, and so
//! is a repeat of an earlier one after its author's later message in the
//! dialog.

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

/// A message's dialog from its author's end: its Call-ID, its author's tag
/// (a request's From tag, a response's To tag) and its peer's.
type Authored = (Option<String>, String, String);

fn authored(raw: &[u8]) -> Authored {
    let (from, to) = (sniff::from_tag(raw), sniff::to_tag(raw));
    match sniff::resp_status(raw) {
        Some(_) => (sniff::call_id(raw), to, from),
        None => (sniff::call_id(raw), from, to),
    }
}

/// The messages of `entries` in the order their first copies were sent.
/// A message's author sent the copy no other copy reached; its taker took
/// the copy that reached no one who sent another. A copy whose sender sent
/// another copy of other bytes is a message of its own ([`another_send`]),
/// and so is a copy its sender sent before, once its author's later message
/// in the dialog was sent: a retransmission repeats its author's latest
/// message alone.
pub(super) fn messages(entries: &[RecordedSipEntry]) -> Vec<Message<'_>> {
    let mut latest: BTreeMap<Identity, usize> = BTreeMap::new();
    let mut authors_latest: BTreeMap<Authored, usize> = BTreeMap::new();
    let mut groups: Vec<Vec<&RecordedSipEntry>> = Vec::new();
    for entry in entries {
        let id = identity(&entry.raw);
        let author = authored(&entry.raw);
        let at = latest.get(&id).copied();
        let superseded = at.is_some_and(|at| authors_latest.get(&author) != Some(&at));
        let joined = at.and_then(|at| groups.get_mut(at));
        match joined {
            Some(copies)
                if !another_send(copies, entry) && !(superseded && resends(copies, entry)) =>
            {
                copies.push(entry);
            }
            _ => {
                latest.insert(id, groups.len());
                authors_latest.insert(author, groups.len());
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

/// Whether `entry`'s sender sent one of `copies` already: `entry` repeats
/// it rather than forwarding it.
fn resends(copies: &[&RecordedSipEntry], entry: &RecordedSipEntry) -> bool {
    copies.iter().any(|copy| copy.from == entry.from)
}

#[cfg(test)]
mod tests;
