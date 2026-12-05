//! The RFC 3261 §17.2 repeat test: transaction keys plus byte identity.
//!
//! A datagram is a repeat iff it is byte-identical to any bytes its
//! transaction key noted fresh. This is the one live repeat
//! classification (the capture marks its own, ADR-0072 §4): the recording
//! decorator stamps every arrival with it at event
//! production ([`crate::contracts::WireStamp`]), and the harness absorption
//! seam (`scenario_harness::absorption`) absorbs/surfaces with the same
//! tables — so the audit's wire view and the TU view agree on every
//! byte-identical repeat. The seam also absorbs a §17.2.3 copy of a request
//! its transaction answered, whatever its bytes, which this test leaves fresh. What to DO with a repeat (absorb it, keep it, re-ACK) is
//! the caller's policy; this module only answers "have I seen exactly these
//! bytes on this transaction before, and under which token?".

use std::collections::HashMap;
use std::sync::Mutex;

use sip_message::{SipMessage, SipRequest, SipResponse};

/// Every distinct byte image per transaction key, each remembered under the
/// caller's token for its first sighting (the recording seq, an arrival
/// ordinal — any stable id).
#[derive(Default)]
pub struct RepeatTables {
    /// Server-transaction key: Call-ID, top-Via branch, request method.
    /// Call-ID is in the key because a deterministic harness can mint one
    /// branch across two calls, and those are not one transaction; a CANCEL or
    /// ACK sharing its INVITE's branch is its own key (§17.2.3 keys on method).
    requests: Table<(String, String, String)>,
    /// Final-response key: Call-ID, branch, CSeq number, CSeq method, status.
    /// Byte-different under one key is a forked 2xx carrying its own To-tag —
    /// a real signal, never a repeat.
    finals: Table<(String, String, u32, String, u16)>,
}

/// Per transaction key, each distinct image's first-sighting token and bytes,
/// in the order first seen.
type Table<K> = Mutex<HashMap<K, Vec<(u64, Vec<u8>)>>>;

impl RepeatTables {
    /// Whether `raw` repeats an image its key already holds: `Some(first)`
    /// names the token those bytes were first noted under; `None` adds `raw`
    /// under `token` to the key's images. A datagram that keys nothing (no
    /// RFC 3261 magic cookie in the branch) is never a repeat — graceful
    /// degradation to the raw wire behaviour, never a silent drop.
    pub fn note(&self, raw: &[u8], msg: &SipMessage, token: u64) -> Option<u64> {
        match msg {
            SipMessage::Request(r) => {
                let branch = keyable(request_branch(r))?;
                let key = (r.call_id().to_string(), branch, r.method().to_string());
                note(&self.requests, key, raw, token)
            }
            SipMessage::Response(r) if r.status() >= 200 => {
                let branch = keyable(response_branch(r))?;
                let key = (
                    r.call_id().to_string(),
                    branch,
                    r.cseq().seq(),
                    r.cseq().method().to_string(),
                    r.status(),
                );
                note(&self.finals, key, raw, token)
            }
            // Provisionals are NEVER deduped: a second 180 is "ring again", an
            // observable a flow is entitled to see.
            SipMessage::Response(_) => None,
        }
    }
}

/// Whether a repeat of this datagram is the TRANSACTION USER's to re-send, not
/// a transaction layer's to absorb — so it stays in both views:
/// - a 2xx to an INVITE: the client transaction terminated on the first one,
///   and §13.3.1.4 makes the retransmission end-to-end;
/// - an ACK: the ACK to a 2xx is a core-generated dialog message, one per 2xx
///   received. The hop-by-hop ACK of a non-2xx is the exception, and the
///   absorption seam routes it by its armed obligation before ever asking this.
pub fn repeat_belongs_to_tu(msg: &SipMessage) -> bool {
    match msg {
        SipMessage::Request(r) => r.method().as_str() == "ACK",
        SipMessage::Response(r) => {
            (200..300).contains(&r.status()) && r.cseq().method() == "INVITE"
        }
    }
}

/// The `branch` parameter of a request's topmost Via — the transaction key
/// (RFC 3261 §8.1.1.7).
fn request_branch(req: &SipRequest) -> Option<String> {
    req.top_via().branch().map(str::to_string)
}

/// The `branch` of a response's topmost Via — the transaction the response
/// answers (RFC 3261 §17.1.3).
fn response_branch(resp: &SipResponse) -> Option<String> {
    resp.top_via().branch().map(str::to_string)
}

/// The branch as a key: one carrying the magic cookie, in any case, folded
/// so a re-cased copy keys alike (RFC 3261 §7.3.1).
fn keyable(branch: Option<String>) -> Option<String> {
    branch.filter(|b| sip_message::header::has_magic_cookie(b)).map(|b| b.to_ascii_lowercase())
}

/// The first-sighting token of the image under `key` byte-identical to `raw`;
/// with none, `raw` joins the key's images under `token`, so its own repeats
/// are caught while the key's earlier images still are.
fn note<K: std::hash::Hash + Eq>(table: &Table<K>, key: K, raw: &[u8], token: u64) -> Option<u64> {
    let mut seen = table.lock().unwrap();
    let images = seen.entry(key).or_default();
    if let Some((first, _)) = images.iter().find(|(_, bytes)| bytes.as_slice() == raw) {
        return Some(*first);
    }
    images.push((token, raw.to_vec()));
    None
}

#[cfg(test)]
mod tests {
    use sip_message::SipParser;

    use super::*;

    /// A 200 to INVITE CSeq 1 under one branch, answered from the fork `tag`.
    fn forked_2xx(tag: &str) -> Vec<u8> {
        format!(
            "SIP/2.0 200 OK\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-fork\r\n\
             From: <sip:alice@127.0.0.1>;tag=at\r\n\
             To: <sip:bob@127.0.0.1>;tag={tag}\r\n\
             Call-ID: cid-1@127.0.0.1\r\n\
             CSeq: 1 INVITE\r\n\
             Content-Length: 0\r\n\r\n"
        )
        .into_bytes()
    }

    fn noted(tables: &RepeatTables, raw: &[u8], token: u64) -> Option<u64> {
        let msg = crate::rfc_audit::lenient_parser().parse(raw).unwrap();
        tables.note(raw, &msg, token)
    }

    /// A final key remembers every image noted under it (ADR-0072 §4): a
    /// fork's 2xx again after its siblings' repeats that fork's first
    /// sighting, however many forks answered in between.
    #[test]
    fn a_forked_2xx_retransmitted_after_its_sibling_is_a_repeat_of_its_fork() {
        let tables = RepeatTables::default();
        let (first, second, third) = (forked_2xx("b1"), forked_2xx("b2"), forked_2xx("b3"));
        let marks = [
            noted(&tables, &first, 0),
            noted(&tables, &second, 1),
            noted(&tables, &third, 2),
            noted(&tables, &first, 3),
            noted(&tables, &second, 4),
        ];
        assert_eq!(marks, [None, None, None, Some(0), Some(1)]);
    }
}
