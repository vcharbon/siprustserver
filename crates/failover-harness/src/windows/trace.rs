//! Captures of a caller's dialog with a pair of nodes behind a proxy, for the
//! unit tests of the window predicates.

use std::time::Duration;

use sip_net_testkit::{CaptureIndex, RecordedSipEntry};

pub(super) const PROXY: &str = "127.0.0.1:5080";
/// The primary the incident kills.
pub(super) const DEAD: &str = "127.0.0.1:5091";
/// The backup that serves the call next.
pub(super) const COPY: &str = "127.0.0.1:5092";
/// The far party of the dialog.
pub(super) const PEER: &str = "127.0.0.1:5060";

/// The tag the nodes' side of the dialog carries.
const NODE_TAG: &str = "n1";
/// The far party's tag.
const PEER_TAG: &str = "p1";

/// A capture in the making, entry `i` captured at `seq` `i`, 1 ms after the
/// entry before it plus what [`pass`](Trace::pass) let go by.
#[derive(Default)]
pub(super) struct Trace {
    entries: Vec<RecordedSipEntry>,
    passed_ms: u64,
}

impl Trace {
    /// Let `time` go by before the next entry.
    pub(super) fn pass(&mut self, time: Duration) {
        self.passed_ms += time.as_millis() as u64;
    }

    /// `raw` on the hop `from` to `to`; its index.
    pub(super) fn hop(&mut self, from: &str, to: &str, raw: String) -> usize {
        let at = self.entries.len();
        self.entries.push(RecordedSipEntry {
            seq: at as u64,
            from: from.parse().unwrap(),
            to: to.parse().unwrap(),
            raw: raw.into_bytes(),
            sent_ms: at as u64 + self.passed_ms,
            received_ms: None,
            delivered: true,
            recv_note: None,
            reemit: None,
            from_lane: None,
            to_lane: None,
        });
        at
    }

    /// The request `node` writes to the peer: its hop to the proxy, then the
    /// proxy's, under the proxy's Via. The indices of both.
    pub(super) fn request(
        &mut self,
        node: &str,
        method: &str,
        cseq: u32,
        extra: &str,
    ) -> [usize; 2] {
        let [relay, own] = request_vias(node, method, cseq);
        let of = |vias: String| {
            format!(
                "{method} sip:peer@{PEER} SIP/2.0\r\n{vias}Max-Forwards: 70\r\n\
                 From: <sip:b@x>;tag={NODE_TAG}\r\nTo: <sip:a@x>;tag={PEER_TAG}\r\n\
                 Call-ID: c1\r\nCSeq: {cseq} {method}\r\n{extra}Content-Length: 0\r\n\r\n"
            )
        };
        let first = self.hop(node, PROXY, of(own.clone()));
        [first, self.hop(PROXY, PEER, of(relay + &own))]
    }

    /// The peer's final `status` to the [`request`](Self::request) `node`
    /// wrote: its hop to the proxy, then the proxy's.
    pub(super) fn peer_answers(&mut self, node: &str, method: &str, cseq: u32, status: u16) {
        let [relay, own] = request_vias(node, method, cseq);
        let of = |vias: String| {
            format!(
                "SIP/2.0 {status} Whatever\r\n{vias}\
                 From: <sip:b@x>;tag={NODE_TAG}\r\nTo: <sip:a@x>;tag={PEER_TAG}\r\n\
                 Call-ID: c1\r\nCSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
            )
        };
        self.hop(PEER, PROXY, of(relay + &own));
        self.hop(PROXY, node, of(own));
    }

    /// The peer's INVITE numbered 1, its To followed by `to_tag`, to the proxy.
    pub(super) fn peer_invites(&mut self, to_tag: &str) -> usize {
        self.peer_requests("INVITE", to_tag)
    }

    /// The peer's CANCEL of the INVITE [`peer_invites`](Self::peer_invites)
    /// sent with the same `to_tag`.
    pub(super) fn peer_cancels(&mut self, to_tag: &str) -> usize {
        self.peer_requests("CANCEL", to_tag)
    }

    fn peer_requests(&mut self, method: &str, to_tag: &str) -> usize {
        let raw = format!(
            "{method} sip:b@x SIP/2.0\r\nVia: SIP/2.0/UDP {PEER};branch=z9hG4bK-i1\r\n\
             Max-Forwards: 70\r\nFrom: <sip:a@x>;tag={PEER_TAG}\r\nTo: <sip:b@x>{to_tag}\r\n\
             Call-ID: c1\r\nCSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n"
        );
        self.hop(PEER, PROXY, raw)
    }

    /// The answer of `status` `node` writes to the peer's INVITE numbered 1,
    /// untagged when it is a 100: its hop to the proxy, then the proxy's. The
    /// indices of both.
    pub(super) fn answer(&mut self, node: &str, status: u16) -> [usize; 2] {
        [self.answer_to_proxy(node, status), self.answer_to_peer(status)]
    }

    /// The first hop of [`answer`](Self::answer).
    pub(super) fn answer_to_proxy(&mut self, node: &str, status: u16) -> usize {
        self.hop(node, PROXY, response(status))
    }

    /// The last hop of [`answer`](Self::answer).
    pub(super) fn answer_to_peer(&mut self, status: u16) -> usize {
        self.hop(PROXY, PEER, response(status))
    }

    pub(super) fn index(self) -> CaptureIndex {
        CaptureIndex::new(self.entries)
    }
}

/// The Via rows of the request of `method` numbered `cseq` `node` writes: the
/// proxy's on the last hop, then the node's own.
fn request_vias(node: &str, method: &str, cseq: u32) -> [String; 2] {
    let id = format!("{}-{method}-{cseq}", node.replace(':', "-"));
    [
        format!("Via: SIP/2.0/UDP {PROXY};branch=z9hG4bK-p-{id}\r\n"),
        format!("Via: SIP/2.0/UDP {node};branch=z9hG4bK-{id}\r\n"),
    ]
}

fn response(status: u16) -> String {
    let tag = if status == 100 { String::new() } else { format!(";tag={NODE_TAG}") };
    format!(
        "SIP/2.0 {status} Whatever\r\nVia: SIP/2.0/UDP {PEER};branch=z9hG4bK-i1\r\n\
         From: <sip:a@x>;tag={PEER_TAG}\r\nTo: <sip:b@x>{tag}\r\n\
         Call-ID: c1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    )
}
