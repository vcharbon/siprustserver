//! The transaction a cut waiver names, by the request that opened it, and
//! the instant its first final response reached the system under test: the
//! waiver's bound, derived from the run's wire rather than written by the
//! test.

use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;

use sip_message::{sniff, SipRequest};
use sip_net_testkit::RecordedSipEntry;

use crate::held::HeldBytes;

/// A transaction the system under test sent, named by the Call-ID and the
/// CSeq of its request (RFC 3261 §8.1.1.4, §8.1.1.5), as the party that
/// received it read them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    call_id: String,
    cseq: u32,
    method: String,
}

impl Transaction {
    /// The transaction `request` opened.
    pub fn of(request: &SipRequest) -> Self {
        Transaction {
            call_id: request.call_id().to_string(),
            cseq: request.cseq().seq(),
            method: request.method().to_string(),
        }
    }

    /// The transaction whose request carries `call_id` and `CSeq: <cseq>
    /// <method>`.
    #[cfg(test)]
    pub(crate) fn new(call_id: &str, cseq: u32, method: &str) -> Self {
        Transaction { call_id: call_id.to_string(), cseq, method: method.to_string() }
    }

    /// Whether `raw` is a final response of this transaction.
    fn answers(&self, raw: &[u8]) -> bool {
        sniff::resp_status(raw).is_some_and(|status| status >= 200)
            && sniff::call_id(raw).as_deref() == Some(self.call_id.as_str())
            && sniff::cseq_number(raw) == Some(self.cseq)
            && sniff::cseq_method_token(raw).as_deref() == Some(self.method.as_str())
    }

    /// The trace's instant, in milliseconds, the first final response of
    /// this transaction among `entries` reached one of the addresses `sut`
    /// receives at; `None` while none has.
    pub(crate) fn answered_ms(
        &self,
        entries: &[RecordedSipEntry],
        sut: &HashSet<SocketAddr>,
    ) -> Option<u64> {
        let to_sut = entries.iter().filter(|e| sut.contains(&e.to));
        to_sut.filter(|e| self.answers(&e.raw)).filter_map(|e| e.received_ms).min()
    }
}

impl HeldBytes for Transaction {
    fn held_bytes(&self) -> usize {
        let Transaction { call_id, cseq: _, method } = self;
        call_id.held_bytes() + method.held_bytes()
    }
}

impl fmt::Display for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the {} of Call-ID {} CSeq {}", self.method, self.call_id, self.cseq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUT: &str = "192.0.2.1:5060";
    const CALLEE: &str = "192.0.2.20:5070";
    const CALLER: &str = "192.0.2.10:5060";

    /// A response `status` of the INVITE `cseq` on the Call-ID `call_id`,
    /// sent by the callee to `to` at `sent_ms`, received 10 ms later.
    fn response(
        status: u16,
        (call_id, cseq): (&str, u32),
        to: &str,
        sent_ms: u64,
    ) -> RecordedSipEntry {
        let raw = format!(
            "SIP/2.0 {status} Reason\r\nVia: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n\
             From: <sip:a@example.com>;tag=b2bua\r\nTo: <sip:b@example.com>;tag=callee\r\n\
             Call-ID: {call_id}\r\nCSeq: {cseq} INVITE\r\nContent-Length: 0\r\n\r\n"
        );
        RecordedSipEntry {
            from: CALLEE.parse().unwrap(),
            to: to.parse().unwrap(),
            raw: raw.into_bytes(),
            sent_ms,
            received_ms: Some(sent_ms + 10),
            delivered: true,
            recv_note: None,
            reemit: None,
            from_lane: None,
            to_lane: None,
            seq: sent_ms,
        }
    }

    /// The bound is the first final response of the named transaction that
    /// reached the system under test: neither a provisional, nor another
    /// CSeq, nor another Call-ID, nor a copy toward another party, nor the
    /// final's retransmission.
    #[test]
    fn the_first_final_response_of_the_transaction_reaching_the_sut_answers_it() {
        let named = ("b-leg", 2);
        let entries = [
            response(180, named, SUT, 100),
            response(200, ("b-leg", 1), SUT, 150),
            response(200, ("a-leg", 2), SUT, 160),
            response(200, named, CALLER, 170),
            response(486, named, SUT, 300),
            response(486, named, SUT, 800),
        ];
        let sut = HashSet::from([SUT.parse().unwrap()]);
        let transaction = Transaction::new("b-leg", 2, "INVITE");
        assert_eq!(transaction.answered_ms(&entries, &sut), Some(310));
        assert_eq!(transaction.answered_ms(&entries[..4], &sut), None, "no final reached it");
        assert_eq!(Transaction::new("b-leg", 2, "UPDATE").answered_ms(&entries, &sut), None);
    }
}
