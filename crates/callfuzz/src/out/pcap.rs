//! A call's capture, rebuilt from its `messages.jsonl` lines through
//! `sip-pcap`'s pcapng writer: what crossed the wire, a dropped datagram left
//! out, a duplicated or late one commented.

use sip_pcap::pcapngout::{annotated_to_pcapng, Annotated};

use super::message::{Fault, Message};

/// The pcapng capture of `messages`, one call's; an error names the line
/// whose socket or bytes do not read back.
pub fn capture(messages: &[&Message]) -> Result<Vec<u8>, String> {
    let mut records = Vec::new();
    for (i, m) in messages.iter().enumerate() {
        let comment = match m.fault {
            Some(Fault::Dropped) => continue,
            Some(Fault::Dup) => Some("dup: a copy the network added".to_string()),
            Some(Fault::Late) => Some("late: delivered past the network's transit".to_string()),
            None => None,
        };
        let at = |what: &str, e: String| format!("message {i} ({what}): {e}");
        records.push(Annotated {
            ts_us: m.t_ms.saturating_mul(1000),
            src: m.src.parse().map_err(|e: std::net::AddrParseError| at("src", e.to_string()))?,
            dst: m.dst.parse().map_err(|e: std::net::AddrParseError| at("dst", e.to_string()))?,
            payload: m.bytes().map_err(|e| at("raw", e))?,
            comment,
        });
    }
    annotated_to_pcapng(records)
}
