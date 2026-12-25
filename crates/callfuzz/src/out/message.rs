//! One datagram of a call as a `messages.jsonl` line: what the lane recorded
//! of it, and what its bytes say, read once here so `jq` reads fields.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use sip_message::payload::Payload;
use sip_message::sniff;

/// What the network did to a datagram, when it did anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fault {
    /// A copy the network added: the same bytes delivered twice.
    Dup,
    /// Delivered later than the network's transit.
    Late,
    /// Never delivered.
    Dropped,
}

/// One datagram as a lane recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// When it was sent, ms on the lane's clock.
    pub t_ms: u64,
    /// The leg it travels: the party on the far side of the system under
    /// test, as the lane names it.
    pub leg: String,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub fault: Option<Fault>,
    pub raw: Vec<u8>,
}

/// One header row: its name as sent (a compact form expanded), its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// A `messages.jsonl` line. `raw` is lossless ([`Payload`]: text in `raw`,
/// or a text head and a base64 body, or the whole datagram base64); `body`
/// is the body as text, lossy, for reading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub seed: Option<String>,
    pub call_id: String,
    pub t_ms: u64,
    pub leg: String,
    pub src: String,
    pub dst: String,
    pub fault: Option<Fault>,
    /// The same bytes went from `src` to `dst` earlier in the call: a
    /// retransmission, or a copy the network added or held back. The
    /// writer's to set ([`super::Output::write`]).
    #[serde(default)]
    pub repeat: bool,
    /// `request`,`response`, or `unparsed` for bytes with no start line.
    pub kind: String,
    pub method: Option<String>,
    pub status: Option<u16>,
    /// The CSeq as `<number> <method>`.
    pub cseq: Option<String>,
    pub headers: Vec<Header>,
    pub body: Option<String>,
    #[serde(flatten)]
    pub raw: Payload,
}

impl Message {
    /// The line of `d`, a datagram of the call `call_id` drawn from `seed`.
    pub fn of(seed: Option<&str>, call_id: &str, d: &Datagram) -> Self {
        let status = sniff::resp_status(&d.raw);
        let method = status.is_none().then(|| sniff::req_method(&d.raw)).flatten();
        let kind = match (status, &method) {
            (Some(_), _) => "response",
            (None, Some(_)) => "request",
            (None, None) => "unparsed",
        };
        let cseq = sniff::cseq_number(&d.raw)
            .map(|n| format!("{n} {}", sniff::cseq_method_token(&d.raw).unwrap_or_default()));
        Message {
            seed: seed.map(str::to_string),
            call_id: call_id.to_string(),
            t_ms: d.t_ms,
            leg: d.leg.clone(),
            src: d.src.to_string(),
            dst: d.dst.to_string(),
            fault: d.fault,
            repeat: false,
            kind: kind.to_string(),
            method,
            status,
            cseq,
            headers: sniff::header_rows(&d.raw)
                .into_iter()
                .map(|(name, value)| Header { name, value })
                .collect(),
            body: sniff::body(&d.raw)
                .filter(|b| !b.is_empty())
                .map(|b| String::from_utf8_lossy(b).into_owned()),
            raw: Payload::of_datagram(&d.raw),
        }
    }

    /// The exact bytes of the datagram.
    pub fn bytes(&self) -> Result<Vec<u8>, String> {
        self.raw.bytes()
    }

    /// The first row of `name`, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: &[u8] = b"INFO sip:bob@192.0.2.2 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nCall-ID: c1\r\nCSeq: 3 INFO\r\nContent-Type: text/plain\r\nl: 5\r\n\r\nhello";

    fn datagram(raw: &[u8]) -> Datagram {
        Datagram {
            t_ms: 7,
            leg: "bob".into(),
            src: "192.0.2.1:5060".parse().unwrap(),
            dst: "192.0.2.2:5070".parse().unwrap(),
            fault: Some(Fault::Late),
            raw: raw.to_vec(),
        }
    }

    /// A request's line states its method, CSeq, every row and its body, and
    /// carries its bytes back exactly through JSON.
    #[test]
    fn a_request_line_reads_its_fields_and_keeps_its_bytes() {
        let m = Message::of(Some("0x01"), "c1", &datagram(INFO));
        assert_eq!(
            (m.kind.as_str(), m.method.as_deref(), m.status),
            ("request", Some("INFO"), None)
        );
        assert_eq!(m.cseq.as_deref(), Some("3 INFO"));
        assert_eq!(m.header("content-length"), Some("5"));
        assert_eq!(m.body.as_deref(), Some("hello"));
        let line = serde_json::to_string(&m).unwrap();
        let back: Message = serde_json::from_str(&line).unwrap();
        assert_eq!(back.bytes().unwrap(), INFO);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            (v["fault"].as_str(), v["raw"].as_str()),
            (Some("late"), Some(std::str::from_utf8(INFO).unwrap()))
        );
    }

    /// A response states its status and no method; bytes that are no UTF-8
    /// travel base64 and come back exactly.
    #[test]
    fn a_response_and_a_binary_body_keep_their_bytes() {
        let mut raw = b"SIP/2.0 200 OK\r\nCSeq: 1 INVITE\r\n\r\n".to_vec();
        raw.extend_from_slice(&[0xff, 0x00, 0xfe]);
        let m = Message::of(None, "c1", &datagram(&raw));
        assert_eq!((m.kind.as_str(), m.method.as_deref(), m.status), ("response", None, Some(200)));
        let back: Message = serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(back.bytes().unwrap(), raw);
    }
}
