//! A caller that writes on a connection of her own what no harness agent would:
//! her Via and Contact name an address where nothing listens.

use std::time::Duration;

use scenario_harness::callflow::OFFER_SDP;
use sip_message::sniff;
use sip_message::stream::{StreamItem, StreamSplitter};
use sip_net::stream::ByteStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Where she says she is, and nothing listens.
const NAMED: &str = "192.0.2.1:5060";

pub struct Caller(pub ByteStream);

/// A request of hers: its method, target, Call-ID, To and CSeq number, and what
/// makes its branch her own.
pub struct Sent<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub call: &'a str,
    pub to: &'a str,
    pub cseq: u32,
    pub branch: &'a str,
}

impl Sent<'_> {
    pub fn text(&self) -> String {
        let Sent { method, target, call, to, cseq, branch } = self;
        let (kind, body) = match *method {
            "INVITE" => ("Content-Type: application/sdp\r\n", OFFER_SDP),
            _ => ("", ""),
        };
        let contact = match *method {
            "BYE" | "ACK" | "CANCEL" => String::new(),
            _ => format!("Contact: <sip:alice@{NAMED};transport=tcp>\r\n"),
        };
        format!(
            "{method} {target} SIP/2.0\r\n\
             Via: SIP/2.0/TCP {NAMED};branch=z9hG4bK-{call}-{branch}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@192.0.2.1>;tag={call}\r\nTo: {to}\r\n\
             Call-ID: {call}@192.0.2.1\r\nCSeq: {cseq} {method}\r\n\
             {contact}{kind}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }
}

impl Caller {
    pub async fn send(&mut self, sent: Sent<'_>) {
        self.write(&sent.text()).await;
    }

    pub async fn write(&mut self, text: &str) {
        self.0.write_all(text.as_bytes()).await.expect("sent");
    }

    /// What came on her connection within 400 ms, the 100s left out.
    pub async fn heard(&mut self) -> Vec<String> {
        let mut splitter = StreamSplitter::new(65_536);
        let mut heard = Vec::new();
        let mut piece = [0u8; 4_096];
        let until = tokio::time::Instant::now() + Duration::from_millis(400);
        while let Ok(read) = tokio::time::timeout_at(until, self.0.read(&mut piece)).await {
            splitter.push(&piece[..read.expect("reads")]);
            while let Ok(Some(StreamItem::Message(m))) = splitter.next_item() {
                heard.push(String::from_utf8(m.to_vec()).expect("text"));
            }
        }
        heard.retain(|text| !text.starts_with("SIP/2.0 100 "));
        heard
    }

    /// Her one answer, which is `status` to `method`.
    pub async fn answered(&mut self, status: u16, method: &str) -> String {
        let mut heard = self.heard().await;
        assert_eq!(heard.len(), 1, "one answer to {method}: {heard:#?}");
        let answer = heard.remove(0);
        assert!(answer.starts_with(&format!("SIP/2.0 {status} ")), "{answer}");
        assert!(header(&answer, "CSeq").ends_with(method), "{answer}");
        answer
    }
}

pub fn header(text: &str, name: &str) -> String {
    sniff::header_value(text.as_bytes(), name).unwrap_or_else(|| panic!("no {name}: {text}"))
}

pub fn invite<'a>(call: &'a str, target: &'a str, branch: &'a str) -> Sent<'a> {
    Sent { method: "INVITE", target, call, to: "<sip:bob@192.0.2.10>", cseq: 1, branch }
}

/// The Contact `ok` states and its To: what her requests in the dialog name.
pub fn target_and_to(ok: &str) -> (String, String) {
    let contact = header(ok, "Contact");
    let target = contact.trim_start_matches('<').split('>').next().expect("a URI");
    (target.to_string(), header(ok, "To"))
}
