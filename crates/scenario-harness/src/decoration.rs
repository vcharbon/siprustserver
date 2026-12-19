//! What a UA adds to every message it sends on a dialog: extension headers,
//! a spelling of the header block ([`HeadQuirks`]) and its responses' reason
//! phrase, all lawful, none read by any peer (RFC 3261 §7.3.1, §8.1.1,
//! §21 on the reason phrase, §25.1).
//! A dialog's initial INVITE is left as built: its own plan decorates it. Its
//! CANCEL, the other request with no To tag, carries the decoration
//! (RFC 3261 §9.1 names the fields it copies, not the only ones it may hold).

use crate::head_quirks::HeadQuirks;

/// The extension headers and the header-block spelling a UA's in-dialog
/// requests and its responses carry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decoration {
    /// Extension headers, each name `X-` prefixed.
    pub headers: Vec<(String, String)>,
    pub quirks: HeadQuirks,
    /// The reason phrase of every response, in place of the one built.
    pub reason: Option<String>,
}

impl Decoration {
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty() && self.quirks.is_empty() && self.reason.is_none()
    }

    /// The labels of the decoration for a draw log: each header's name, then
    /// the quirks.
    pub fn label(&self) -> String {
        let names: Vec<&str> = self.headers.iter().map(|(n, _)| n.as_str()).collect();
        let reason = if self.reason.is_some() { "|reason" } else { "" };
        format!("{}|{}{reason}", names.join(","), self.quirks.label())
    }

    /// `datagram` decorated: a response's reason phrase replaced, the headers
    /// after its last header line, then the block spelled under the quirks. A
    /// request with no To tag other than a CANCEL, and a datagram with no
    /// header block, is returned as it is.
    pub fn apply(&self, datagram: Vec<u8>) -> Vec<u8> {
        if self.is_empty() {
            return datagram;
        }
        let request = !sip_message::sniff::is_response(&datagram);
        let cancel = datagram.starts_with(b"CANCEL ");
        if request && !cancel && sip_message::sniff::to_tag(&datagram).is_empty() {
            return datagram;
        }
        let Some(end) = datagram.windows(4).position(|w| w == b"\r\n\r\n") else {
            return datagram;
        };
        let mut out = Vec::with_capacity(datagram.len() + 256);
        let head = datagram.get(..end).unwrap_or_default();
        match (&self.reason, request) {
            (Some(reason), false) => {
                let line = head.iter().position(|b| *b == b'\r').unwrap_or(head.len());
                let spaces = head.get(..line).unwrap_or_default().iter().enumerate();
                let code_end = spaces.filter(|(_, b)| **b == b' ').nth(1).map_or(line, |(i, _)| i);
                out.extend_from_slice(head.get(..code_end).unwrap_or_default());
                out.extend_from_slice(b" ");
                out.extend_from_slice(reason.as_bytes());
                out.extend_from_slice(head.get(line..).unwrap_or_default());
            }
            _ => out.extend_from_slice(head),
        }
        for (name, value) in &self.headers {
            out.extend_from_slice(format!("\r\n{name}: {value}").as_bytes());
        }
        out.extend_from_slice(datagram.get(end..).unwrap_or_default());
        self.quirks.apply(&out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::head_quirks::HeadQuirk;

    const BYE: &str = "BYE sip:bob@192.0.2.2 SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-2\r\n\
From: <sip:alice@192.0.2.1>;tag=a1\r\n\
To: <sip:bob@192.0.2.2>;tag=b1\r\n\
Call-ID: c1@192.0.2.1\r\n\
CSeq: 2 BYE\r\n\
Content-Length: 0\r\n\r\n";

    fn decoration() -> Decoration {
        Decoration {
            headers: vec![("X-Fuzz-Emoji".into(), "😀".into())],
            quirks: HeadQuirks::of(&[HeadQuirk::ColonSpace]),
            reason: Some("\tr\u{e9}ussi %41 \u{1f600}".into()),
        }
    }

    #[test]
    fn an_in_dialog_request_carries_the_headers_and_the_spelling() {
        let out = String::from_utf8(decoration().apply(BYE.as_bytes().to_vec())).expect("utf-8");
        assert!(out.contains("\r\nX-Fuzz-Emoji \t:  😀\r\n\r\n"), "{out}");
        assert!(out.contains("\r\nCSeq \t:  2 BYE"), "{out}");
    }

    #[test]
    fn a_request_with_no_to_tag_is_left_as_built() {
        let initial = BYE.replace(";tag=b1", "");
        assert_eq!(decoration().apply(initial.clone().into_bytes()), initial.into_bytes());
    }

    #[test]
    fn a_cancel_carries_them() {
        let cancel =
            BYE.replace(";tag=b1", "").replace("BYE", "CANCEL").replace("2 CANCEL", "1 CANCEL");
        let out = String::from_utf8(decoration().apply(cancel.into_bytes())).expect("utf-8");
        assert!(out.starts_with("CANCEL sip:bob@192.0.2.2 SIP/2.0\r\n"), "{out}");
        assert!(out.contains("X-Fuzz-Emoji"), "{out}");
    }

    #[test]
    fn a_response_carries_them() {
        let ok = BYE.replace("BYE sip:bob@192.0.2.2 SIP/2.0", "SIP/2.0 200 OK");
        let out = String::from_utf8(decoration().apply(ok.into_bytes())).expect("utf-8");
        assert!(out.starts_with("SIP/2.0 200 \tréussi %41 😀\r\n"), "{out:?}");
        assert!(out.contains("X-Fuzz-Emoji"), "{out}");
    }

    #[test]
    fn a_request_keeps_its_request_line() {
        let out = String::from_utf8(decoration().apply(BYE.as_bytes().to_vec())).expect("utf-8");
        assert!(out.starts_with("BYE sip:bob@192.0.2.2 SIP/2.0\r\n"), "{out}");
    }
}
