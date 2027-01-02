//! The probes of a line of a session description that the grammar (RFC 8866
//! §5) does not read: what it names goes all the same, and the leak check
//! sees it when it is left. Every value is invented.

use super::payload_probe_tests::{anonymised, verdict};
use super::refusal_probe_tests::{document, wire};
use crate::fake::address::Scope;
use crate::model::set_wire;
use crate::verify::leaks::unexplained;

const HEAD: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
                    m=audio 4000 RTP/AVP 96\r\n";

#[test]
fn a_line_outside_the_grammar_is_read_whole() {
    for line in [
        "A=ssrc:1 cname:alicia@deskbox",
        "a = ssrc:1 cname:alicia@deskbox",
        "a =ssrc:1 cname:alicia@deskbox",
        "a= ssrc:1 cname:alicia@deskbox",
        " a=ssrc:1 cname:alicia@deskbox",
        "\ta=ssrc:1 cname:alicia@deskbox",
        "ssrc:1 cname:alicia@deskbox",
    ] {
        let raw = document(&[], "c1@cidhost.callerdom.zz", &format!("{HEAD}{line}\r\n"));
        let (mut out, report) = anonymised(&raw);
        let text = wire(&out);
        assert!(!text.contains("alicia") && !text.contains("deskbox"), "{line} stays:\n{text}");
        assert_eq!(verdict(&raw, &out, &report).total(), 0, "{text}");
        let (scope, reading) = (Scope::default(), crate::testflow::reading());
        let at = text.len() - line.len() - 2;
        let left = format!("{}{line}\r\n", &text[..at]);
        set_wire(&mut out.legs[0].msgs[0], left.as_bytes());
        let seen = unexplained(&out, &scope, &report.fakes, &reading);
        assert!(!seen.is_empty(), "the leak check alone: {line}");
    }
}
