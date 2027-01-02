//! The probes of the values a payload format or an attribute registers: each
//! line stays to the byte and `--verify` counts nothing, and a value beside
//! them that is registered by none goes. Every value is invented.

use super::payload_probe_tests::{anonymised, verdict};
use super::refusal_probe_tests::{document, wire};

/// What `line` of a description becomes, its document counted clean.
fn rewritten(line: &str) -> String {
    let head = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
                m=audio 4000 RTP/AVP 96\r\n";
    let raw = document(&[], "c1@cidhost.callerdom.zz", &format!("{head}{line}\r\n"));
    let (out, report) = anonymised(&raw);
    let counts = verdict(&raw, &out, &report);
    assert_eq!(counts.total(), 0, "{line}: {counts:?}");
    wire(&out).trim_end().lines().last().expect("a line").to_string()
}

#[test]
fn a_registered_value_stays() {
    for line in [
        "a=fmtp:96 complaw=al",
        "a=fmtp:96 DID_SDID={0x61,0x02};VPID_Code=133",
        "a=fmtp:96 ibr=13.2-512;ibw=swb;cf=SBA",
        "a=fmtp:96 maxbitrate=1920000;delivery=uep",
        "a=fmtp:96 bitrate=48000;telephone-events;cn",
        "a=fmtp:96 emphasis=50-15;channel-order=DV.LRLsRs",
        "a=content:main",
        "a=content:slides,alt",
        "a=ice-options:trickle ice2",
    ] {
        assert_eq!(rewritten(line), line);
    }
}

#[test]
fn a_value_no_one_registers_goes() {
    for (line, value) in [
        ("a=fmtp:96 mac=alicia", "alicia"),
        ("a=content:main alicia", "alicia"),
        ("a=ice-options:aliciapc", "aliciapc"),
    ] {
        let written = rewritten(line);
        assert!(!written.contains(value), "{written}");
        assert_eq!(written.len(), line.len());
    }
}
