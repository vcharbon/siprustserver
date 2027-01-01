//! The probes of what a line of a session description keeps and what it
//! gives up by the place a value stands at: a format parameter no codec
//! registers, a source attribute, the host of a connection, a candidate or a
//! key URI, the text behind a key; and that a name of such a line is replaced
//! there and nowhere else. Every value is invented.

use super::payload_probe_tests::{anonymised, verdict};
use super::refusal_probe_tests::{document, wire};
use crate::fake::address::Scope;
use crate::model::{set_wire, Flows};
use crate::verify::leaks::unexplained;

const HEAD: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
                    m=audio 4000 RTP/AVP 96\r\n";

fn description(lines: &[&str]) -> Flows {
    document(&[], "c1@cidhost.callerdom.zz", &format!("{HEAD}{}\r\n", lines.join("\r\n")))
}

/// Each line, what of it must go, and its stretches that must stay.
const NAMING: &[(&str, &[&str], &[&str])] = &[
    ("a=fmtp:101 0-15;by=alicia", &["alicia"], &["a=fmtp:101 0-15;by="]),
    ("a=fmtp:101 from=dave fakeperson;x=1", &["dave", "fakeperson"], &[";x=1"]),
    ("a=fmtp:101 alicia", &["alicia"], &["a=fmtp:101 "]),
    ("a=fmtp:101 caller=+1-555-201-0123", &["555-201-0123"], &["caller=+1-"]),
    ("a=fmtp:101 caller=+1 555 201 0123", &["555 201 0123"], &["caller=+1 "]),
    ("a=fmtp:101 caller=%2B15552010123", &["5552010123"], &["caller=%2B1"]),
    ("a=fmtp:101 caller=4930123456789", &["123456789"], &["caller="]),
    ("a=fmtp:101 caller=5552010123", &["5552010123"], &["caller="]),
    ("a=fmtp:101 caller=x15552010123", &["15552010123"], &["caller="]),
    ("a=fmtp:101 from=sip%3Aalicia%40pc7.notreal-op.zz", &["alicia", "pc7", "notreal"], &["%40"]),
    ("a=ssrc:1 name:alicia@deskbox", &["alicia", "deskbox"], &["a=ssrc:1 name:"]),
    ("a=ssrc:1 information:alicia fakeperson", &["alicia", "fakeperson"], &["information:"]),
    (
        "k=uri:https://alicia:pw7@aliciapc/k?caller=15552010123",
        &["alicia", "pw7", "5552010123"],
        &["k=uri:https://", "/k?caller="],
    ),
    ("k=uri:https://pc7.notreal-op.zz/k", &["pc7", "notreal"], &["k=uri:https://", "/k"]),
    ("k=uri:tel:+15552010125", &["5552010125"], &["k=uri:tel:+1"]),
    (
        "a=fingerprint:sha-256 0A:1B alicia@pc7.notreal-op.zz 15552010127",
        &["alicia", "pc7", "notreal", "5552010127"],
        &["a=fingerprint:sha-256 0A:1B "],
    ),
    ("k=prompt alicia 15552010126", &["alicia", "5552010126"], &["k=prompt "]),
    ("a=ice-ufrag:mdUp alicia", &["alicia"], &["a=ice-ufrag:mdUp "]),
    ("c=IN IP4 aliciapc", &["aliciapc"], &["c=IN IP4 "]),
    ("o=- 1 1 IN IP4 aliciapc", &["aliciapc"], &["o=- 1 1 IN IP4 "]),
    (
        "a=candidate:1 1 UDP 2130706431 aliciapc 50000 typ relay raddr daveshost rport 9",
        &["aliciapc", "daveshost"],
        &["a=candidate:1 1 UDP 2130706431 ", " 50000 typ relay raddr ", " rport 9"],
    ),
    (
        "a=candidate:1 1 UDP 2130706431 pc7.notreal-op.zz 50000 typ host",
        &["pc7", "notreal"],
        &[" 50000 typ host"],
    ),
    ("a=rtcp:50000 IN IP4 aliciapc", &["aliciapc"], &["a=rtcp:50000 IN IP4 "]),
];

/// The name goes, the line stays, and `--verify` counts nothing; the leak
/// check alone, reading the line as it was captured, sees what it names.
#[test]
fn what_a_line_names_by_its_place_is_gone_and_seen_when_left() {
    for (line, gone, kept) in NAMING {
        let raw = description(&[line]);
        let (mut out, report) = anonymised(&raw);
        let text = wire(&out);
        let written = text.trim_end().lines().last().expect("the line").to_string();
        for id in *gone {
            assert!(!written.contains(id), "{id} survives: {written}");
        }
        for spelling in *kept {
            assert!(written.contains(spelling), "{spelling} lost: {written}");
        }
        assert_eq!(written.len(), line.len(), "{written}");
        let counts = verdict(&raw, &out, &report);
        assert_eq!(counts.total(), 0, "{written}: {counts:?}");
        let (scope, reading) = (Scope::default(), crate::testflow::reading());
        let seen = |flows: &Flows| unexplained(flows, &scope, &report.fakes, &reading);
        assert!(seen(&out).is_empty(), "{written}");
        let left = text.replace(&written, line);
        set_wire(&mut out.legs[0].msgs[0], left.as_bytes());
        assert!(!seen(&out).is_empty(), "the leak check alone: {line}");
    }
}

/// A word a media line names is a word of that line: where the same
/// characters stand for something else, they stay, in an address, a codec, a
/// candidate type, a header.
#[test]
fn a_name_of_a_media_line_is_replaced_there_alone() {
    let kept = [
        "c=IN IP6 2001:db8:a0::a0",
        "a=rtpmap:96 opus/48000/2",
        "a=fmtp:96 config=a0;minptime=10",
        "a=candidate:1 1 UDP 2130706431 192.0.2.7 50000 typ host",
        "a=sendrecv",
    ];
    let naming = [
        "a=msid:Kq7Zt a0",
        "a=ssrc:1 cname:root@host",
        "a=ssrc:2 cname:opus@main",
        "a=ssrc:3 label:replaces",
        "a=ssrc:4 label:sendrecv",
        "a=ssrc:5 cname:minptime",
        "a=ssrc:6 cname:Supported",
    ];
    let body = format!("{HEAD}{}\r\n{}\r\n", kept.join("\r\n"), naming.join("\r\n"));
    let supported = "Supported: replaces, timer";
    let raw = document(&[supported], "c1@cidhost.callerdom.zz", &body);
    let out = {
        let mut out = raw.clone();
        let scope = Scope::default().keep_addresses();
        let (plan, reading) = (crate::testflow::plan(), crate::testflow::reading());
        let seed = crate::fake::Seed::from_bytes([9; 32]);
        let report = super::anonymize_in(&mut out, &plan, &seed, &scope).expect("anonymises");
        let counts = crate::verify::verdict::judge(&raw, &out, &plan, &scope, &reading, &report);
        assert_eq!(counts.total(), 0, "{counts:?}: {}", wire(&out));
        out
    };
    let text = wire(&out);
    assert!(text.contains(&format!("\r\n{supported}\r\n")), "{text}");
    for line in kept {
        assert!(text.contains(&format!("\r\n{line}\r\n")), "{line} lost:\n{text}");
    }
    for line in naming {
        assert!(!text.contains(line), "{line} stays:\n{text}");
    }
}

/// A parameter a codec registers keeps every byte, letters and wide numbers
/// included, and is counted by no check.
#[test]
fn a_registered_format_parameter_keeps_every_byte() {
    let lines = [
        "a=fmtp:96 streamtype=5;profile-level-id=1;mode=AAC-hbr;config=1190;sizeLength=13",
        "a=fmtp:97 maxplaybackrate=48000;maxaveragebitrate=510000;sprop-stereo=1",
        "a=fmtp:98 profile-id=1;max-lsr=267386880;sprop-vps=QAEMAf//AWAAAAMAsA==,QgEB",
        "a=fmtp:99 max-mbps=245760;max-fs=8160;x-google-max-bitrate=28611144",
        "a=fmtp:100 br=5.9-24.4;bw=nb-swb;evs-mode-switch=0",
        "a=fmtp:102 CIF=1 QCIF=2 MaxBR=327680",
        "a=fmtp:103 sampling=YCbCr-4:2:2; width=1920; colorimetry=BT709",
        "a=fmtp:104 annexb=no",
        "a=fmtp:18 annexb",
        "a=fmtp:105 111/111/112/112/113/113",
        "a=fmtp:101 0-15,32-36,66,70",
        "a=fmtp:106 mode-set=0,2,4,7; octet-align=1;x-unknown=16000",
    ];
    let raw = description(&lines);
    let (out, report) = anonymised(&raw);
    let text = wire(&out);
    for line in lines {
        assert!(text.contains(&format!("\r\n{line}\r\n")), "{line} changed:\n{text}");
    }
    assert_eq!(verdict(&raw, &out, &report).total(), 0, "{text}");
}

/// The body of a sipfrag (RFC 3420) is read as the type the fragment states.
#[test]
fn the_body_of_a_fragment_is_read_as_its_type() {
    let inner = format!("{HEAD}a=ssrc:1 cname:alicia@deskbox\r\na=mid:audio\r\n");
    for (stated, kept) in [("application/sdp", true), ("text/plain", false)] {
        let fragment = format!(
            "SIP/2.0 200 OK\r\nContact: <sip:fixture@192.0.2.9>\r\nContent-Type: {stated}\r\n\r\n{inner}"
        );
        let mut raw = document(&[], "c1@cidhost.callerdom.zz", &fragment);
        let typed = wire(&raw).replacen(
            "Content-Type: application/sdp",
            "Content-Type: message/sipfrag",
            1,
        );
        set_wire(&mut raw.legs[0].msgs[0], typed.as_bytes());
        let (mut out, report) = anonymised(&raw);
        let text = wire(&out);
        assert!(!text.contains("alicia") && !text.contains("deskbox"), "{text}");
        assert_eq!(text.contains("\r\na=mid:audio\r\n"), kept, "{text}");
        assert_eq!(verdict(&raw, &out, &report).total(), 0, "{text}");
        let at = text.len() - inner.len();
        let left = format!("{}{inner}", &text[..at]);
        set_wire(&mut out.legs[0].msgs[0], left.as_bytes());
        assert!(verdict(&raw, &out, &report).leaks.total() > 0, "{stated}: {left}");
    }
}
