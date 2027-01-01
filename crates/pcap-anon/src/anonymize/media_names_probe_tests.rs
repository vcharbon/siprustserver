//! The probes of what the lines of the media stack name: a person or a
//! machine in an RTP canonical name (RFC 3550 §6.5.1, RFC 5576 §6.1), a
//! media stream (RFC 8830), a media id and the groups that cite it (RFC
//! 5888), a format parameter. Every value is invented. The identities go,
//! the same value to the same fake, the rest of the line keeps its spelling,
//! the datagram its length, and `--verify` counts nothing; a value put back
//! as captured is counted.

use super::refusal_probe_tests::{document, wire};
use super::Report;
use crate::anonymize::anonymize_in;
use crate::fake::address::Scope;
use crate::fake::Seed;
use crate::model::{set_wire, Flows};

/// The number of the probes' From header, in its dial form without the `+`.
const CALLER: &str = "2861113333";

/// One probe: its SDP lines, the identities that must go, and the spellings
/// that must stay.
struct Probe {
    lines: &'static [&'static str],
    gone: &'static [&'static str],
    kept: &'static [&'static str],
}

const PROBES: &[Probe] = &[
    Probe {
        lines: &["a=ssrc:314159 cname:alicia@pc7.notreal-op.zz"],
        gone: &["alicia", "pc7", "notreal-op"],
        kept: &["a=ssrc:314159 cname:"],
    },
    Probe {
        lines: &["a=ssrc:314159 cname:alicia@deskbox"],
        gone: &["alicia", "deskbox"],
        kept: &["a=ssrc:314159 cname:"],
    },
    Probe {
        lines: &["a=ssrc:314159 cname:Kq7/Zt+Xw3LmPo9v"],
        gone: &["Kq7", "Xw3LmPo9v"],
        kept: &["a=ssrc:314159 cname:"],
    },
    Probe {
        lines: &["a=ssrc:314159 cname:+15552010123@192.0.2.7"],
        gone: &["5552010123"],
        kept: &["a=ssrc:314159 cname:+1", "@192.0.2.7\r\n"],
    },
    Probe {
        lines: &["a=ssrc:314159 cname:5553@192.0.2.7"],
        gone: &["cname:5553@"],
        kept: &["@192.0.2.7\r\n"],
    },
    Probe {
        lines: &["a=ssrc:314159 cname:alicia@host.example.com"],
        gone: &["alicia"],
        kept: &["@host.example.com\r\n"],
    },
    Probe {
        lines: &[
            "a=msid-semantic: WMS alicias-desk",
            "a=msid:alicias-desk cam-15552010123",
            "a=ssrc:314159 msid:alicias-desk cam-15552010123",
            "a=ssrc:314159 mslabel:alicias-desk",
            "a=ssrc:314159 label:cam-15552010123",
        ],
        gone: &["alicias", "desk", "5552010123"],
        kept: &["a=msid-semantic: WMS ", "a=msid:", "a=ssrc:314159 msid:"],
    },
    Probe {
        lines: &["a=group:BUNDLE alicia@pc7.notreal-op.zz audio", "a=mid:alicia@pc7.notreal-op.zz"],
        gone: &["alicia", "pc7", "notreal-op"],
        kept: &["a=group:BUNDLE ", " audio\r\n", "a=mid:"],
    },
    Probe {
        lines: &["a=group:BUNDLE 15552010123 0", "a=mid:15552010123"],
        gone: &["5552010123"],
        kept: &["a=group:BUNDLE ", " 0\r\n", "a=mid:"],
    },
    Probe {
        lines: &["a=fmtp:101 0-15;caller=15552010123;at=pc7.notreal-op.zz;by=alicia@deskbox"],
        gone: &["5552010123", "pc7", "notreal-op", "alicia", "deskbox"],
        kept: &["a=fmtp:101 0-15;caller=", ";at=", ";by="],
    },
    Probe {
        lines: &["a=fmtp:101 0-15;caller=15552010123"],
        gone: &["5552010123"],
        kept: &["a=fmtp:101 0-15;caller="],
    },
    Probe {
        lines: &["a=fmtp:101 ref=+835552010123;to=sip:5553@pc7.notreal-op.zz"],
        gone: &["5552010123", "5553", "notreal-op"],
        kept: &["a=fmtp:101 ref=+", ";to=sip:"],
    },
];

/// The lines a description holds that name no one, and those whose keys the
/// tool leaves as captured.
const ORDINARY: &[&str] = &[
    "k=base64:bWFkZS11cC1rZXk=",
    "a=group:BUNDLE audio 0 sdparta_1",
    "a=mid:audio",
    "a=rtpmap:96 opus/48000/2",
    "a=fmtp:96 minptime=10;useinbandfec=1;maxaveragebitrate=510000",
    "a=fmtp:97 mode-set=0,2,4,7; octet-align=1",
    "a=fmtp:98 profile-level-id=420010;max-br=2000000;sprop-parameter-sets=Z0IA+2861113333,aM48gA==",
    "a=fmtp:99 streamtype=5; config=2861113333",
    "a=fmtp:101 0-15,66,70",
    "a=rtcp-fb:96 nack pli",
    "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:bWFkZS11cC1tYXN0ZXIta2V5LWFuZC1zYWx0|2^20|1:4",
    "a=ice-ufrag:mdUp",
    "a=ice-pwd:madeUpIcePasswordOf24Chr",
    "a=fingerprint:sha-256 0A:1B:2C:3D",
    "a=candidate:1 1 UDP 2130706431 192.0.2.7 50000 typ host",
    "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
];

/// A description holding `lines` behind its audio stream.
fn description(lines: &[&str]) -> Flows {
    let body = format!(
        "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
         m=audio 4000 RTP/AVP 96\r\n{}\r\n",
        lines.join("\r\n")
    );
    document(&[], "c1@cidhost.callerdom.zz", &body)
}

fn anonymised(raw: &Flows) -> (Flows, Report) {
    let mut out = raw.clone();
    let plan = crate::testflow::plan();
    let report = anonymize_in(&mut out, &plan, &Seed::from_bytes([9; 32]), &Scope::default())
        .expect("anonymises");
    (out, report)
}

/// What `--verify` counts in `out`, the run's `report` naming its fakes.
fn counted(raw: &Flows, out: &Flows, report: &Report) -> usize {
    let (plan, reading) = (crate::testflow::plan(), crate::testflow::reading());
    crate::verify::verdict::judge(raw, out, &plan, &Scope::default(), &reading, report).total()
}

/// The lines of the description of `text`, behind its `m=` line.
fn media_lines(text: &str) -> Vec<&str> {
    let (_, lines) = text.split_once("m=audio 4000 RTP/AVP 96\r\n").expect("the media line");
    lines.lines().collect()
}

#[test]
fn what_a_media_line_names_is_gone_and_the_line_stays() {
    for probe in PROBES {
        let raw = description(probe.lines);
        let (out, report) = anonymised(&raw);
        let text = wire(&out);
        let lines = media_lines(&text).join("\r\n") + "\r\n";
        for id in probe.gone {
            assert!(!lines.contains(id), "{id} survives:\n{lines}");
        }
        for spelling in probe.kept {
            assert!(lines.contains(spelling), "{spelling} lost:\n{lines}");
        }
        assert_eq!(wire(&raw).len(), text.len(), "the length:\n{lines}");
        assert_eq!(counted(&raw, &out, &report), 0, "verify counts a leak:\n{lines}");
    }
}

/// An offer and its answer still name one stream, one group member and one
/// caller: the same value takes the same fake on every line, and a number
/// the fake its user part takes.
#[test]
fn the_same_value_takes_the_same_fake_on_every_line() {
    let number = format!("a=fmtp:101 0-15;caller={CALLER}");
    let raw = description(&[
        "a=group:BUNDLE alicia@pc7.notreal-op.zz",
        "a=msid-semantic: WMS alicias-desk",
        "a=mid:alicia@pc7.notreal-op.zz",
        "a=msid:alicias-desk cam-1",
        "a=ssrc:314159 cname:alicia@pc7.notreal-op.zz",
        "a=ssrc:314159 msid:alicias-desk cam-1",
        &number,
    ]);
    let (out, _) = anonymised(&raw);
    let text = wire(&out);
    let lines = media_lines(&text);
    let behind = |at: usize, lead: &str| lines[at].strip_prefix(lead).expect(lead).to_string();
    let member = behind(0, "a=group:BUNDLE ");
    assert!(!member.contains("alicia"), "{text}");
    assert_eq!(behind(2, "a=mid:"), member, "{text}");
    assert_eq!(behind(4, "a=ssrc:314159 cname:"), member, "{text}");
    let stream = behind(3, "a=msid:");
    assert_eq!(behind(5, "a=ssrc:314159 msid:"), stream, "{text}");
    assert_eq!(behind(1, "a=msid-semantic: WMS "), stream.split(' ').next().unwrap(), "{text}");
    let caller = behind(6, "a=fmtp:101 0-15;caller=");
    assert_ne!(caller, CALLER);
    assert!(text.contains(&format!("From: <sip:+{caller}@")), "{text}");
}

#[test]
fn an_ordinary_media_line_keeps_every_byte() {
    let raw = description(ORDINARY);
    let (out, report) = anonymised(&raw);
    assert_eq!(media_lines(&wire(&out)), ORDINARY);
    assert_eq!(counted(&raw, &out, &report), 0, "{}", wire(&out));
}

/// A name as short as one octet of a fingerprint never rewrites a key where
/// its characters stand in one, and a key that holds it is no survivor.
#[test]
fn a_key_stays_as_captured_whatever_a_name_spells() {
    let keys = [
        "k=clear:a0",
        "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:bWFkZS11cC1tYXN0ZXIta2V5/a0+|2^20",
        "a=ice-ufrag:a0",
        "a=ice-pwd:madeUpIcePasswordOf24/a0",
        "a=fingerprint:sha-256 0A:1B:A0:3D",
    ];
    let raw = description(&[&["a=x-note:a0"][..], &keys[..]].concat());
    let (out, report) = anonymised(&raw);
    let text = wire(&out);
    let lines = media_lines(&text);
    assert_ne!(lines[0], "a=x-note:a0");
    assert_eq!(lines[1..], keys);
    assert_eq!(counted(&raw, &out, &report), 0, "{text}");
}

#[test]
fn verify_counts_a_media_line_left_as_captured() {
    for probe in PROBES {
        let raw = description(probe.lines);
        let (mut out, report) = anonymised(&raw);
        let mut text = wire(&out);
        let at = text.len() - probe.lines.iter().map(|l| l.len() + 2).sum::<usize>();
        text.replace_range(at.., &(probe.lines.join("\r\n") + "\r\n"));
        set_wire(&mut out.legs[0].msgs[0], text.as_bytes());
        assert!(counted(&raw, &out, &report) > 0, "{:?}", probe.lines);
    }
}
