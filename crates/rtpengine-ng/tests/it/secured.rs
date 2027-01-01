//! What a side secured by SDES adds to a request and to a description, what
//! a reply describes, and that no key shows in a print or a reason.

use std::time::Duration;

use rtpengine_ng::bencode::{decode, Dict, Value};
use rtpengine_ng::reply::{outcome, Outcome, ReplyError};
use rtpengine_ng::secured::{described, of_nobody, of_party};
use rtpengine_ng::{
    CookieMint, CryptoLine, Described, Direction, Profile, Request, RetryTable, Side, Slot, Stream,
};

const PARAMS: &str = "inline:MTIzNDU2Nzg5QUJDREUwMTIzNDU2Nzg5QUJjZGVm";
const KEY: &str = "MTIzNDU2Nzg5QUJDREUwMTIzNDU2Nzg5QUJjZGVm";
const SUITE: &str = "AES_CM_128_HMAC_SHA1_80";

fn line(tag: u32) -> CryptoLine {
    CryptoLine { tag, suite: SUITE.to_owned(), params: PARAMS.to_owned().into() }
}

fn stream() -> Stream {
    Stream {
        rtp: "203.0.113.61:16000".parse().unwrap(),
        rtcp: Some("203.0.113.62:16005".parse().unwrap()),
        direction: Direction::SendOnly,
    }
}

fn s(text: &str) -> String {
    format!("{}:{text}", text.len())
}

fn read<T>(body: &str, read: impl Fn(&Dict<'_>) -> T) -> T {
    let Value::Dict(body) = decode(body.as_bytes()).unwrap() else { panic!("a dictionary") };
    read(&body)
}

fn reply(media: &str) -> Result<Described, ReplyError> {
    let sdp = format!("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n{media}");
    read(&format!("d3:sdp{}6:result2:oke", s(&sdp)), described)
}

#[test]
fn a_secured_party_is_described_by_its_rtcp_address_then_its_line_then_its_direction() {
    let of = |crypto: Option<CryptoLine>| {
        of_party(&stream(), Profile::Savp, crypto.as_ref()).to_string()
    };
    let head = "v=0\r\no=- 1 1 IN IP4 203.0.113.61\r\ns=-\r\nc=IN IP4 203.0.113.61\r\nt=0 0\r\n\
                m=audio 16000 RTP/SAVP 0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18\r\n\
                a=rtcp:16005 IN IP4 203.0.113.62\r\n";
    let keyed = format!("{head}a=crypto:3 {SUITE} {PARAMS}\r\na=sendonly\r\n");
    assert_eq!(of(Some(line(3))), keyed);
    assert_eq!(of(None), format!("{head}a=sendonly\r\n"));
    let nobody = of_nobody(Profile::Savp, Direction::Inactive).to_string();
    assert!(nobody.contains("\r\nm=audio 9 RTP/SAVP 0 3 "), "{nobody}");
    assert!(nobody.ends_with(" 126 127\r\na=inactive\r\n"), "{nobody}");
}

#[test]
fn an_offer_of_a_session_held_goes_from_either_side_to_the_other() {
    let offer = Request::offer_within("example-1", Side::Callee, "SDP", false);
    let offer = offer.secured(&["ONE", "TWO"], Profile::Avp);
    assert_eq!(
        String::from_utf8(offer.body()).unwrap(),
        "d4:DTLS3:off7:call-id9:example-17:command5:offer17:endpoint-learning3:off\
         5:flagsl13:port latching13:strict source7:recrypt13:SDES-only-ONE13:SDES-only-TWO\
         18:SDES-order:ONE;TWOe8:from-tag6:callee3:sdp3:SDP6:to-tag6:caller\
         18:transport protocol7:RTP/AVPe"
    );
}

#[test]
fn a_reply_describes_its_port_its_profile_and_its_lines_in_order() {
    let two = format!("a=crypto:2 {SUITE} {PARAMS}\r\na=crypto:1 {SUITE} {PARAMS}\r\n");
    let expected = Described {
        port: 41234,
        profile: Some(Profile::Savp),
        crypto: vec![line(2), line(1)],
        keyed_otherwise: false,
    };
    assert_eq!(reply(&format!("m=audio 41234 RTP/SAVP 0\r\n{two}")), Ok(expected.clone()));
    let plain = Described { profile: Some(Profile::Avp), crypto: Vec::new(), ..expected };
    assert_eq!(reply("m=audio 41234 RTP/AVP 0\r\n"), Ok(plain));
    for (what, media) in [
        ("no stream", ""),
        ("a stream refused", "m=audio 0 RTP/SAVP 0\r\n"),
        ("another medium", "m=video 41234 RTP/SAVP 96\r\n"),
        ("two streams", "m=audio 41234 RTP/SAVP 0\r\nm=audio 41236 RTP/AVP 0\r\n"),
    ] {
        assert_eq!(reply(media), Err(ReplyError::NoStream), "{what}");
    }
    for profile in ["RTP/SAVPF", "UDP/TLS/RTP/SAVP", "rtp/savp"] {
        let other = reply(&format!("m=audio 41234 {profile} 0\r\n")).unwrap();
        assert_eq!(other.profile, None, "{profile}");
    }
}

#[test]
fn a_key_stated_any_other_way_than_a_crypto_line_shows() {
    for keying in [
        "a=fingerprint:sha-256 AA:BB",
        "a=setup:actpass",
        "a=tls-id:1",
        "k=clear:1",
        "a=crypto:1",
        "a=crypto:x AES_CM_128_HMAC_SHA1_80 inline:AA",
        "a=crypto:1234567890 AES_CM_128_HMAC_SHA1_80 inline:AA",
    ] {
        let described = reply(&format!("m=audio 41234 RTP/SAVP 0\r\n{keying}\r\n")).unwrap();
        assert!(described.keyed_otherwise, "{keying}");
        assert!(described.crypto.is_empty(), "{keying}");
    }
}

#[test]
fn a_reason_is_cut_where_it_quotes_a_key() {
    let quoting = format!("Bad line: a=crypto:1 {SUITE} {PARAMS}");
    let told = format!("Bad line: a=crypto:1 {SUITE} ");
    let refused = format!("d12:error-reason{}6:result5:errore", s(&quoting));
    read(&refused, |body| assert_eq!(outcome(body), Ok(Outcome::Error(&told))));
    let limit = format!("d7:message{}6:result10:load limite", s(&quoting));
    read(&limit, |body| assert_eq!(outcome(body), Ok(Outcome::LoadLimit(&told))));
    let warned = format!("d6:result2:ok7:warning{}e", s(&quoting));
    read(&warned, |body| assert_eq!(outcome(body), Ok(Outcome::Ok { warning: Some(&told) })));
    let odd = format!("d6:result{}e", s(&quoting));
    read(&odd, |body| assert_eq!(outcome(body), Err(ReplyError::Result(told.clone()))));
}

#[test]
fn no_print_shows_a_key_read_written_or_held_for_a_retry() {
    let sdp = of_party(&stream(), Profile::Savp, Some(&line(1)));
    let request = Request::answer("example-1", Side::Callee, &sdp, false);
    let mut retries = RetryTable::new(1, Duration::from_secs(1));
    let slot = Slot::Far(Side::Callee);
    let mut mint = CookieMint::new("node-a", 1);
    retries.cookie("example-1", slot, &request.body(), Duration::ZERO, &mut mint);
    let body = request.body();
    let listed: Vec<String> = KEY.bytes().map(|byte| byte.to_string()).collect();
    let prints = [
        format!("{:?}", line(1)),
        format!("{request:?}"),
        format!("{retries:?}"),
        format!("{:?}", decode(&body).unwrap()),
    ];
    for print in prints {
        assert!(!print.contains(KEY) && !print.contains(&listed.join(", ")), "{print}");
    }
}
