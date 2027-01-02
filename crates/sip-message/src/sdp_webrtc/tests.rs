//! A WebRTC endpoint's offer and answer read, each refusal by the line that
//! causes it, and the relay's descriptions written out in full.

use super::*;

const OFFER: &str = include_str!("../../tests/fixtures/sdp-webrtc-offer.sdp");
const PWD: &str = "fictitiousPassword4tests";
const DIGEST: &str = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:\
                      00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";

fn read(sdp: &str) -> Result<WebrtcStream, Refused> {
    read_offer(sdp.replace('\n', "\r\n").as_bytes())
}

/// [`OFFER`], its first `from` replaced by `to`.
fn with(from: &str, to: &str) -> String {
    assert!(OFFER.contains(from), "{from}");
    OFFER.replacen(from, to, 1)
}

/// [`OFFER`] with `line` after the attribute `a=mid:0`.
fn adding(line: &str) -> String {
    with("a=mid:0\n", &format!("a=mid:0\n{line}\n"))
}

#[test]
fn an_offer_is_read_whole_and_its_unspecified_address_is_no_hold() {
    let stream = read(OFFER).expect("an offer");
    assert_eq!((stream.ice.ufrag(), stream.ice.pwd()), ("fIcT", PWD));
    assert_eq!(stream.options, ["trickle"]);
    assert!(!stream.lite && stream.bundled);
    assert_eq!(stream.fingerprint.to_string(), format!("sha-256 {DIGEST}"));
    assert_eq!((stream.setup, stream.role()), (Setup::ActPass, DtlsRole::Client));
    assert_eq!((stream.mid.as_deref(), stream.tls_id.as_deref()), (Some("0"), None));
    assert_eq!(stream.direction, SdpDirection::SendRecv);
    let numbers: Vec<u8> = stream.formats.iter().map(|format| format.number).collect();
    assert_eq!(numbers, [111, 63, 9, 0, 8, 13, 110, 126]);
    assert_eq!(stream.formats[0].parameters.as_deref(), Some("minptime=10;useinbandfec=1"));
    assert_eq!(stream.formats[2].encoding.as_deref(), Some("G722/8000"));
}

#[test]
fn a_law_and_the_events_at_8000_hz_are_kept_under_the_offerers_numbers() {
    let stream = read(OFFER).unwrap();
    assert_eq!(stream.laws(), [Law::Pcmu, Law::Pcma]);
    assert_eq!(stream.g711(Law::Pcma), Some(vec![Law::Pcma.format(), Format::events(126)]));

    let renumbered = OFFER
        .replace("111 63 9 0 8 13 110 126", "111 110 126 97")
        .replace("a=rtpmap:0 PCMU/8000", "a=rtpmap:97 pcmu/8000/1")
        .replace("a=rtpmap:8 PCMA/8000\n", "a=fmtp:126 0-15\n");
    let stream = read(&renumbered).unwrap();
    assert_eq!(stream.laws(), [Law::Pcmu]);
    assert_eq!(stream.g711(Law::Pcma), None);
    let kept = stream.g711(Law::Pcmu).unwrap();
    let kept: Vec<_> = kept.iter().map(|f| (f.number, f.parameters.as_deref())).collect();
    assert_eq!(kept, [(97, None), (126, Some("0-15"))]);

    let silent = OFFER.replace(" 110 126", "").replace("a=rtpmap:0 PCMU/8000\n", "");
    let of_static = read(&silent).unwrap().g711(Law::Pcmu);
    assert_eq!(of_static, Some(vec![Law::Pcmu.format()]), "0 is mapped by the profile");
}

#[test]
fn each_refusal_is_told_by_its_reason() {
    let short = format!("a=ice-pwd:{}", "p".repeat(21));
    let pwd = format!("a=ice-pwd:{PWD}");
    let tls_id = format!("a=tls-id:{}", "x".repeat(19));
    let other = format!("a=fingerprint:sha-256 {}", DIGEST.replace("00:11", "00:12"));
    let cases: &[(String, Refused)] = &[
        ("m=audio 9 RTP/AVP 0\n".to_owned(), Refused::NoStream),
        (with("v=0\n", "v=0\nm=video 9 UDP/TLS/RTP/SAVPF 96\n"), Refused::SeveralStreams),
        (with("m=audio 9", "m=video 9"), Refused::NoStream),
        (with("m=audio 9", "m=audio 0"), Refused::Rejected),
        (with("m=audio 9", "m=audio 65536"), Refused::NoStream),
        (with("UDP/TLS/RTP/SAVPF", "RTP/SAVPF"), Refused::Profile),
        (with("a=rtcp-mux\n", ""), Refused::RtcpMux),
        (with("a=ice-ufrag:fIcT\n", ""), Refused::Ice),
        (with("fIcT", "fIc"), Refused::Ice),
        (with("fIcT", "fI-T"), Refused::Ice),
        (with(&pwd, &short), Refused::Ice),
        (with("sha-256 ", "sha-1 "), Refused::Fingerprint),
        (with("00:11:22", "00:11"), Refused::Fingerprint),
        (with("00:11:22", "00:1g:22"), Refused::Fingerprint),
        (adding(&other), Refused::SeveralCertificates),
        (with("a=setup:actpass\n", ""), Refused::Setup),
        (with("actpass", "holdconn"), Refused::Setup),
        (adding(&tls_id), Refused::TlsId),
        (with("a=mid:0", "a=mid:a b"), Refused::Mid),
        (with(" 111 63", " 128 63"), Refused::Formats),
        (with("minptime=10", "min\rtime"), Refused::Formats),
    ];
    for (sdp, refused) in cases {
        assert_eq!(read(sdp).map(|_| ()), Err(*refused), "{sdp}");
    }
}

/// RFC 8839 §5.4, RFC 8122 §5, RFC 4145 §4: the session's stands for the
/// stream's, which goes before it; `rtcp-mux` and `tls-id` are the stream's
/// alone.
#[test]
fn a_session_attribute_stands_where_the_stream_states_none() {
    let moved = ["a=ice-ufrag:fIcT\n", "a=setup:actpass\n"];
    let lines = format!("a=ice-pwd:{}\na=ice-lite\na=ice-options:ice2\n", "s".repeat(22));
    let mut sdp = with("s=-\n", &format!("s=-\n{}{lines}a=inactive\n", moved.concat()));
    let at = sdp.find("m=audio").unwrap();
    let stream = moved.iter().fold(sdp.split_off(at), |own, line| own.replacen(line, "", 1));
    let stream = read(&format!("{sdp}{stream}")).expect("an offer");
    assert_eq!((stream.ice.ufrag(), stream.ice.pwd()), ("fIcT", PWD));
    assert!(stream.lite);
    assert_eq!(stream.options, ["ice2", "trickle"]);
    assert_eq!(stream.direction, SdpDirection::SendRecv);

    let fingerprint = format!("a=fingerprint:sha-256 {DIGEST}\n");
    let of_session = with(&fingerprint, "").replace("s=-\n", &format!("s=-\n{fingerprint}"));
    assert!(read(&of_session).is_ok());
    let mux = with("a=rtcp-mux\n", "").replace("s=-\n", "s=-\na=rtcp-mux\n");
    assert_eq!(read(&mux), Err(Refused::RtcpMux));
}

#[test]
fn an_unknown_hash_function_is_passed_over_and_the_preferred_one_kept() {
    let longer = [DIGEST, DIGEST].join(":").to_ascii_lowercase();
    let line = format!("a=fingerprint:sha-512 {longer}\na=fingerprint:sha-9 zz");
    let both = read(&adding(&line)).unwrap();
    assert_eq!(both.fingerprint.hash(), Hash::Sha256);
    let own = format!("a=fingerprint:sha-256 {DIGEST}\n");
    let alone = read(&adding(&line).replacen(&own, "", 1)).unwrap();
    assert_eq!(alone.fingerprint.to_string(), format!("sha-512 {}", longer.to_uppercase()));
}

#[test]
fn a_candidate_is_kept_when_it_is_a_host_of_rtp_over_udp_at_an_ip_literal() {
    let lines = [
        "a=candidate:1 1 udp 2130706431 192.0.2.61 40000 typ host generation 0",
        "a=candidate:2 2 udp 2130706430 192.0.2.61 40001 typ host",
        "a=candidate:3 1 tcp 1518280447 192.0.2.61 9 typ host tcptype active",
        "a=candidate:4 1 udp 2130706431 0f0f.local 40000 typ host",
        "a=candidate:5 1 udp 1694498815 203.0.113.61 40000 typ srflx raddr 0.0.0.0 rport 0",
        "a=candidate:6 1 UDP 1 2001:db8::61 40000 typ host",
    ];
    let stream = read(&adding(&lines.join("\n"))).unwrap();
    let written: Vec<String> = stream.candidates.iter().map(Candidate::to_string).collect();
    let kept = [
        "candidate:1 1 UDP 2130706431 192.0.2.61 40000 typ host",
        "candidate:6 1 UDP 1 2001:db8::61 40000 typ host",
    ];
    assert_eq!(written, kept);
}

#[test]
fn an_answer_takes_a_role_a_mid_and_formats_of_the_offer() {
    let offered = [Law::Pcmu.format(), Format::events(126)];
    let answer =
        OFFER.replace("111 63 9 0 8 13 110 126", "0 126").replace("setup:actpass", "setup:passive");
    let judged = |sdp: &str| read_answer(sdp.as_bytes(), &offered, "0");
    assert_eq!(judged(&answer).unwrap().role(), DtlsRole::Server);
    assert_eq!(judged(&answer.replace("passive", "active")).unwrap().role(), DtlsRole::Client);
    assert!(judged(&answer.replace("a=mid:0\n", "")).is_ok());
    let cases = [
        (answer.replace("passive", "actpass"), Refused::Setup),
        (answer.replace("a=mid:0", "a=mid:1"), Refused::Mid),
        (answer.replace("SAVPF 0 126", "SAVPF 0 101"), Refused::Formats),
        (answer.replace("m=audio 9", "m=audio 0"), Refused::Rejected),
    ];
    for (sdp, refused) in cases {
        assert_eq!(judged(&sdp).map(|_| ()), Err(refused), "{sdp}");
    }
}

fn transport() -> Transport {
    let at = "192.0.2.7:30000".parse().unwrap();
    Transport {
        at,
        ice: IceCredentials::new("reLaY123", "relayPasswordForTests22").unwrap(),
        candidates: vec![Candidate { foundation: "1".to_owned(), priority: 2_130_706_431, at }],
        fingerprint: read(OFFER).unwrap().fingerprint,
        tls_id: "relay-association-01".to_owned(),
    }
}

fn written(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

/// The relay's side as both an offer and an answer state it, but for what
/// each states of its own.
fn relay_side(version: u8, head: &str, setup: &str, tail: &str) -> String {
    format!(
        "v=0\r\no=- 42 {version} IN IP4 192.0.2.7\r\ns=-\r\nt=0 0\r\n{head}c=IN IP4 192.0.2.7\r\n\
         a=mid:0\r\na=ice-ufrag:reLaY123\r\na=ice-pwd:relayPasswordForTests22\r\n\
         a=candidate:1 1 UDP 2130706431 192.0.2.7 30000 typ host\r\n\
         a=fingerprint:sha-256 {DIGEST}\r\na=setup:{setup}\r\n{tail}"
    )
}

#[test]
fn an_offer_states_actpass_its_association_and_its_stream_in_a_bundle_group() {
    let transport = transport();
    let formats = [Law::Pcma.format(), Format::events(101)];
    let direction = SdpDirection::SendOnly;
    let described =
        Described { transport: &transport, formats: &formats, direction, session: 42, version: 3 };
    let offer = written(write_offer(&described, "0"));
    let head = "a=group:BUNDLE 0\r\nm=audio 30000 UDP/TLS/RTP/SAVPF 8 101\r\n";
    let tail = "a=tls-id:relay-association-01\r\na=rtcp-mux\r\na=rtpmap:8 PCMA/8000\r\n\
                a=rtpmap:101 telephone-event/8000\r\na=sendonly\r\n";
    assert_eq!(offer, relay_side(3, head, "actpass", tail));
    let read = read_offer(offer.as_bytes()).unwrap();
    assert_eq!((read.ice, read.candidates), (transport.ice, transport.candidates));
}

#[test]
fn a_description_with_no_candidate_says_they_trickle_and_names_no_destination() {
    let transport = Transport { candidates: Vec::new(), ..transport() };
    let formats = [Law::Pcmu.format()];
    let direction = SdpDirection::SendRecv;
    let described =
        Described { transport: &transport, formats: &formats, direction, session: 42, version: 1 };
    let offer = written(write_offer(&described, "0"));
    let head = "a=group:BUNDLE 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 0\r\n";
    let tail = "a=tls-id:relay-association-01\r\na=rtcp-mux\r\na=rtpmap:0 PCMU/8000\r\n\
                a=sendrecv\r\n";
    let expected = relay_side(1, head, "actpass", tail)
        .replace("c=IN IP4 192.0.2.7", "c=IN IP4 0.0.0.0")
        .replace(
            "a=candidate:1 1 UDP 2130706431 192.0.2.7 30000 typ host",
            "a=ice-options:trickle",
        );
    assert_eq!(offer, expected);
}

#[test]
fn an_answer_states_the_offers_mid_and_group_and_an_association_only_where_it_does() {
    let transport = transport();
    let offer = read(OFFER).unwrap();
    let formats = offer.g711(Law::Pcmu).unwrap();
    let direction = SdpDirection::SendRecv;
    let described =
        Described { transport: &transport, formats: &formats, direction, session: 42, version: 1 };
    let answer = written(write_answer(&described, &offer, DtlsRole::Server));
    let media = "m=audio 30000 UDP/TLS/RTP/SAVPF 0 126\r\n";
    let tail = "a=rtcp-mux\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:126 telephone-event/8000\r\n\
                a=sendrecv\r\n";
    let bundled = format!("a=group:BUNDLE 0\r\n{media}");
    assert_eq!(answer, relay_side(1, &bundled, "passive", tail));

    let identified = adding("a=tls-id:the-partys-association").replace("a=group:BUNDLE 0\n", "");
    let offer = read(&identified).unwrap();
    let answer = written(write_answer(&described, &offer, DtlsRole::Client));
    let tail = format!("a=tls-id:relay-association-01\r\n{tail}");
    assert_eq!(answer, relay_side(1, media, "active", &tail));
}

#[test]
fn no_debug_prints_a_password() {
    let printed = format!("{:?} {:?}", read(OFFER).unwrap(), transport());
    assert!(printed.contains("fIcT") && printed.contains("reLaY123"));
    assert!(!printed.contains(PWD) && !printed.contains("relayPassword"), "{printed}");
}
