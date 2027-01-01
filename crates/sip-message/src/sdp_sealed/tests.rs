use super::*;

const HERS: &str = "inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn handle(byte: u8) -> KeyHandle {
    KeyHandle::new([byte; 16], [byte; 4])
}

/// `body` sealed by one who takes [`HERS`] under one suite and names it by
/// the handle of 0xab.
fn sealed(body: &str) -> Option<String> {
    let seal = |suite: &str, params: &str| {
        if !suite.eq_ignore_ascii_case("AES_CM_128_HMAC_SHA1_80") {
            return Err(RefusedKey::Suite);
        }
        let taken = params == HERS;
        taken.then(|| ("AES_CM_128_HMAC_SHA1_80", handle(0xab))).ok_or(RefusedKey::Form)
    };
    seal_keys(body.as_bytes(), seal).map(|out| String::from_utf8(out).unwrap())
}

const NAMED: &str = "sealed:abababababababababababababababab.abababab";

#[test]
fn a_key_taken_leaves_its_tag_its_suite_and_its_handle() {
    let body =
        format!("m=audio 4 RTP/SAVP 0\r\na=crypto:7 aes_cm_128_hmac_sha1_80 {HERS}\r\na=x\r\n");
    let want =
        format!("m=audio 4 RTP/SAVP 0\r\na=crypto:7 AES_CM_128_HMAC_SHA1_80 {NAMED}\r\na=x\r\n");
    assert_eq!(sealed(&body), Some(want));
}

/// Whatever a line is spaced, cased, broken or framed like, nothing of its
/// key stays.
#[test]
fn no_spelling_of_a_line_keeps_a_key() {
    let suite = "AES_CM_128_HMAC_SHA1_80";
    let refused =
        |tag: &str, suite: &str, why: &str| format!("a=crypto:{tag} {suite} refused:{why}");
    let rows = [
        (format!(" A = Crypto : 1 {suite} {HERS}"), format!("a=crypto:1 {suite} {NAMED}")),
        (format!("a=crypto:1 {suite} {NAMED}"), refused("1", suite, "form")),
        (format!("a=crypto:1 {suite}\t{HERS};{HERS}"), refused("1", suite, "form")),
        (format!("a=crypto:{HERS} {suite} {HERS}"), refused("0", suite, "form")),
        (format!("a=crypto:1234567890 {suite} {HERS}"), refused("0", suite, "form")),
        (format!("a=crypto:1 {HERS}"), refused("1", "unknown", "suite")),
        (
            format!("a=crypto:4 AES_CM_128_HMAC_SHA1_32 {HERS}"),
            refused("4", "AES_CM_128_HMAC_SHA1_32", "suite"),
        ),
        ("a=crypto".to_string(), refused("0", "unknown", "form")),
        (format!("a=acap:1 crypto:1 {suite} {HERS}"), String::new()),
        ("a=key-mgmt:mikey AQAFgM0X".to_string(), String::new()),
        ("k=base64:AAAA".to_string(), String::new()),
        ("K=clear:AAAA".to_string(), String::new()),
    ];
    for (line, want) in rows {
        for (before, after) in
            [("\r\n", "\r\n"), ("\n", "\n"), ("\r", "\r"), ("--b\r\n", "\r\n--b--")]
        {
            let kept_ending = if want.is_empty() {
                after.strip_prefix("\r\n").or(after.strip_prefix(['\r', '\n'])).unwrap()
            } else {
                after
            };
            let body = format!("s=x{before}{line}{after}");
            assert_eq!(sealed(&body), Some(format!("s=x{before}{want}{kept_ending}")), "{body:?}");
        }
    }
}

#[test]
fn a_body_that_states_no_key_is_left_as_it_is() {
    for body in ["", "v=0\r\na=rtpmap:0 PCMU/8000\r\n", "a=", "=", "k", "a line of text\r\n"] {
        assert_eq!(sealed(body), None, "{body:?}");
    }
    let not_text = [0xff, b'a', b'=', 0xfe, b'\r'];
    assert_eq!(seal_keys(&not_text, |_, _| Err(RefusedKey::Form)), None);
}

#[test]
fn only_the_lines_whose_key_is_given_are_opened() {
    let line = |byte: u8| CryptoLine {
        tag: "1".into(),
        suite: "AEAD_AES_256_GCM".into(),
        key: Ok(handle(byte)),
    };
    let open = |body: &str| {
        let ours = |suite: &str, asked: &KeyHandle| {
            let is_ours = suite == "AEAD_AES_256_GCM" && *asked == handle(1);
            is_ours.then_some("inline:OURS|2^48")
        };
        open_keys(body.as_bytes(), ours).map(|out| out.map(|out| String::from_utf8(out).unwrap()))
    };
    let opened = "s=x\r\na=crypto:1 AEAD_AES_256_GCM inline:OURS|2^48\r\n".to_string();
    assert_eq!(open(&format!("s=x\r\n{}\r\n", line(1))), Ok(Some(opened)));
    assert_eq!(open("s=x\r\na=rtpmap:0 PCMU/8000\r\n"), Ok(None));
    let refused = CryptoLine { key: Err(RefusedKey::Suite), ..line(1) };
    let mislabelled = CryptoLine { suite: "AEAD_AES_128_GCM".into(), ..line(1) };
    for stopped in [
        format!("{}\r\n{}\r\n", line(1), line(2)),
        refused.to_string(),
        mislabelled.to_string(),
        "a=crypto:1 AEAD_AES_256_GCM inline:OURS".to_string(),
        "a=acap:1 crypto:1 AEAD_AES_256_GCM inline:OURS".to_string(),
        "k=clear:OURS".to_string(),
    ] {
        assert_eq!(open(&stopped), Err(KeyMayNotLeave), "{stopped}");
    }
}

#[test]
fn a_sealed_line_reads_back_and_no_other_text_does() {
    let good = CryptoLine { tag: "07".into(), suite: "S".into(), key: Ok(handle(0xc4)) };
    for why in RefusedKey::ALL {
        let line = CryptoLine { key: Err(why), ..good.clone() };
        assert_eq!(
            CryptoLine::read(line.to_string().strip_prefix("a=crypto:").unwrap()),
            Some(line)
        );
    }
    let text = good.to_string();
    let value = text.strip_prefix("a=crypto:").unwrap();
    assert_eq!(CryptoLine::read(value), Some(good));
    let short = value.strip_suffix('4').unwrap();
    let upper = value.replace("c4", "C4");
    for other in [short, &upper, "1 S refused:other", "1 S inline:AAAA", &format!("{value} WSH=64")]
    {
        assert_eq!(CryptoLine::read(other), None, "{other}");
    }
}

#[test]
fn the_handles_a_message_names_are_read_from_its_bytes() {
    let line = |byte| CryptoLine { tag: "1".into(), suite: "S".into(), key: Ok(handle(byte)) };
    let refused = CryptoLine { key: Err(RefusedKey::Key), ..line(3) };
    let text =
        format!("INVITE sip:1555@192.0.2.1 SIP/2.0\r\n\r\n{}\r\n{refused}\r\n{}", line(1), line(2));
    assert_eq!(KeyHandle::named_in(text.as_bytes()), [handle(1), handle(2)]);
}

/// The name of a key is the same whatever is stated beside it, reads back as
/// it is written, and is no handle.
#[test]
fn a_keys_name_is_no_handle() {
    let (one, other) = (KeyHandle::new([7; 16], [1; 4]), KeyHandle::new([7; 16], [2; 4]));
    assert_eq!(one.name(), other.name());
    let written = String::from(one.name());
    assert_eq!(KeyName::try_from(written.clone()), Ok(one.name()));
    assert!(one.to_string().starts_with(&written));
    assert_eq!(KeyHandle::named_in(format!("[\"{written}\",\"{written}\"]").as_bytes()), []);
}

#[test]
fn the_lines_that_state_a_key_are_left_out() {
    let body = format!("s=x\r\na=crypto:1 S {NAMED}\r\nk=clear:A\r\na=ptime:20\r\n");
    assert_eq!(without_keys(body.as_bytes()), Some(b"s=x\r\na=ptime:20\r\n".to_vec()));
    assert_eq!(without_keys(b"s=x\r\na=ptime:20\r\n"), None);
}
