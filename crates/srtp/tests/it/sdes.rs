//! The SDES key parameters: the examples of RFC 4568, the forms written back
//! as they were read, and each refusal by its name.

use srtp::sdes::{read, write, SdesError};
use srtp::{Lifetime, Mki, Suite};

use crate::common::{ends, key, protected_rtp, rtp, sources, unprotected_rtp};

const CM: Suite = Suite::AesCm128HmacSha1_80;
/// The key of the first example of RFC 4568 §6.1.
const EXAMPLE: &str = "d0RmdmcmVCspeEc3QGZiNWpVLFJhQX1cfHAwJSoj";

fn refused(suite: Suite, params: &str) -> SdesError {
    read(suite, params).expect_err(params)
}

#[test]
fn the_example_of_rfc4568_6_1_reads_and_writes_back() {
    for (text, packets) in [
        (format!("inline:{EXAMPLE}|2^20"), Some(1 << 20)),
        (format!("inline:{EXAMPLE}|1000"), Some(1000)),
        (format!("inline:{EXAMPLE}|2^48"), Some(1 << 48)),
        (format!("inline:{EXAMPLE}"), None),
    ] {
        let read = read(CM, &text).expect("reads");
        assert_eq!(read.key.suite(), CM);
        assert_eq!(read.key.lifetime().map(Lifetime::packets), packets);
        assert_eq!(write(&read.key).as_str(), text);
    }
}

/// A key written by one end and read by the other opens the same session.
#[test]
fn a_written_key_opens_the_session_it_was_written_for() {
    for suite in Suite::ALL {
        let text = write(&key(suite, 1));
        let read = read(suite, text.as_str()).expect("reads");
        let mut receiver = srtp::Unprotector::new(read.key, sources(1));
        let (mut sender, _) = ends(suite, 1);
        let packet = protected_rtp(&mut sender, &rtp(1, 1)).expect("protected");
        assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(1, 1)));
    }
}

/// Written out by hand: the bytes 1 to 28 and 1 to 44, with the padding
/// their length takes.
#[test]
fn the_gcm_suites_write_their_padding() {
    let aes_128 = "inline:AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHA==";
    assert_eq!(write(&key(Suite::AeadAes128Gcm, 1)).as_str(), aes_128);
    let aes_256 = "inline:AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKyw=";
    assert_eq!(write(&key(Suite::AeadAes256Gcm, 1)).as_str(), aes_256);
}

#[test]
fn the_window_size_hint_and_an_optional_parameter_are_let_through() {
    let read = |params: &str| read(CM, &format!("INLINE:{EXAMPLE} {params}"));
    assert_eq!(read("WSH=128").expect("reads").window_size_hint, Some(128));
    assert_eq!(read("  -NEW=1\twsh=64").expect("reads").window_size_hint, Some(64));
    assert_eq!(read("-NEW").expect("reads").window_size_hint, None);
    assert_eq!(read("-WSH=64").expect("reads").window_size_hint, Some(64));
    for bad in [
        "WSH",
        "WSH=",
        "WSH=63",
        "WSH=064",
        "WSH=+64",
        "WSH=4294967296",
        "WSH=64 WSH=64",
        "-WSH=63",
    ] {
        assert_eq!(read(bad).expect_err(bad), SdesError::WindowSizeHint, "{bad}");
    }
}

#[test]
fn a_parameter_not_supported_is_refused_by_its_name() {
    for (param, error) in [
        ("KDR=1", SdesError::Kdr),
        ("UNENCRYPTED_SRTP", SdesError::UnencryptedSrtp),
        ("unencrypted_srtcp", SdesError::UnencryptedSrtcp),
        ("UNAUTHENTICATED_SRTP", SdesError::UnauthenticatedSrtp),
        ("FEC_ORDER=FEC_SRTP", SdesError::FecOrder),
        ("FEC_KEY=inline:AAAA", SdesError::FecKey),
        ("NEW=1", SdesError::UnknownParameter),
        ("UNENCRYPTED", SdesError::UnknownParameter),
    ] {
        for params in [param.to_string(), format!("WSH=64 -X {param}")] {
            assert_eq!(refused(CM, &format!("inline:{EXAMPLE}|2^20 {params}")), error);
        }
    }
}

#[test]
fn a_key_parameter_not_supported_is_refused_by_its_name() {
    let one = format!("inline:{EXAMPLE}");
    assert_eq!(refused(CM, &format!("{one}|2^20|1:4;{one}|2^20|2:4")), SdesError::SeveralKeys);
    assert_eq!(refused(CM, &format!("{one};")), SdesError::SeveralKeys);
    assert_eq!(refused(CM, &format!("uri:{EXAMPLE}")), SdesError::KeyMethod);
}

/// RFC 4568 §6.1: a decimal number, on the wire a big-endian one of the length
/// stated. Its two examples, and numbers at the edge of their length.
#[test]
fn an_mki_is_read_and_written_back() {
    let two_to_the_128 = "340282366920938463463374607431768211456:17";
    let below_it = "340282366920938463463374607431768211455:16";
    let long = [&[0; 124][..], &[0, 0, 4, 42]].concat();
    let ones = [0xff; 16];
    let carried = [&[1][..], &[0; 16]].concat();
    for (mki, octets) in [
        ("2^20|1:4", &[0, 0, 0, 1][..]),
        ("1066:4", &[0, 0, 4, 42]),
        ("1066:128", &long),
        ("255:1", &[255]),
        (below_it, &ones),
        (two_to_the_128, &carried),
    ] {
        let text = format!("inline:{EXAMPLE}|{mki}");
        let read = read(CM, &text).expect("reads");
        assert_eq!(read.key.mki().map(Mki::octets), Some(octets), "{mki}");
        assert_eq!(write(&read.key).as_str(), text);
    }
    let largest = Mki::new(&[0xff; Mki::MAX_LEN]).expect("an MKI");
    let text = write(&key(CM, 1).with_mki(largest.clone()));
    assert_eq!(read(CM, text.as_str()).expect("reads").key.mki(), Some(&largest));
}

#[test]
fn an_mki_off_its_form_is_refused() {
    let too_long = format!("{}:128", "9".repeat(4000));
    for mki in [
        "0:4",
        "01:4",
        "00:4",
        "1:0",
        "1:129",
        "1:04",
        "1:",
        ":4",
        ":",
        "256:1",
        "+1:4",
        "-1:4",
        "a:4",
        "1:4:4",
        "1:4|1:4",
        "1:4|2:4",
        "340282366920938463463374607431768211456:16",
        &too_long,
    ] {
        assert_eq!(refused(CM, &format!("inline:{EXAMPLE}|{mki}")), SdesError::Mki, "{mki}");
    }
    let after = format!("inline:{EXAMPLE}|1:4|2^20");
    assert_eq!(refused(CM, &after), SdesError::Lifetime);
}

#[test]
fn a_lifetime_off_its_form_is_refused() {
    for lifetime in [
        "",
        "0",
        "2^",
        "2^49",
        "2^64",
        "2^020",
        "2^+1",
        "020",
        "-1",
        "2^20|2^20",
        "281474976710657",
    ] {
        let params = format!("inline:{EXAMPLE}|{lifetime}");
        assert_eq!(refused(CM, &params), SdesError::Lifetime, "{lifetime}");
    }
}

/// The padding is whole or left out: none added, none cut short, no bit set
/// past the last byte, no other alphabet.
#[test]
fn loose_base64_is_refused() {
    let gcm = Suite::AeadAes128Gcm;
    let exact = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHA";
    assert!(read(gcm, &format!("inline:{exact}==")).is_ok());
    let bit_set = format!("{}B", &exact[..exact.len() - 1]);
    for loose in [
        format!("{exact}="),
        format!("{exact}==="),
        format!("={exact}"),
        format!("{bit_set}=="),
        bit_set,
    ] {
        assert_eq!(refused(gcm, &format!("inline:{loose}")), SdesError::Base64, "{loose}");
    }
    let url_safe = EXAMPLE.replacen('d', "_", 1);
    assert_eq!(refused(CM, &format!("inline:{url_safe}")), SdesError::Base64);
}

#[test]
fn a_key_of_another_suites_length_is_refused() {
    let short = &EXAMPLE[..36];
    let long = format!("{EXAMPLE}AAAA");
    let longest = "A".repeat(4000);
    for keying in ["", short, &long, &longest] {
        assert_eq!(refused(CM, &format!("inline:{keying}")), SdesError::KeyLength, "{keying}");
    }
    assert_eq!(refused(Suite::AeadAes128Gcm, &format!("inline:{EXAMPLE}")), SdesError::KeyLength);
}

#[test]
fn what_is_no_key_parameter_is_refused() {
    let after = format!("inline:{EXAMPLE}\r\na=x");
    for params in ["", "  ", "inline", &after, "inline:\u{e9}", "inline:A\u{0}"] {
        assert_eq!(refused(CM, params), SdesError::Malformed, "{params:?}");
    }
}

/// RFC 4568 §4: suite names compare without case.
#[test]
fn a_suite_is_found_by_its_name() {
    for suite in Suite::ALL {
        assert_eq!(Suite::from_name(&suite.name().to_lowercase()), Some(suite));
    }
    assert_eq!(Suite::from_name("AES_CM_128_HMAC_SHA1_80"), Some(CM));
    assert_eq!(Suite::from_name("AES_CM_128_HMAC_SHA1_32"), None);
    assert_eq!(Suite::from_name(""), None);
}
