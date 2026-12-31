//! What the reader of SDES key parameters takes off their canonical form, and
//! that a dash takes no parameter it knows past it.

use srtp::sdes::{read, write, SdesError};
use srtp::Suite;

/// RFC 4568 §6.1: the padding characters are discarded, so a key without them
/// is the key.
#[test]
fn a_key_without_its_padding_is_read() {
    for (suite, unpadded, padding) in [
        (Suite::AeadAes128Gcm, "inline:AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHA", "=="),
        (
            Suite::AeadAes256Gcm,
            "inline:AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKyw",
            "=",
        ),
    ] {
        let read = read(suite, unpadded).map(|read| write(&read.key).as_str().to_owned());
        assert_eq!(read, Ok(format!("{unpadded}{padding}")));
    }
}

/// A dash marks an extension the reader may pass over (RFC 4568 §6.3.7), not
/// a parameter of the RFC, which changes what the packets are.
#[test]
fn a_dash_hides_no_parameter_the_reader_knows() {
    for (param, error) in [
        ("-KDR=1", SdesError::Kdr),
        ("-UNENCRYPTED_SRTP", SdesError::UnencryptedSrtp),
        ("-unencrypted_srtcp", SdesError::UnencryptedSrtcp),
        ("-UNAUTHENTICATED_SRTP", SdesError::UnauthenticatedSrtp),
        ("-FEC_ORDER=FEC_SRTP", SdesError::FecOrder),
        ("-FEC_KEY=inline:AAAA", SdesError::FecKey),
    ] {
        let params = format!("inline:d0RmdmcmVCspeEc3QGZiNWpVLFJhQX1cfHAwJSoj {param}");
        let read = read(Suite::AesCm128HmacSha1_80, &params).map(|_| ());
        assert_eq!(read, Err(error), "{param}");
    }
}
