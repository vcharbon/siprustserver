//! The frame: a cookie of 1 to 64 printable bytes, one space, one
//! dictionary.

use rtpengine_ng::bencode::{DecodeError, Value};
use rtpengine_ng::frame::{self, FrameError, MAX_COOKIE};

#[test]
fn a_reply_reads_as_its_cookie_and_its_dictionary() {
    let read = frame::read(b"k1.2a.7 d6:result4:ponge").unwrap();
    assert_eq!(read.cookie, "k1.2a.7");
    assert_eq!(read.body.get("result").and_then(Value::as_text), Some("pong"));
}

#[test]
fn a_request_is_its_cookie_a_space_and_its_body() {
    assert_eq!(frame::write("k1", b"d7:command4:pinge"), b"k1 d7:command4:pinge".to_vec());
}

#[test]
fn a_datagram_without_a_cookie_is_refused() {
    assert_eq!(frame::read(b"d6:result4:ponge"), Err(FrameError::NoCookie));
    assert_eq!(frame::read(b" d6:result4:ponge"), Err(FrameError::Cookie(0)));
    assert_eq!(frame::read(b""), Err(FrameError::NoCookie));
}

#[test]
fn a_cookie_past_its_bound_or_unprintable_is_refused() {
    let long = format!("{} d6:result4:ponge", "c".repeat(MAX_COOKIE + 1));
    assert_eq!(frame::read(long.as_bytes()), Err(FrameError::Cookie(long.len())));
    let longest = format!("{} d6:result4:ponge", "c".repeat(MAX_COOKIE));
    assert_eq!(frame::read(longest.as_bytes()).map(|f| f.cookie.len()), Ok(MAX_COOKIE));
    assert_eq!(frame::read(b"c\xff d6:result4:ponge"), Err(FrameError::Cookie(2)));
    assert_eq!(frame::read(b"c\t1 d6:result4:ponge"), Err(FrameError::Cookie(3)));
}

#[test]
fn a_body_that_is_no_dictionary_or_has_bytes_after_it_is_refused() {
    assert_eq!(frame::read(b"k1 l4:pinge"), Err(FrameError::NotDict));
    assert_eq!(
        frame::read(b"k1 d6:result4:pongeXYZ"),
        Err(FrameError::Body(DecodeError::Trailing(3)))
    );
    assert_eq!(
        frame::read(b"k1  d6:result4:ponge"),
        Err(FrameError::Body(DecodeError::Unexpected(0)))
    );
}
