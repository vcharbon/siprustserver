//! The relay's callback body read by its frame: the fixed prefix, the
//! session's name as the relay holds it, unescaped, the fixed suffix.

use rtpengine_ng::callback::{self, CallbackError, MAX_BODY, MAX_NAME, PREFIX, SUFFIX};

const OPEN: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><methodCall><methodName>teardown\
                    </methodName><params><param><value><string>";
const CLOSE: &str = "</string></value></param></params></methodCall>";

fn body(name: &str) -> Vec<u8> {
    format!("{OPEN}{name}{CLOSE}").into_bytes()
}

#[test]
fn the_frame_is_a_prefix_of_113_bytes_and_a_suffix_of_47() {
    assert_eq!((PREFIX, SUFFIX), (OPEN.as_bytes(), CLOSE.as_bytes()));
    assert_eq!((PREFIX.len(), SUFFIX.len()), (113, 47));
    assert_eq!(MAX_BODY, 160 + MAX_NAME);
}

#[test]
fn a_callback_reads_as_the_session_it_names() {
    let name = "w1|7f3c91@host.example.net|9921#q2w8e5r1";
    assert_eq!(callback::session_of(&body(name)), Ok(name));
}

#[test]
fn a_name_holding_markup_and_the_suffix_itself_reads_whole() {
    let name = "w1|a</string></value>&\"c'@host.example.net|t<1>#z9y8x7w6";
    assert_eq!(callback::session_of(&body(name)), Ok(name));
}

#[test]
fn a_name_of_the_longest_length_reads_and_one_byte_more_is_refused_by_its_length() {
    let longest = "n".repeat(MAX_NAME);
    assert_eq!(callback::session_of(&body(&longest)), Ok(longest.as_str()));
    let over = body(&"n".repeat(MAX_NAME + 1));
    assert_eq!(callback::session_of(&over), Err(CallbackError::TooLong(MAX_BODY + 1)));
}

#[test]
fn a_body_that_is_not_the_frame_is_refused() {
    let other_method = format!("{OPEN}w1|c@h|t#k{CLOSE}").replacen("teardown", "terminate", 1);
    assert_eq!(callback::session_of(other_method.as_bytes()), Err(CallbackError::NotFramed));
    let trailing = [body("w1|c@h|t#k"), b"\n".to_vec()].concat();
    assert_eq!(callback::session_of(&trailing), Err(CallbackError::NotFramed));
    let escaped = format!("<?xml version=\"1.0\"?>{}", &OPEN[38..]);
    let escaped = format!("{escaped}w1|c@h|t#k{CLOSE}");
    assert_eq!(callback::session_of(escaped.as_bytes()), Err(CallbackError::NotFramed));
    assert_eq!(callback::session_of(OPEN.as_bytes()), Err(CallbackError::NotFramed));
    assert_eq!(callback::session_of(b""), Err(CallbackError::NotFramed));
}

#[test]
fn an_empty_name_or_one_that_is_not_utf8_is_refused() {
    assert_eq!(callback::session_of(&body("")), Err(CallbackError::Empty));
    let bytes = [PREFIX, b"w1|\xff@h|t#k", SUFFIX].concat();
    assert_eq!(callback::session_of(&bytes), Err(CallbackError::NotText));
}
