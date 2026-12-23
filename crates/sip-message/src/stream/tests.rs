use bytes::Bytes;
use proptest::prelude::*;

use super::{StreamError, StreamItem, StreamSplitter};
use crate::parser::{Framing, SipParserLimits};
use crate::{CustomParser, SipParser};

const MAX: usize = 4_096;

fn message(lines: &str, body: &str) -> String {
    format!(
        "MESSAGE sip:bob@192.0.2.2 SIP/2.0\r\n\
         Via: SIP/2.0/TCP 192.0.2.1;branch=z9hG4bK1\r\n\
         From: <sip:alice@192.0.2.1>;tag=a1\r\n\
         To: <sip:bob@192.0.2.2>\r\n\
         Call-ID: c1@192.0.2.1\r\n\
         CSeq: 1 MESSAGE\r\n\
         Max-Forwards: 70\r\n\
         {lines}\r\n{body}"
    )
}

/// The items of `stream` pushed in `pieces`, and the error that ended it.
fn split<'a>(
    max: usize,
    pieces: impl IntoIterator<Item = &'a [u8]>,
) -> (Vec<StreamItem>, Option<StreamError>) {
    let mut splitter = StreamSplitter::new(max);
    let mut items = Vec::new();
    for piece in pieces {
        splitter.push(piece);
        loop {
            match splitter.next_item() {
                Ok(Some(item)) => items.push(item),
                Ok(None) => break,
                Err(error) => return (items, Some(error)),
            }
        }
    }
    (items, None)
}

fn whole(stream: &str) -> (Vec<StreamItem>, Option<StreamError>) {
    split(MAX, [stream.as_bytes()])
}

fn refusal(stream: &str) -> StreamError {
    let (items, error) = whole(stream);
    assert_eq!(items, vec![], "nothing before the refusal");
    error.expect("refused")
}

fn item(text: &str) -> StreamItem {
    StreamItem::Message(Bytes::copy_from_slice(text.as_bytes()))
}

#[test]
fn messages_that_arrive_together_come_out_one_by_one() {
    let first = message("Content-Length: 5\r\n", "hello");
    let second = message("Content-Length: 0\r\n", "");
    let (items, error) = whole(&format!("{first}{second}{first}"));
    assert_eq!((items, error), (vec![item(&first), item(&second), item(&first)], None));
}

#[test]
fn a_body_may_hold_what_looks_like_a_message() {
    let inner = message("Content-Length: 0\r\n", "");
    let outer = message(&format!("Content-Length: {}\r\n", inner.len()), &inner);
    assert_eq!(whole(&outer), (vec![item(&outer)], None));
}

#[test]
fn the_length_is_read_in_every_form_the_parser_reads() {
    for line in [
        "l: 5\r\n",
        "content-length: 5\r\n",
        "Content-Length \t: 5\r\n",
        "Content-Length:5  \r\n",
        "Content-Length:\r\n 5\r\n",
        "Content-Length: 005\r\n",
    ] {
        let text = message(&format!("Content-Type: text/plain\r\n{line}"), "hello");
        assert_eq!(whole(&text), (vec![item(&text)], None), "{line:?}");
        stream_parser().parse(text.as_bytes()).unwrap_or_else(|e| panic!("{line:?}: {e}"));
    }
}

#[test]
fn a_length_that_does_not_frame_ends_the_stream() {
    for (lines, why) in [
        ("", StreamError::NoContentLength),
        ("Subject: x\r\n Content-Length: 5\r\n", StreamError::NoContentLength),
        ("Content-Length: \r\n", StreamError::BadContentLength),
        ("Content-Length: -5\r\n", StreamError::BadContentLength),
        ("Content-Length: +5\r\n", StreamError::BadContentLength),
        ("Content-Length: 5 5\r\n", StreamError::BadContentLength),
        ("Content-Length: 5\r\n 5\r\n", StreamError::BadContentLength),
        ("Content-Length: 5\r\nl: 5\r\n", StreamError::RepeatedContentLength),
        ("Content-Length: 99999999999999999999999\r\n", StreamError::TooLong),
        ("Content-Length: 5000\r\n", StreamError::TooLong),
    ] {
        assert_eq!(refusal(&message(lines, "hello")), why, "{lines:?}");
    }
}

#[test]
fn a_start_line_states_no_length() {
    assert_eq!(refusal("Content-Length: 0\r\nSubject: x\r\n\r\n"), StreamError::NoContentLength);
}

#[test]
fn a_line_break_alone_ends_the_stream() {
    let good = message("Content-Length: 0\r\n", "");
    for bad in [
        good.replacen("\r\n", "\n", 1),
        good.replacen("\r\n", "\r", 1),
        format!("\n{good}"),
        format!("\r{good}"),
        format!("\r\n\n{good}"),
    ] {
        assert_eq!(refusal(&bad), StreamError::BareLineBreak, "{bad:?}");
    }
}

#[test]
fn a_failed_stream_stays_failed() {
    let mut splitter = StreamSplitter::new(MAX);
    splitter.push(b"\n");
    assert_eq!(splitter.next_item(), Err(StreamError::BareLineBreak));
    splitter.push(message("Content-Length: 0\r\n", "").as_bytes());
    assert_eq!(splitter.next_item(), Err(StreamError::BareLineBreak));
}

#[test]
fn a_double_crlf_between_messages_is_a_ping_and_a_single_one_is_skipped() {
    let text = message("Content-Length: 0\r\n", "");
    let stream = format!("\r\n{text}\r\n\r\n{text}\r\n\r\n\r\n{text}");
    let expected = vec![item(&text), StreamItem::Ping, item(&text), StreamItem::Ping, item(&text)];
    assert_eq!(whole(&stream), (expected, None));
}

#[test]
fn a_message_of_the_bound_passes_and_one_byte_more_is_refused() {
    let text = message("Content-Length: 5\r\n", "hello");
    assert_eq!(split(text.len(), [text.as_bytes()]), (vec![item(&text)], None));
    assert_eq!(split(text.len() - 1, [text.as_bytes()]), (vec![], Some(StreamError::TooLong)));
}

#[test]
fn a_head_that_never_ends_is_refused_at_the_bound() {
    let endless = "Subject: x\r\n".repeat(MAX);
    let mut splitter = StreamSplitter::new(MAX);
    let mut pushed = 0;
    let refused = endless.as_bytes().chunks(100).find_map(|piece| {
        splitter.push(piece);
        pushed += piece.len();
        splitter.next_item().err()
    });
    assert_eq!(refused, Some(StreamError::TooLong));
    assert!(pushed < MAX + 100, "refused after {pushed} bytes");
}

#[test]
fn a_whole_head_past_the_bound_is_refused_for_its_length_however_it_is_cut() {
    let long = message(&"Subject: x\r\n".repeat(MAX), "");
    let refused = (vec![], Some(StreamError::TooLong));
    assert_eq!(split(MAX, [long.as_bytes()]), refused);
    assert_eq!(split(MAX, long.as_bytes().chunks(7)), refused);
}

#[test]
fn a_message_is_under_way_from_its_first_byte_to_its_last() {
    let text = message("Content-Length: 5\r\n", "hello");
    let (last, start) = text.as_bytes().split_last().expect("bytes");
    let mut splitter = StreamSplitter::new(MAX);
    let mut under_way = |bytes: &[u8]| {
        splitter.push(bytes);
        while splitter.next_item().expect("splits").is_some() {}
        splitter.mid_message()
    };
    assert!(!under_way(b"\r\n"), "a line end starts no message");
    assert!(under_way(&start[..1]));
    assert!(under_way(&start[1..]));
    assert!(!under_way(&[*last]));
}

fn stream_parser() -> CustomParser {
    CustomParser::with_limits(SipParserLimits {
        framing: Framing::Stream,
        ..SipParserLimits::DEFAULT
    })
}

/// One piece of a stream: a message, a line end, a ping or a broken piece.
fn piece() -> impl Strategy<Value = String> {
    prop_oneof![
        6 => (0_usize..40).prop_map(|n| {
            message(&format!("Content-Length: {n}\r\n"), &"\r\nx".repeat(14)[..n])
        }),
        1 => Just("\r\n".to_string()),
        1 => Just("\r\n\r\n".to_string()),
        1 => Just(message("", "")),
        1 => Just("\r".to_string()),
    ]
}

proptest! {
    #[test]
    fn where_a_stream_is_cut_changes_nothing(
        pieces in prop::collection::vec(piece(), 0..6),
        cuts in prop::collection::vec(any::<prop::sample::Index>(), 0..12),
    ) {
        let stream = pieces.concat();
        let bytes = stream.as_bytes();
        let mut at: Vec<usize> = cuts.iter().map(|cut| cut.index(bytes.len().saturating_add(1))).collect();
        at.extend([0, bytes.len()]);
        at.sort_unstable();
        let cut = at.windows(2).map(|w| &bytes[w[0]..w[1]]);
        prop_assert_eq!(split(MAX, cut), split(MAX, [bytes]));
        prop_assert_eq!(split(MAX, bytes.chunks(1)), split(MAX, [bytes]));
    }
}
