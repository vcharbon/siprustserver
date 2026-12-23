//! A connection's bytes split into messages (RFC 3261 §18.3): byte 0 states
//! how the rest is cut. A cut changes no item and no refusal, a message is
//! within the splitter's bound, the messages and pings are bytes of the stream
//! in order, and the parser reads each message at the length it was split at.

#![no_main]

use fuzz_lanes::on_lane_stack;
use libfuzzer_sys::fuzz_target;
use sip_message::stream::{StreamError, StreamItem, StreamSplitter};
use sip_message::{CustomParser, Framing, SipParser, SipParserLimits};

const MAX: usize = 8_192;

fuzz_target!(|data: &[u8]| {
    let data = data.to_vec();
    on_lane_stack(move || {
        let [cut, stream @ ..] = data.as_slice() else { return };
        let whole = split(stream.chunks(stream.len().max(1)));
        let pieces = split(stream.chunks(usize::from(*cut) + 1));
        assert_eq!(pieces, whole, "cut every {} bytes", usize::from(*cut) + 1);
        in_order(stream, &whole.0);
        whole.0.iter().for_each(reads_at_its_length);
    });
});

fn split<'a>(pieces: impl Iterator<Item = &'a [u8]>) -> (Vec<StreamItem>, Option<StreamError>) {
    let mut splitter = StreamSplitter::new(MAX);
    let mut items = Vec::new();
    for piece in pieces {
        splitter.push(piece);
        loop {
            match splitter.next_item() {
                Ok(Some(item)) => items.push(item),
                Ok(None) => break,
                Err(StreamError::Stalled) => panic!("the splitter stalled"),
                Err(error) => return (items, Some(error)),
            }
        }
    }
    (items, None)
}

/// Every item is found in `stream` after the one before it, only line ends
/// between two.
fn in_order(stream: &[u8], items: &[StreamItem]) {
    let mut rest = stream;
    for item in items {
        let StreamItem::Message(message) = item else { continue };
        let line_ends = rest.iter().take_while(|b| matches!(b, b'\r' | b'\n')).count();
        rest = rest[line_ends..].strip_prefix(&message[..]).expect("the stream's own bytes");
    }
}

fn reads_at_its_length(item: &StreamItem) {
    let StreamItem::Message(message) = item else { return };
    assert!(message.len() <= MAX, "within the bound");
    let limits = SipParserLimits { framing: Framing::Stream, ..SipParserLimits::DEFAULT };
    if let Err(refusal) = CustomParser::with_limits(limits).parse(message) {
        let of_the_length = refusal.reason.starts_with("Content-Length ");
        assert!(!of_the_length, "the two readers read another length: {refusal}");
    }
}
