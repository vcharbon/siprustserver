// Own binary (ADR-0030 X2): installs the global allocation counter.
//! What a frame that states more indexes than it carries costs its reader,
//! measured at the allocator: no block of more than the bytes received.

use alloc_counter::{measure, CountingAlloc};
use repl_net::{decode_frame, encode_frame, Frame, Op, Partition, Watermark};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// A `Data` frame of no index, whose index list states `count` items behind
/// which `received` bytes hold none.
fn corrupt(count: u32, received: usize) -> Vec<u8> {
    const MARK: &str = "the-call";
    let frame = Frame::Data {
        at: Watermark::new(0, 0),
        op: Op::Put,
        partition: Partition::Bak,
        call_ref: MARK.into(),
        call_gen: 0,
        call_bgen: 0,
        body_ttl_ms: 0,
        origin_now_ms: 0,
        indexes: Vec::new(),
        body: None,
        answered: false,
        incarnation: None,
        discharged: false,
    };
    let mut bytes = encode_frame(&frame).unwrap();
    let call_ref = bytes.windows(MARK.len()).position(|w| w == MARK.as_bytes()).unwrap();
    let four_integers = 4;
    bytes.truncate(call_ref + MARK.len() + four_integers);
    bytes.push(0xdd);
    bytes.extend_from_slice(&count.to_be_bytes());
    bytes.resize(bytes.len() + received, 0xc1);
    bytes
}

#[test]
fn a_frame_stating_more_indexes_than_it_carries_reserves_no_more_than_it_is_long() {
    for received in [1 << 10, 1 << 20] {
        let bytes = corrupt(u32::MAX, received);
        let (read, cost) = measure(|| decode_frame(&bytes));
        assert!(read.is_err(), "{read:?}");
        assert!(cost.largest <= bytes.len(), "{} bytes for {} received", cost.largest, bytes.len());
    }
}
