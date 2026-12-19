//! The telephone-event payload (RFC 4733 §2.3), read from bytes laid out
//! by hand, events packed into one payload (§2.5.1.5), and the event
//! packets of RFC 4733 §5 Table 5 written and read back.

use proptest::collection::vec;
use proptest::prelude::*;
use rtp_wire::{
    Arrival, EventError, PayloadType, RtpHeader, RtpPacket, Seq, SeqLimits, SeqTracker, Ssrc,
    TelephoneEvent, Timestamp, WriteError,
};

fn events(payload: &[u8]) -> Result<Vec<TelephoneEvent>, EventError> {
    TelephoneEvent::parse_all(payload).map(Iterator::collect)
}

/// RFC 4733 §2.3: event, E, R, volume, duration, in that order.
#[test]
fn rfc4733_2_3_payload_fields() {
    let e = TelephoneEvent { event: 9, end: true, volume: 10, duration: 1600 };
    assert_eq!(events(&[9, 0x80 | 10, 0x06, 0x40]), Ok(vec![e]));
    assert_eq!(e.to_bytes(), Ok([9, 0x8a, 0x06, 0x40]));
}

/// RFC 4733 §2.3.3: the reserved bit is ignored by a receiver and written
/// zero.
#[test]
fn rfc4733_2_3_3_reserved_bit_ignored_and_written_zero() {
    let e = TelephoneEvent::from_bytes([1, 0x40 | 63, 0, 160]);
    assert_eq!(e, TelephoneEvent { event: 1, end: false, volume: 63, duration: 160 });
    assert_eq!(e.to_bytes(), Ok([1, 63, 0, 160]));
}

/// RFC 4733 §2.5.1.5, §2.5.2.4: consecutive events packed into one
/// payload, one block each, in order.
#[test]
fn rfc4733_2_5_1_5_events_packed_into_one_payload() {
    let payload = [1, 0x80 | 10, 0x03, 0x20, 2, 10, 0x01, 0x90];
    assert_eq!(
        events(&payload),
        Ok(vec![
            TelephoneEvent { event: 1, end: true, volume: 10, duration: 800 },
            TelephoneEvent { event: 2, end: false, volume: 10, duration: 400 },
        ])
    );
}

/// RFC 4733 §2.3: a payload is whole 4-octet blocks, at least one.
#[test]
fn a_payload_not_of_whole_blocks_is_refused() {
    assert_eq!(events(&[9, 0, 0]), Err(EventError::Length(3)));
    assert_eq!(events(&[9, 0, 0, 0, 0]), Err(EventError::Length(5)));
    assert_eq!(events(&[]), Err(EventError::Length(0)));
}

/// RFC 4733 §2.3.4: the volume's 6 bits state 0 to 63.
#[test]
fn a_volume_past_63_is_refused() {
    let e = TelephoneEvent { event: 0, end: false, volume: 64, duration: 0 };
    assert_eq!(e.to_bytes(), Err(WriteError::VolumeOutOfRange(64)));
}

fn event() -> impl Strategy<Value = TelephoneEvent> {
    (any::<u8>(), any::<bool>(), 0u8..=63, any::<u16>())
        .prop_map(|(event, end, volume, duration)| TelephoneEvent { event, end, volume, duration })
}

proptest! {
    #[test]
    fn written_events_read_back(written in vec(event(), 1..6)) {
        let payload: Vec<u8> =
            written.iter().flat_map(|e| e.to_bytes().expect("in range")).collect();
        prop_assert_eq!(events(&payload), Ok(written));
    }
}

/// RFC 4733 §5 Table 5, the packets of digit "9" and of the two "1"s:
/// marker, timestamp, sequence number, event, duration and end bit. The
/// rows the table elides between sequence numbers 7 and 11 are filled at
/// its step of 400; those between 14 and 18 are left out.
const TABLE_5: [(bool, u32, u16, u8, u16, bool); 16] = [
    (true, 0, 1, 9, 400, false),
    (false, 0, 2, 9, 800, false),
    (false, 0, 3, 9, 1200, false),
    (false, 0, 4, 9, 1600, false),
    (false, 0, 5, 9, 1600, true),
    (false, 0, 6, 9, 1600, true),
    (true, 7040, 7, 1, 400, false),
    (false, 7040, 8, 1, 800, false),
    (false, 7040, 9, 1, 1200, false),
    (false, 7040, 10, 1, 1600, false),
    (false, 7040, 11, 1, 2000, false),
    (false, 7040, 12, 1, 2000, true),
    (false, 7040, 13, 1, 2000, true),
    (true, 11200, 14, 1, 400, false),
    (false, 11200, 18, 1, 1760, true),
    (false, 11200, 19, 1, 1760, true),
];

/// RFC 4733 §5: each row of Table 5 written as an RTP packet and read back;
/// the retransmitted end packets are new sequence numbers, in order, and
/// the rows the table elides are a gap the tracker counts.
#[test]
fn rfc4733_5_table_5_written_and_read_back() {
    let pt = PayloadType::new(101).expect("7 bits");
    let mut tracker = SeqTracker::start(Seq::new(0), SeqLimits::default());
    let mut skipped = Vec::new();
    for (marker, ts, seq, event, duration, end) in TABLE_5 {
        let written = TelephoneEvent { event, end, volume: 10, duration };
        let header = RtpHeader {
            marker,
            payload_type: pt,
            seq: Seq::new(seq),
            timestamp: Timestamp::new(ts),
            ssrc: Ssrc::new(0x5555_0001),
            csrcs: &[],
            extension: None,
            padding: 0,
        };
        let mut buf = [0; 16];
        let n = header.write(&written.to_bytes().expect("in range"), &mut buf).expect("fits");
        assert_eq!(n, 16);
        let p = RtpPacket::parse(&buf).expect("reads");
        assert_eq!((p.marker(), p.timestamp().get(), p.seq().get()), (marker, ts, seq));
        assert_eq!(events(p.payload()), Ok(vec![written]));
        match tracker.observe(p.seq()) {
            Arrival::InOrder { skipped: s, .. } => skipped.push(s),
            other => panic!("row {seq}: {other:?}"),
        }
    }
    assert_eq!(skipped.iter().filter(|s| **s != 0).collect::<Vec<_>>(), [&3]);
}
