//! RTP written then read: whatever the header's fields and the payload, the
//! reader gives back what the writer was given (RFC 3550 §5.1, §5.3.1).

use proptest::collection::vec;
use proptest::prelude::*;
use rtp_wire::{Extension, RtpHeader, RtpPacket, WriteError};

use crate::strategies::{header, Header};

fn rtp_header(h: &Header) -> RtpHeader<'_> {
    RtpHeader {
        marker: h.marker,
        payload_type: h.payload_type,
        seq: h.seq,
        timestamp: h.timestamp,
        ssrc: h.ssrc,
        csrcs: &h.csrcs,
        extension: h
            .extension
            .as_ref()
            .map(|(profile, body)| Extension { profile: *profile, body }),
    }
}

fn header_len(h: &Header) -> usize {
    12 + 4 * h.csrcs.len() + h.extension.as_ref().map_or(0, |(_, body)| 4 + body.len())
}

proptest! {
    #[test]
    fn written_header_reads_back(h in header(), payload in vec(any::<u8>(), 0..64), spare in 0usize..8) {
        let needed = header_len(&h) + payload.len();
        let mut buf = vec![0x5a; needed + spare];
        let written = rtp_header(&h).write(&payload, &mut buf).expect("fits");
        prop_assert_eq!(written, needed);
        let p = RtpPacket::parse(&buf[..written]).expect("reads");
        prop_assert_eq!(p.marker(), h.marker);
        prop_assert_eq!(p.payload_type(), h.payload_type);
        prop_assert_eq!(p.seq(), h.seq);
        prop_assert_eq!(p.timestamp(), h.timestamp);
        prop_assert_eq!(p.ssrc(), h.ssrc);
        prop_assert_eq!(p.csrcs().collect::<Vec<_>>(), h.csrcs.clone());
        prop_assert_eq!(p.extension().map(|e| (e.profile, e.body.to_vec())), h.extension.clone());
        prop_assert_eq!(p.payload(), &payload[..]);
        prop_assert_eq!(p.padding(), 0);
        prop_assert!(buf[written..].iter().all(|b| *b == 0x5a), "nothing written past the packet");
    }

    #[test]
    fn a_short_buffer_is_refused_with_both_lengths(h in header(), payload in vec(any::<u8>(), 0..16), cut in 1usize..40) {
        let needed = header_len(&h) + payload.len();
        let available = needed.saturating_sub(cut);
        let mut buf = vec![0; available];
        prop_assert_eq!(
            rtp_header(&h).write(&payload, &mut buf),
            Err(WriteError::BufferTooShort { needed, available })
        );
    }
}
