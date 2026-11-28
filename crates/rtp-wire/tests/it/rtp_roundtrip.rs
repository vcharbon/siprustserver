//! RTP written then read: whatever the header's fields and the payload, the
//! reader gives back what the writer was given (RFC 3550 §5.1, §5.3.1), and
//! padding a sender appends is removed again.

use proptest::collection::vec;
use proptest::prelude::*;
use rtp_wire::{RtpPacket, WriteError};

use crate::strategies::header;

proptest! {
    #[test]
    fn written_header_reads_back(h in header(), payload in vec(any::<u8>(), 0..64), spare in 0usize..8) {
        let needed = h.len() + payload.len();
        let mut buf = vec![0x5a; needed + spare];
        let written = h.rtp_header().write(&payload, &mut buf).expect("fits");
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

    /// RFC 3550 §5.1: padding of any count appended after the payload, the
    /// P bit set, is removed and counted.
    #[test]
    fn appended_padding_is_removed(h in header(), payload in vec(any::<u8>(), 0..32), pad in 1u8..=255) {
        let mut d = h.packet(&payload);
        d[0] |= 0x20;
        d.extend(std::iter::repeat_n(0, usize::from(pad) - 1));
        d.push(pad);
        let p = RtpPacket::parse(&d).expect("reads");
        prop_assert_eq!(p.payload(), &payload[..]);
        prop_assert_eq!(p.padding(), pad);
        prop_assert_eq!(p.csrcs().count(), h.csrcs.len());
    }

    #[test]
    fn a_short_buffer_is_refused_with_both_lengths(h in header(), payload in vec(any::<u8>(), 0..16), cut in 1usize..40) {
        let needed = h.len() + payload.len();
        let available = needed.saturating_sub(cut);
        let mut buf = vec![0; available];
        prop_assert_eq!(
            h.rtp_header().write(&payload, &mut buf),
            Err(WriteError::BufferTooShort { needed, available })
        );
    }
}
