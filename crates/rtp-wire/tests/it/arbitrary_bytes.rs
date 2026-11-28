//! Arbitrary bytes through every reader: each answers a value or an error,
//! and what it reads accounts for the datagram exactly, with no byte read
//! twice or past the end.

use proptest::collection::vec;
use proptest::prelude::*;
use rtp_wire::rtcp::{self, RtcpView};
use rtp_wire::{demux, RtpError, RtpPacket, TelephoneEvent};

/// Bytes that look like RTP or RTCP often enough to pass the first checks:
/// a first octet of version 2 half the time.
fn datagram() -> impl Strategy<Value = Vec<u8>> {
    (any::<bool>(), vec(any::<u8>(), 0..160)).prop_map(|(v2, mut d)| {
        if let (true, Some(first)) = (v2, d.first_mut()) {
            *first = 0x80 | (*first & 0x3f);
        }
        d
    })
}

/// Whether `inner` lies within `outer`, at `offset` from its start.
fn at_offset(outer: &[u8], inner: &[u8], offset: usize) -> bool {
    outer.get(offset..offset + inner.len()) == Some(inner)
        && std::ptr::eq(outer[offset..].as_ptr(), inner.as_ptr())
}

proptest! {
    /// RFC 3550 §5.1: a packet read holds every byte of the datagram, as
    /// header, payload and padding; a refusal names the first check failed.
    #[test]
    fn rtp_reads_account_for_every_byte(d in datagram()) {
        match RtpPacket::parse(&d) {
            Ok(p) => {
                let header = 12
                    + 4 * p.csrcs().len()
                    + p.extension().map_or(0, |e| 4 + e.body.len());
                prop_assert_eq!(header + p.payload().len() + usize::from(p.padding()), d.len());
                prop_assert!(at_offset(&d, p.payload(), header));
                prop_assert_eq!(d[0] & 0xc0, 0x80);
                prop_assert_eq!(p.padding() != 0, d[0] & 0x20 != 0);
                prop_assert_eq!(p.extension().is_some(), d[0] & 0x10 != 0);
                prop_assert_eq!(p.csrcs().len(), usize::from(d[0] & 0x0f));
            }
            Err(RtpError::ShortHeader { len }) => prop_assert!(len < 12 && len == d.len()),
            Err(RtpError::Version(v)) => {
                prop_assert!(d.len() >= 12);
                prop_assert_eq!(v, d[0] >> 6);
                prop_assert_ne!(v, 2);
            }
            Err(_) => prop_assert!(d.len() >= 12 && d[0] & 0xc0 == 0x80),
        }
    }

    /// RFC 3550 §6.1: the packets walked lie end to end from the start of
    /// the datagram; they cover it whole unless the walk ends with an error.
    #[test]
    fn rtcp_walk_accounts_for_every_byte(d in datagram()) {
        let mut offset = 0;
        let mut ended = false;
        for item in rtcp::packets(&d) {
            prop_assert!(!ended, "no packet after the error");
            match item {
                Ok(p) => {
                    prop_assert!(at_offset(&d, p.body(), offset + 4));
                    let len = 4 + p.body().len() + usize::from(p.padding());
                    prop_assert_eq!(len % 4, 0);
                    prop_assert_eq!(d[offset + 1], p.packet_type());
                    offset += len;
                    view_counts_agree(p)?;
                }
                Err(_) => ended = true,
            }
        }
        prop_assert!(ended || offset == d.len());
        prop_assert!(offset <= d.len());
    }

    /// RFC 4733 §2.3: exactly 4 bytes are an event, anything else is not.
    #[test]
    fn event_reads_exactly_four_bytes(d in vec(any::<u8>(), 0..8)) {
        prop_assert_eq!(TelephoneEvent::parse(&d).is_ok(), d.len() == 4);
    }

    /// RFC 5761 §4: the classifier reads two octets at most.
    #[test]
    fn demux_reads_two_octets(d in datagram(), tail in vec(any::<u8>(), 0..8)) {
        let mut longer = d.clone();
        if d.len() >= 2 {
            longer.extend_from_slice(&tail);
        }
        prop_assert_eq!(demux(&d), demux(&longer));
    }
}

/// A view read gives as many reports, chunks or sources as the count
/// states, and every value it borrows lies within the packet's body.
fn view_counts_agree(p: rtcp::RtcpPacket<'_>) -> Result<(), TestCaseError> {
    let count = usize::from(p.count());
    match p.view() {
        Ok(RtcpView::SenderReport(sr)) => {
            prop_assert_eq!(sr.reports().len(), count);
            prop_assert!(within(p.body(), sr.extension()));
        }
        Ok(RtcpView::ReceiverReport(rr)) => {
            prop_assert_eq!(rr.reports().len(), count);
            prop_assert!(within(p.body(), rr.extension()));
        }
        Ok(RtcpView::SourceDescription(sdes)) => {
            prop_assert_eq!(sdes.chunks().count(), count);
            for chunk in sdes.chunks() {
                prop_assert!(chunk.items().all(|i| within(p.body(), i.value)));
            }
        }
        Ok(RtcpView::Goodbye(bye)) => {
            prop_assert_eq!(bye.sources().len(), count);
            prop_assert!(bye.reason().is_none_or(|r| within(p.body(), r)));
        }
        Ok(RtcpView::Opaque) | Err(_) => {}
    }
    Ok(())
}

/// Whether the bytes of `inner` are bytes of `outer`.
fn within(outer: &[u8], inner: &[u8]) -> bool {
    let (o, i) = (outer.as_ptr_range(), inner.as_ptr_range());
    o.start <= i.start && i.end <= o.end
}
