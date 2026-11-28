//! Datagrams near the wire forms and raw bytes through every reader: each
//! answers a value or an error, and what it reads accounts for the
//! datagram exactly, with no byte read twice or past the end.
//!
//! The near forms are packets written from arbitrary fields, then a few
//! bytes replaced anywhere and the end cut, so a case reaches the CSRC
//! list, the extension, the padding and every RTCP view as often as a
//! refusal.

use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use rtp_wire::rtcp::{
    self, write_bye, write_cname, write_receiver_report, write_sender_report, RtcpView,
};
use rtp_wire::{demux, RtpError, RtpPacket, TelephoneEvent, WriteError};

use crate::strategies::{header, report_block, sender_info, ssrc};

/// `d` with each `(at, value)` replacing the byte at `at` modulo its
/// length, then `cut` bytes taken off its end.
fn mutated(mut d: Vec<u8>, replaced: &[(usize, u8)], cut: usize) -> Vec<u8> {
    if !d.is_empty() {
        for (at, value) in replaced {
            let i = at % d.len();
            d[i] = *value;
        }
    }
    d.truncate(d.len().saturating_sub(cut));
    d
}

fn mutations() -> impl Strategy<Value = (Vec<(usize, u8)>, usize)> {
    (vec((any::<usize>(), any::<u8>()), 0..3), prop_oneof![3 => Just(0usize), 1 => 1usize..6])
}

/// RTP packets written from arbitrary fields with padding of 0 to 8
/// octets, mutated; and raw bytes.
fn rtp_like() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        1 => vec(any::<u8>(), 0..160),
        3 => (header(), vec(any::<u8>(), 0..32), 0u8..=8, mutations()).prop_map(
            |(h, payload, pad, (replaced, cut))| {
                let mut d = h.packet(&payload);
                if pad > 0 {
                    d[0] |= 0x20;
                    d.extend(std::iter::repeat_n(0, usize::from(pad) - 1));
                    d.push(pad);
                }
                mutated(d, &replaced, cut)
            }
        ),
    ]
}

/// What `write` writes.
fn written(write: impl Fn(&mut [u8]) -> Result<usize, WriteError>) -> Vec<u8> {
    let mut buf = vec![0; 1024];
    let n = write(&mut buf).expect("fits");
    buf.truncate(n);
    buf
}

/// One RTCP packet: an SR, RR, SDES CNAME or BYE written from arbitrary
/// fields, or a header of version 2 with any flags, count and type over a
/// body of the words its length states.
fn rtcp_packet() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        (ssrc(), sender_info(), vec(report_block(), 0..3)).prop_map(|(s, info, blocks)| {
            written(|b| write_sender_report(s, &info, &blocks, b))
        }),
        (ssrc(), vec(report_block(), 0..3))
            .prop_map(|(s, blocks)| written(|b| write_receiver_report(s, &blocks, b))),
        (ssrc(), "[a-z0-9@.]{0,24}").prop_map(|(s, cname)| written(|b| write_cname(s, &cname, b))),
        (vec(ssrc(), 0..3), option::of("[a-z ]{0,12}"))
            .prop_map(|(s, reason)| written(|b| write_bye(&s, reason.as_deref(), b))),
        (
            any::<u8>(),
            prop_oneof![(200u8..=207), any::<u8>()],
            (0usize..8).prop_flat_map(|w| vec(any::<u8>(), w * 4)),
        )
            .prop_map(|(flags, packet_type, body)| {
                let words = u16::try_from(body.len() / 4).expect("short body");
                let mut p = vec![0x80 | (flags & 0x3f), packet_type];
                p.extend_from_slice(&words.to_be_bytes());
                p.extend_from_slice(&body);
                p
            }),
    ]
}

/// Compound packets of 1 to 4 packets, mutated; and raw bytes.
fn rtcp_like() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        1 => vec(any::<u8>(), 0..160),
        3 => (vec(rtcp_packet(), 1..=4), mutations())
            .prop_map(|(packets, (replaced, cut))| mutated(packets.concat(), &replaced, cut)),
    ]
}

/// Whether `inner` is the bytes of `outer` at `offset`.
fn at_offset(outer: &[u8], inner: &[u8], offset: usize) -> bool {
    outer.get(offset..).is_some_and(|tail| std::ptr::eq(tail.as_ptr(), inner.as_ptr()))
        && within(outer, inner)
}

/// Whether the bytes of `inner` are bytes of `outer`.
fn within(outer: &[u8], inner: &[u8]) -> bool {
    let (o, i) = (outer.as_ptr_range(), inner.as_ptr_range());
    o.start <= i.start && i.end <= o.end
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// RFC 3550 §5.1: a packet read holds every byte of the datagram, as
    /// header, payload and padding, each where the first octet's flags put
    /// it; a refusal names the first check failed.
    #[test]
    fn rtp_reads_account_for_every_byte(d in rtp_like()) {
        match RtpPacket::parse(&d) {
            Ok(p) => {
                let header = 12
                    + 4 * p.csrcs().len()
                    + p.extension().map_or(0, |e| 4 + e.body.len());
                prop_assert_eq!(header + p.payload().len() + usize::from(p.padding()), d.len());
                prop_assert!(at_offset(&d, p.payload(), header));
                prop_assert!(at_offset(&d, p.header(), 0));
                prop_assert_eq!(p.header_len(), header);
                if let Some(e) = p.extension() {
                    prop_assert!(at_offset(&d, e.body, header - e.body.len()));
                }
                prop_assert_eq!(d[0] & 0xc0, 0x80);
                prop_assert_eq!(p.padding() != 0, d[0] & 0x20 != 0);
                prop_assert_eq!(p.padding(), if d[0] & 0x20 != 0 { d[d.len() - 1] } else { 0 });
                prop_assert_eq!(p.extension().is_some(), d[0] & 0x10 != 0);
                prop_assert_eq!(p.csrcs().len(), usize::from(d[0] & 0x0f));
                prop_assert_eq!(p.seq().get(), u16::from_be_bytes([d[2], d[3]]));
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
    fn rtcp_walk_accounts_for_every_byte(d in rtcp_like()) {
        let mut offset = 0;
        let mut ended = false;
        for item in rtcp::packets(&d) {
            prop_assert!(!ended, "no packet after the error");
            match item {
                Ok(p) => {
                    prop_assert!(at_offset(&d, p.body(), offset + 4));
                    prop_assert!(at_offset(&d, p.bytes(), offset));
                    prop_assert_eq!(p.padding() % 4, 0);
                    let len = 4 + p.body().len() + usize::from(p.padding());
                    prop_assert_eq!(len, 4 + 4 * usize::from(u16::from_be_bytes([d[offset + 2], d[offset + 3]])));
                    prop_assert_eq!(p.bytes().len(), len);
                    prop_assert_eq!(d[offset + 1], p.packet_type());
                    prop_assert_eq!(d[offset] & 0x1f, p.count());
                    offset += len;
                    view_counts_agree(p)?;
                }
                Err(_) => ended = true,
            }
        }
        prop_assert!(ended || offset == d.len());
        prop_assert!(offset <= d.len());
    }

    /// RFC 4733 §2.3, §2.5.1.5: whole 4-octet blocks, at least one, are
    /// events, one each; anything else is not.
    #[test]
    fn events_read_whole_blocks(d in vec(any::<u8>(), 0..17)) {
        let whole = !d.is_empty() && d.len() % 4 == 0;
        prop_assert_eq!(TelephoneEvent::parse_all(&d).map(|e| e.len()).ok(), whole.then_some(d.len() / 4));
    }

    /// RFC 5761 §4: the classifier reads two octets at most.
    #[test]
    fn demux_reads_two_octets(d in prop_oneof![rtp_like(), rtcp_like()], tail in vec(any::<u8>(), 0..8)) {
        let mut longer = d.clone();
        if d.len() >= 2 {
            longer.extend_from_slice(&tail);
        }
        prop_assert_eq!(demux(&d), demux(&longer));
    }
}

/// The draws the properties above run on reach each reader's paths to a
/// value: an RTP packet with CSRCs, an extension and padding, and every
/// view, so their assertions are exercised and not only the refusals.
#[test]
fn the_near_forms_reach_every_view() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::deterministic();
    let (rtp, rtcp) = (rtp_like(), rtcp_like());
    let mut full_rtp = 0;
    let mut views = [0usize; 5];
    for _ in 0..512 {
        let d = rtp.new_tree(&mut runner).expect("a draw").current();
        if RtpPacket::parse(&d)
            .is_ok_and(|p| p.csrcs().len() > 0 && p.extension().is_some() && p.padding() > 0)
        {
            full_rtp += 1;
        }
        let d = rtcp.new_tree(&mut runner).expect("a draw").current();
        for p in rtcp::packets(&d).map_while(Result::ok) {
            let kind = match p.view() {
                Ok(RtcpView::SenderReport(_)) => 0,
                Ok(RtcpView::ReceiverReport(_)) => 1,
                Ok(RtcpView::SourceDescription(_)) => 2,
                Ok(RtcpView::Goodbye(_)) => 3,
                Ok(RtcpView::Opaque) => 4,
                Err(_) => continue,
            };
            views[kind] += 1;
        }
    }
    assert!(full_rtp > 0, "no RTP packet with CSRCs, extension and padding read");
    assert!(views.iter().all(|n| *n > 20), "views read: {views:?}");
}

/// A view read gives as many reports, chunks or sources as the count
/// states, and every value it borrows lies within the packet's body.
fn view_counts_agree(p: rtcp::RtcpPacket<'_>) -> Result<(), TestCaseError> {
    let count = usize::from(p.count());
    match p.view() {
        Ok(RtcpView::SenderReport(sr)) => {
            prop_assert_eq!(sr.reports().len(), count);
            prop_assert_eq!(p.body().len(), 24 + 24 * count + sr.extension().len());
            prop_assert!(within(p.body(), sr.extension()));
        }
        Ok(RtcpView::ReceiverReport(rr)) => {
            prop_assert_eq!(rr.reports().len(), count);
            prop_assert_eq!(p.body().len(), 4 + 24 * count + rr.extension().len());
            prop_assert!(within(p.body(), rr.extension()));
        }
        Ok(RtcpView::SourceDescription(sdes)) => {
            prop_assert_eq!(sdes.chunks().count(), count);
            let body = p.body();
            let mut at = 0;
            for chunk in sdes.chunks() {
                prop_assert_eq!(&body[at..at + 4], &chunk.ssrc().get().to_be_bytes());
                at += 4;
                for item in chunk.items() {
                    prop_assert_eq!(body[at], item.kind.code());
                    prop_assert_eq!(
                        body[at + 1],
                        u8::try_from(item.value.len()).expect("a length octet")
                    );
                    prop_assert!(at_offset(body, item.value, at + 2));
                    at += 2 + item.value.len();
                }
                let end = (at + 1).next_multiple_of(4);
                prop_assert!(
                    body[at..end].iter().all(|b| *b == 0),
                    "a null octet ends the list, null octets pad it"
                );
                at = end;
            }
            prop_assert!(
                body[at..].iter().all(|b| *b == 0),
                "null octets only after the last chunk"
            );
        }
        Ok(RtcpView::Goodbye(bye)) => {
            prop_assert_eq!(bye.sources().len(), count);
            let body = p.body();
            let mut at = 4 * count;
            if let Some(reason) = bye.reason() {
                prop_assert_eq!(body[at], u8::try_from(reason.len()).expect("a length octet"));
                prop_assert!(at_offset(body, reason, at + 1));
                at += 1 + reason.len();
            } else {
                prop_assert_eq!(body.len(), at);
            }
            prop_assert!(body[at..].iter().all(|b| *b == 0), "null octets only after the reason");
        }
        Ok(RtcpView::Opaque) | Err(_) => {}
    }
    Ok(())
}
