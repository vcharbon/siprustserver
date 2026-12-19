//! RTCP written then read: a compound packet of an SR, an RR, an SDES
//! CNAME and a BYE, each written into the rest of one buffer, walks back to
//! the fields each writer was given (RFC 3550 §6.1, §6.4 to §6.6).

use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use rtp_wire::rtcp::{
    self, write_bye, write_cname, write_receiver_report, write_sender_report, ReportBlock,
    RtcpView, SenderInfo,
};
use rtp_wire::Ssrc;

use crate::strategies::{report_block, sender_info, ssrc, text};

#[derive(Debug, Clone)]
struct Compound {
    sr: (Ssrc, SenderInfo, Vec<ReportBlock>),
    rr: (Ssrc, Vec<ReportBlock>),
    cname: (Ssrc, String),
    bye: (Vec<Ssrc>, Option<String>),
}

fn compound() -> impl Strategy<Value = Compound> {
    (
        (ssrc(), sender_info(), vec(report_block(), 0..=31)),
        (ssrc(), vec(report_block(), 0..=31)),
        (ssrc(), text()),
        (vec(ssrc(), 0..=31), option::of(text())),
    )
        .prop_map(|(sr, rr, cname, bye)| Compound { sr, rr, cname, bye })
}

/// Writes `c` into `buf`, packet after packet; the length of each.
fn write(c: &Compound, buf: &mut [u8]) -> Vec<usize> {
    let mut lens = Vec::new();
    let mut at = 0;
    let mut step = |f: &dyn Fn(&mut [u8]) -> usize| {
        let n = f(&mut buf[at..]);
        at += n;
        lens.push(n);
    };
    step(&|b| write_sender_report(c.sr.0, &c.sr.1, &c.sr.2, b).expect("fits"));
    step(&|b| write_receiver_report(c.rr.0, &c.rr.1, b).expect("fits"));
    step(&|b| write_cname(c.cname.0, &c.cname.1, b).expect("fits"));
    step(&|b| write_bye(&c.bye.0, c.bye.1.as_deref(), b).expect("fits"));
    lens
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn written_compound_walks_back(c in compound()) {
        let mut buf = vec![0xee; 4096];
        let lens = write(&c, &mut buf);
        let total: usize = lens.iter().sum();
        prop_assert!(lens.iter().all(|n| n % 4 == 0));
        let d = &buf[..total];
        let packets: Vec<_> = rtcp::packets(d).collect::<Result<_, _>>().expect("walks");
        prop_assert_eq!(packets.len(), 4);
        prop_assert!(packets.iter().all(|p| p.padding() == 0));

        let RtcpView::SenderReport(sr) = packets[0].view().expect("an SR") else {
            return Err(TestCaseError::fail("not an SR"));
        };
        prop_assert_eq!(sr.ssrc(), c.sr.0);
        prop_assert_eq!(sr.sender(), c.sr.1);
        prop_assert_eq!(sr.reports().collect::<Vec<_>>(), c.sr.2.clone());
        prop_assert!(sr.extension().is_empty());

        let RtcpView::ReceiverReport(rr) = packets[1].view().expect("an RR") else {
            return Err(TestCaseError::fail("not an RR"));
        };
        prop_assert_eq!(rr.ssrc(), c.rr.0);
        prop_assert_eq!(rr.reports().collect::<Vec<_>>(), c.rr.1.clone());

        let RtcpView::SourceDescription(sdes) = packets[2].view().expect("an SDES") else {
            return Err(TestCaseError::fail("not an SDES"));
        };
        let chunks: Vec<_> = sdes.chunks().collect();
        prop_assert_eq!(chunks.len(), 1);
        prop_assert_eq!(chunks[0].ssrc(), c.cname.0);
        prop_assert_eq!(chunks[0].cname(), Some(c.cname.1.as_bytes()));
        prop_assert_eq!(chunks[0].items().count(), 1);

        let RtcpView::Goodbye(bye) = packets[3].view().expect("a BYE") else {
            return Err(TestCaseError::fail("not a BYE"));
        };
        prop_assert_eq!(bye.sources().collect::<Vec<_>>(), c.bye.0.clone());
        prop_assert_eq!(bye.reason(), c.bye.1.as_deref().map(str::as_bytes));
        prop_assert!(buf[total..].iter().all(|b| *b == 0xee), "nothing written past the packets");
    }
}

/// RFC 3550 appendix A.3: a cumulative loss past the 24 signed bits is
/// clamped, not wrapped.
#[test]
fn rfc3550_a3_cumulative_loss_is_clamped() {
    let block = |cumulative_lost| ReportBlock {
        ssrc: Ssrc::new(1),
        fraction_lost: 0,
        cumulative_lost,
        extended_highest_seq: 0,
        jitter: 0,
        last_sr: 0,
        delay_since_last_sr: 0,
    };
    let mut buf = [0; 64];
    let n = write_receiver_report(Ssrc::new(2), &[block(0x100_0000), block(-0x90_0000)], &mut buf)
        .expect("fits");
    assert_eq!(&buf[13..16], &[0x7f, 0xff, 0xff]);
    assert_eq!(&buf[37..40], &[0x80, 0x00, 0x00]);
    let packets: Vec<_> = rtcp::packets(&buf[..n]).collect();
    let RtcpView::ReceiverReport(rr) =
        packets[0].as_ref().expect("a packet").view().expect("an RR")
    else {
        panic!("an RR")
    };
    let lost: Vec<i32> = rr.reports().map(|b| b.cumulative_lost).collect();
    assert_eq!(lost, [0x7f_ffff, -0x80_0000]);
}

/// RFC 3550 §6.5: a CNAME list padded with 1 to 4 null octets to the next
/// 32-bit boundary.
#[test]
fn rfc3550_6_5_cname_padding_by_length() {
    for (cname, len) in [("", 12), ("a", 12), ("ab", 16), ("abc", 16), ("abcdef", 20)] {
        let mut buf = [0xff; 32];
        let n = write_cname(Ssrc::new(1), cname, &mut buf).expect("fits");
        assert_eq!(n, len, "{cname:?}");
        assert_eq!(buf[10 + cname.len()], 0, "{cname:?} ends with a null octet");
        assert!(buf[10 + cname.len()..n].iter().all(|b| *b == 0));
    }
}
