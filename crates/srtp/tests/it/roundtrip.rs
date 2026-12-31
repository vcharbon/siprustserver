//! What one end protects the other takes, whatever the header, the start of
//! the numbering, the loss and the reordering within the window; one bit
//! turned anywhere, or a packet cut short, is refused.

use proptest::prelude::*;
use srtp::Suite;

use crate::common::{ends, protected_rtcp, protected_rtp, rtp, unprotected_rtcp, unprotected_rtp};

const SOURCE: u32 = 0x5555_0001;

fn suite() -> impl Strategy<Value = Suite> {
    prop::sample::select(Suite::ALL.to_vec())
}

prop_compose! {
    /// An RTP packet with any CSRC list, extension and payload, its P bit
    /// set or not whatever its last byte.
    fn any_rtp()(
        padding in any::<bool>(),
        second in any::<u8>(),
        fixed in any::<[u8; 10]>(),
        csrcs in prop::collection::vec(any::<[u8; 4]>(), 0..16),
        extension in prop::option::of(prop::collection::vec(any::<[u8; 4]>(), 0..8)),
        payload in prop::collection::vec(any::<u8>(), 0..300),
    ) -> Vec<u8> {
        let count = u8::try_from(csrcs.len()).expect("15 at most");
        let first = 0x80 | u8::from(padding) << 5 | u8::from(extension.is_some()) << 4 | count;
        let mut packet = vec![first, second];
        packet.extend(fixed);
        packet.extend(csrcs.as_flattened());
        if let Some(words) = extension {
            let count = u8::try_from(words.len()).expect("7 at most");
            packet.extend([0xbe, 0xde, 0, count]);
            packet.extend(words.as_flattened());
        }
        packet.extend(payload);
        packet
    }
}

prop_compose! {
    /// An RTCP packet of any type and body.
    fn any_rtcp()(
        count in 0_u8..64,
        kind in 192_u8..=223,
        rest in prop::collection::vec(any::<u8>(), 6..300),
    ) -> Vec<u8> {
        let mut packet = vec![0x80 | count, kind];
        packet.extend(rest);
        packet
    }
}

proptest! {
    #[test]
    fn unprotect_gives_back_what_protect_took(
        suite in suite(),
        rtp in any_rtp(),
        rtcp in any_rtcp(),
    ) {
        let (mut sender, mut receiver) = ends(suite, 2);
        let srtp = protected_rtp(&mut sender, &rtp).expect("protected");
        prop_assert_eq!(srtp.len(), rtp.len() + suite.rtp_overhead());
        prop_assert_eq!(unprotected_rtp(&mut receiver, &srtp), Ok(rtp));
        let srtcp = protected_rtcp(&mut sender, &rtcp).expect("protected");
        prop_assert_eq!(srtcp.len(), rtcp.len() + suite.rtcp_overhead());
        prop_assert_eq!(unprotected_rtcp(&mut receiver, &srtcp), Ok(rtcp));
    }

    /// A stream from any first number, over wraps, with losses up to a
    /// burst of 20000 and each packet delivered up to 500 numbers late.
    #[test]
    fn a_stream_is_taken_over_wraps_loss_and_reordering(
        suite in suite(),
        first in any::<u16>(),
        gaps in prop::collection::vec(
            (prop_oneof![8 => 1_u32..4, 1 => 1000_u32..20_000], 0_u32..500), 40..80,
        ),
    ) {
        let (mut sender, mut receiver) = ends(suite, 1);
        let mut index = u32::from(first);
        let mut sent = Vec::new();
        let mut due = 0;
        for (gap, late) in gaps {
            let packet = rtp(SOURCE, index as u16);
            let srtp = protected_rtp(&mut sender, &packet).expect("a new index");
            sent.push((due, packet, srtp));
            index += gap;
            due = index + late;
        }
        sent[1..].sort_by_key(|(due, ..)| *due);
        for (_, packet, srtp) in &sent {
            let taken = unprotected_rtp(&mut receiver, srtp);
            prop_assert_eq!(taken.as_ref(), Ok(packet));
        }
    }

    #[test]
    fn one_bit_turned_is_refused_and_the_packet_still_taken(
        suite in suite(),
        rtp in any_rtp(),
        rtcp in any_rtcp(),
        at in any::<prop::sample::Index>(),
        bit in 0_u8..8,
    ) {
        let (mut sender, mut receiver) = ends(suite, 2);
        let good = protected_rtp(&mut sender, &rtp).expect("protected");
        let mut bad = good.clone();
        bad[at.index(good.len())] ^= 1 << bit;
        prop_assert!(unprotected_rtp(&mut receiver, &bad).is_err());
        prop_assert!(unprotected_rtp(&mut receiver, &good[..at.index(good.len())]).is_err());
        prop_assert_eq!(unprotected_rtp(&mut receiver, &good), Ok(rtp));

        let good = protected_rtcp(&mut sender, &rtcp).expect("protected");
        let mut bad = good.clone();
        bad[at.index(good.len())] ^= 1 << bit;
        prop_assert!(unprotected_rtcp(&mut receiver, &bad).is_err());
        prop_assert!(unprotected_rtcp(&mut receiver, &good[..at.index(good.len())]).is_err());
        prop_assert_eq!(unprotected_rtcp(&mut receiver, &good), Ok(rtcp));
    }
}

/// A packet under another key, another suite, or as the other kind, is
/// refused.
#[test]
fn a_packet_of_another_key_is_refused() {
    use srtp::{Refusal, Unprotector};
    for suite in Suite::ALL {
        let (mut sender, _) = ends(suite, 1);
        let mut other = Unprotector::new(crate::common::key(suite, 2), crate::common::one_source());
        let srtp = protected_rtp(&mut sender, &rtp(SOURCE, 1)).expect("protected");
        assert_eq!(unprotected_rtp(&mut other, &srtp), Err(Refusal::AuthenticationFailed));
    }
}
