//! A packet in clear and one under SRTP told apart by what the leg's codec
//! puts in a packet, G.729's ten octets a frame as G.711's eighty.

use media_harness::player::Codec;
use pivot_interpreter::Dir;
use pivot_schema::bundle::Failure;
use scenario_harness::ListenerQuality;
use srtp::{Protector, Suite};

use super::end_tests::*;
use super::SrtpFigures;
use crate::media::director::LegRun;
use crate::media::fold::tests::{answer, invite, sdp};

/// Each codec at a packet time, and the octets it puts in a packet.
const FRAMED: [(Codec, u16, usize); 6] = [
    (Codec::G729Opaque, 10, 10),
    (Codec::G729Opaque, 20, 20),
    (Codec::G729Opaque, 30, 30),
    (Codec::Pcmu, 5, 40),
    (Codec::Pcma, 20, 160),
    (Codec::Pcmu, 30, 240),
];

/// The packet number `seq` of `octets` of `codec`.
fn framed((codec, _, octets): (Codec, u16, usize), seq: u16) -> Vec<u8> {
    let mut packet = packet(0xB, seq);
    packet[1] = codec.payload_number();
    packet.truncate(12);
    packet.resize(12 + octets, 0);
    packet
}

async fn fails_as(end: End) -> Vec<String> {
    let (run, trace) = end.ended().await;
    named(&failures(&run, &trace))
}

/// One packet in clear among those under the key fails the cell, and one
/// under another key does not.
#[tokio::test(start_paused = true)]
async fn one_packet_of_any_codec_in_clear_fails_the_cell() {
    for (of, suite) in FRAMED.into_iter().flat_map(|of| Suite::ALL.map(|suite| (of, suite))) {
        for in_clear in [true, false] {
            let end = End::playing(Some(&[suite]), (of.0, of.1)).await;
            end.offers();
            end.answered(1, &stated(&crypto("1", &key(suite, 7))));
            let mut by = Protector::new(key(suite, 7), places());
            let whole: Vec<_> = (1..=5).map(|seq| protected(&mut by, &framed(of, seq))).collect();
            let mut other = Protector::new(key(suite, 8), places());
            let last = framed(of, 6);
            let last = if in_clear { last } else { protected(&mut other, &last) };
            end.sent(whole.into_iter().chain([last])).await;
            let expected = if in_clear { &["media-not-secured"][..] } else { &[] };
            assert_eq!(fails_as(end).await, expected, "{of:?} {} {in_clear}", suite.name());
        }
    }
}

/// A call of RTP on this leg and SRTP on the other, `packets` of the other's
/// SRTP handed to this one, and what fails beside `lost`.
async fn handed(
    of: (Codec, u16, usize),
    suite: Suite,
    packets: u16,
    lost: &[Failure],
) -> Vec<String> {
    let end = End::playing(None, (of.0, of.1)).await;
    end.crosses(Dir::In, &invite(1, false, &sdp(SYSTEM, "0 8 18", "")));
    end.crosses(Dir::Out, &answer(200, "1 INVITE", &sdp(PARTY, "0 8 18", "")));
    let mut by = Protector::new(key(suite, 7), places());
    end.sent((1..=packets).map(|seq| protected(&mut by, &framed(of, seq)))).await;
    let (run, trace) = end.ended().await;
    let mut other = LegRun { srtp: Some(SrtpFigures::default()), ..run.clone() };
    other.plan.leg = "B".into();
    named(&super::failures(&trace, &[run, other], lost, ListenerQuality::DEFAULT))
}

#[tokio::test(start_paused = true)]
async fn srtp_of_any_codec_that_reaches_a_party_of_rtp_is_named() {
    for (of, suite) in FRAMED.into_iter().flat_map(|of| Suite::ALL.map(|suite| (of, suite))) {
        let named = handed(of, suite, 600 / of.1, &[]).await;
        assert_eq!(named, ["media-still-secured"], "{of:?} {}", suite.name());
    }
}

/// Fewer than a listener may miss are named where a stream to the party is
/// lost besides, and only there.
#[tokio::test(start_paused = true)]
async fn a_little_srtp_is_named_beside_a_stream_lost_to_its_party() {
    let lost_to = |leg: &str| Failure::MediaLost {
        stream: 0,
        from_leg: "B".into(),
        to_leg: Some(leg.into()),
        at_start: true,
        lost_ms: 600,
        fails_past_ms: 500,
    };
    let of = FRAMED[4];
    for (packets, lost, is_named) in [
        (3, vec![lost_to("A")], true),
        (3, vec![lost_to("B")], false),
        (3, vec![], false),
        (0, vec![lost_to("A")], false),
    ] {
        let named = handed(of, Suite::AeadAes128Gcm, packets, &lost).await;
        assert_eq!(named.len(), usize::from(is_named), "{packets} {lost:?}: {named:?}");
    }
}
