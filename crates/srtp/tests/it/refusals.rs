//! Each refusal by its name, for every suite; after it the next good packet
//! is taken, and what the refused one claimed changed nothing.

use srtp::{
    Lifetime, Protector, Refusal, ShortProtector, Suite, Unprotector, MAX_PACKET_LEN,
    REPLAY_WINDOW, SHORT_WINDOW,
};

use crate::common::{
    ends, key, one_source, protected_rtcp, protected_rtp, rtcp, rtp, sources, unprotected_rtcp,
    unprotected_rtp,
};

const A: u32 = 0x5555_0001;
const B: u32 = 0x5555_0002;
const C: u32 = 0x5555_0003;

/// `packet` with one bit of its last byte turned: a bit of the tag, or of the
/// index of an AES-GCM SRTCP packet.
fn forged(packet: &[u8]) -> Vec<u8> {
    let mut packet = packet.to_vec();
    *packet.last_mut().expect("not empty") ^= 1;
    packet
}

#[test]
fn a_used_index_is_refused_whatever_the_packet() {
    for suite in Suite::ALL {
        let (mut sender, _) = ends(suite, 1);
        assert!(protected_rtp(&mut sender, &rtp(A, 10)).is_ok());
        assert_eq!(protected_rtp(&mut sender, &rtp(A, 10)), Err(Refusal::Repeated));
        let mut another = rtp(A, 10);
        another[20] ^= 0xff;
        assert_eq!(protected_rtp(&mut sender, &another), Err(Refusal::Repeated));
        assert!(protected_rtp(&mut sender, &rtp(A, 12)).is_ok());
        assert_eq!(protected_rtp(&mut sender, &rtp(A, 10)), Err(Refusal::Repeated));
        assert!(protected_rtp(&mut sender, &rtp(A, 11)).is_ok(), "late, and never used");
    }
}

#[test]
fn an_index_behind_the_window_is_refused_both_ways() {
    let window = u16::try_from(REPLAY_WINDOW).expect("a short window");
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        let (mut early, _) = ends(suite, 1);
        let last = protected_rtp(&mut sender, &rtp(A, 5000)).expect("protected");
        assert!(unprotected_rtp(&mut receiver, &last).is_ok());

        let behind = 5000 - window;
        assert_eq!(protected_rtp(&mut sender, &rtp(A, behind)), Err(Refusal::TooOld));
        let old = protected_rtp(&mut early, &rtp(A, behind)).expect("protected");
        assert_eq!(unprotected_rtp(&mut receiver, &old), Err(Refusal::TooOld));

        let edge = protected_rtp(&mut sender, &rtp(A, behind + 1)).expect("the window's last");
        assert_eq!(unprotected_rtp(&mut receiver, &edge), Ok(rtp(A, behind + 1)));
    }
}

/// A short window refuses one behind its last, and seals its last once.
#[test]
fn an_index_behind_a_short_window_is_refused() {
    let behind = 5000 - u16::try_from(SHORT_WINDOW).expect("a short window");
    for suite in Suite::ALL {
        let mut sender = ShortProtector::new(key(suite, 1), one_source());
        let mut protected = |seq| {
            let mut buffer = rtp(A, seq);
            let len = buffer.len();
            buffer.resize(len + sender.rtp_overhead(), 0);
            sender.protect_rtp(&mut buffer, len).map(|_| ())
        };
        assert_eq!(protected(5000), Ok(()));
        assert_eq!(protected(behind), Err(Refusal::TooOld));
        assert_eq!(protected(behind + 1), Ok(()));
        assert_eq!(protected(behind + 1), Err(Refusal::Repeated));
    }
}

/// A number that would be before the first of its source has no rollover
/// counter: 65535 after a first 0.
#[test]
fn a_packet_before_the_first_counter_is_refused() {
    for suite in Suite::ALL {
        let (mut sender, _) = ends(suite, 1);
        assert!(protected_rtp(&mut sender, &rtp(A, 0)).is_ok());
        assert_eq!(protected_rtp(&mut sender, &rtp(A, 65535)), Err(Refusal::TooOld));
        assert!(protected_rtp(&mut sender, &rtp(A, 1)).is_ok());
    }
}

#[test]
fn a_replay_is_refused() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        for seq in 1..=3 {
            let packet = protected_rtp(&mut sender, &rtp(A, seq)).expect("protected");
            assert_eq!(unprotected_rtp(&mut receiver, &packet), Ok(rtp(A, seq)));
            assert_eq!(unprotected_rtp(&mut receiver, &packet), Err(Refusal::Repeated));
            let packet = protected_rtcp(&mut sender, &rtcp(A)).expect("protected");
            assert_eq!(unprotected_rtcp(&mut receiver, &packet), Ok(rtcp(A)));
            assert_eq!(unprotected_rtcp(&mut receiver, &packet), Err(Refusal::Repeated));
        }
    }
}

/// A forged packet far ahead moves neither the rollover counter nor the
/// window: the indices it would have passed over are still taken.
#[test]
fn a_forged_packet_moves_no_counter() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        let mut packets = [60_000, 60_001, 60_002, 10_000]
            .map(|seq| protected_rtp(&mut sender, &rtp(A, seq)).expect("protected"));
        assert!(unprotected_rtp(&mut receiver, &packets[0]).is_ok());
        let ahead = forged(&packets[3]);
        assert_eq!(unprotected_rtp(&mut receiver, &ahead), Err(Refusal::AuthenticationFailed));
        let next = forged(&packets[1]);
        assert_eq!(unprotected_rtp(&mut receiver, &next), Err(Refusal::AuthenticationFailed));
        packets.rotate_left(1);
        for packet in &packets[..3] {
            assert!(unprotected_rtp(&mut receiver, packet).is_ok());
        }
    }
}

/// The index of an SRTCP packet is authenticated: another one is refused
/// and not recorded.
#[test]
fn a_forged_srtcp_index_is_not_recorded() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        let packets: Vec<_> =
            (0..3).map(|_| protected_rtcp(&mut sender, &rtcp(A)).expect("protected")).collect();
        let word = match suite {
            Suite::AesCm128HmacSha1_80 => packets[0].len() - 14,
            Suite::AeadAes128Gcm | Suite::AeadAes256Gcm => packets[0].len() - 4,
        };
        assert_eq!(packets[2][word..word + 4], [0x80, 0, 0, 2]);
        let mut ahead = packets[0].clone();
        ahead[word + 1] = 0x7f;
        assert_eq!(unprotected_rtcp(&mut receiver, &ahead), Err(Refusal::AuthenticationFailed));
        let mut in_clear = packets[0].clone();
        in_clear[word] = 0;
        assert_eq!(unprotected_rtcp(&mut receiver, &in_clear), Err(Refusal::Unencrypted));
        for packet in &packets {
            assert_eq!(unprotected_rtcp(&mut receiver, packet), Ok(rtcp(A)));
        }
    }
}

/// RFC 7714 §17.4: an authentic SRTCP packet sent unencrypted.
#[test]
fn an_unencrypted_srtcp_packet_is_refused() {
    let (_, mut receiver) = ends(Suite::AeadAes256Gcm, 1);
    let packet = crate::common::hex(
        "81c8000d4d6172734e5450314e545032525450200000042a0000e9304c756e61\
         deadbeefdeadbeefdeadbeefdeadbeefdeadbeef91db4afbfeee5a978fab4393ed2615fe000005d4",
    );
    assert_eq!(unprotected_rtcp(&mut receiver, &packet), Err(Refusal::Unencrypted));
}

/// Places go to authentic packets alone, SRTP and SRTCP sharing them, and a
/// full table keeps those it holds.
#[test]
fn a_new_source_past_the_bound_is_refused() {
    for suite in Suite::ALL {
        let (mut sender, _) = ends(suite, 3);
        let mut receiver = Unprotector::new(key(suite, 1), sources(2));
        let first = protected_rtp(&mut sender, &rtp(A, 1)).expect("protected");
        let second = protected_rtcp(&mut sender, &rtcp(B)).expect("protected");
        let third = protected_rtp(&mut sender, &rtp(C, 1)).expect("protected");
        for forgery in [&first, &third] {
            let refused = unprotected_rtp(&mut receiver, &forged(forgery));
            assert_eq!(refused, Err(Refusal::AuthenticationFailed));
        }
        assert!(unprotected_rtp(&mut receiver, &first).is_ok());
        assert!(unprotected_rtcp(&mut receiver, &second).is_ok());
        assert_eq!(unprotected_rtp(&mut receiver, &third), Err(Refusal::TooManySources));
        assert_eq!(unprotected_rtp(&mut receiver, &first), Err(Refusal::Repeated));
        let next = protected_rtp(&mut sender, &rtp(A, 2)).expect("protected");
        assert_eq!(unprotected_rtp(&mut receiver, &next), Ok(rtp(A, 2)));

        let mut bounded = Protector::new(key(suite, 1), one_source());
        assert!(protected_rtp(&mut bounded, &rtp(A, 1)).is_ok());
        assert_eq!(protected_rtp(&mut bounded, &rtp(B, 1)), Err(Refusal::TooManySources));
        assert_eq!(protected_rtcp(&mut bounded, &rtcp(B)), Err(Refusal::TooManySources));
        assert!(protected_rtcp(&mut bounded, &rtcp(A)).is_ok());
    }
}

/// RFC 4568 §6.1: fewer SRTP packets than the lifetime, and none accepted
/// after it, over all the sources of the key.
#[test]
fn a_key_is_retired_at_its_lifetime() {
    let lifetime = Lifetime::new(4).expect("not 0");
    for suite in Suite::ALL {
        let (mut unbounded, _) = ends(suite, 2);
        let mut sender = Protector::new(key(suite, 1).with_lifetime(lifetime), sources(2));
        let mut receiver = Unprotector::new(key(suite, 1).with_lifetime(lifetime), sources(2));
        let mut left = Vec::new();
        for packet in [rtp(A, 1), rtp(B, 7), rtp(A, 2)] {
            let made = protected_rtp(&mut sender, &packet).expect("within the lifetime");
            assert_eq!(protected_rtp(&mut unbounded, &packet), Ok(made.clone()));
            assert_eq!(
                unprotected_rtp(&mut receiver, &forged(&made)),
                Err(Refusal::AuthenticationFailed)
            );
            assert_eq!(unprotected_rtp(&mut receiver, &made), Ok(packet));
            assert_eq!(sender.packets_left(), receiver.packets_left());
            left.push(sender.packets_left().srtp);
        }
        assert_eq!(left, [2, 1, 0]);
        assert_eq!((sender.sources_held(), receiver.sources_held()), (2, 2));
        assert_eq!(protected_rtp(&mut sender, &rtp(A, 3)), Err(Refusal::KeyExhausted));
        let fourth = protected_rtp(&mut unbounded, &rtp(A, 3)).expect("no lifetime");
        assert_eq!(unprotected_rtp(&mut receiver, &fourth), Err(Refusal::KeyExhausted));
    }
}

#[test]
fn a_length_no_packet_has_is_refused() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        let tag = suite.rtp_overhead();
        for len in [0, tag - 1] {
            let short = vec![0x80; len];
            assert_eq!(unprotected_rtp(&mut receiver, &short), Err(Refusal::TooShort { len }));
        }
        let shortest = 8 + suite.rtcp_overhead();
        for len in [0, 7, shortest - 1] {
            let mut short = rtcp(A);
            short.resize(len, 0);
            assert_eq!(unprotected_rtcp(&mut receiver, &short), Err(Refusal::TooShort { len }));
        }
        let half = &rtcp(A)[..7];
        assert_eq!(protected_rtcp(&mut sender, half), Err(Refusal::TooShort { len: 7 }));

        let long = vec![0x80; MAX_PACKET_LEN + 1];
        let len = long.len();
        assert_eq!(unprotected_rtp(&mut receiver, &long), Err(Refusal::TooLong { len }));
        assert_eq!(unprotected_rtcp(&mut receiver, &long), Err(Refusal::TooLong { len }));
        let mut full = rtp(A, 1);
        full.resize(MAX_PACKET_LEN - tag + 1, 0);
        assert_eq!(protected_rtp(&mut sender, &full), Err(Refusal::TooLong { len }));
        full.pop();
        let made = protected_rtp(&mut sender, &full).expect("the longest packet");
        assert_eq!(made.len(), MAX_PACKET_LEN);
        assert_eq!(unprotected_rtp(&mut receiver, &made), Ok(full));
    }
}

#[test]
fn a_buffer_without_room_for_the_tag_is_refused() {
    for suite in Suite::ALL {
        let (mut sender, _) = ends(suite, 1);
        let packet = rtp(A, 1);
        let needed = packet.len() + suite.rtp_overhead();
        let mut buffer = packet.clone();
        buffer.resize(needed - 1, 0);
        let refused = sender.protect_rtp(&mut buffer, packet.len()).map(<[u8]>::len);
        assert_eq!(refused, Err(Refusal::BufferTooSmall { needed }));
        assert_eq!(buffer[..packet.len()], packet);
        let past_the_buffer = sender.protect_rtp(&mut buffer, usize::MAX).map(<[u8]>::len);
        assert_eq!(past_the_buffer, Err(Refusal::TooLong { len: usize::MAX }));
        assert!(protected_rtp(&mut sender, &packet).is_ok(), "its index was not spent");

        let packet = rtcp(A);
        let needed = packet.len() + suite.rtcp_overhead();
        let mut buffer = packet.clone();
        let refused = sender.protect_rtcp(&mut buffer, packet.len()).map(<[u8]>::len);
        assert_eq!(refused, Err(Refusal::BufferTooSmall { needed }));
        assert_eq!(protected_rtcp(&mut sender, &packet).expect("protected").len(), needed);
    }
}

/// The lengths a header states are held to the bytes before the tag, never
/// to the tag's own.
#[test]
fn a_header_past_the_packets_end_is_refused() {
    use rtp_wire::RtpError;
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        let mut csrcs = rtp(A, 1);
        csrcs[0] = 0x86;
        let past = Refusal::Header(RtpError::CsrcPastEnd { count: 6, available: 20 });
        assert_eq!(protected_rtp(&mut sender, &csrcs), Err(past));
        csrcs.resize(csrcs.len() + suite.rtp_overhead(), 0);
        assert_eq!(unprotected_rtp(&mut receiver, &csrcs), Err(past));

        let mut extension = rtp(A, 1);
        extension[0] = 0x90;
        extension[12..16].copy_from_slice(&[0xbe, 0xde, 0, 5]);
        let past = Refusal::Header(RtpError::ExtensionPastEnd { words: 5, available: 16 });
        assert_eq!(protected_rtp(&mut sender, &extension), Err(past));
        extension.resize(extension.len() + suite.rtp_overhead(), 0);
        assert_eq!(unprotected_rtp(&mut receiver, &extension), Err(past));

        let version = Refusal::Header(RtpError::Version(1));
        assert_eq!(protected_rtp(&mut sender, &[0x40; 40]), Err(version));
        assert_eq!(protected_rtcp(&mut sender, &rtp(A, 1)), Err(Refusal::NotRtcp));
        let mut not_rtcp = rtp(A, 1);
        not_rtcp.resize(60, 0);
        assert_eq!(unprotected_rtcp(&mut receiver, &not_rtcp), Err(Refusal::NotRtcp));

        let good = protected_rtp(&mut sender, &rtp(A, 1)).expect("protected");
        assert_eq!(unprotected_rtp(&mut receiver, &good), Ok(rtp(A, 1)));
    }
}

/// A receiver looks for a source it never heard at counter 0, then at counter 1
/// for a number under 2^15, and nowhere else: the limit the crate states.
#[test]
fn a_source_first_heard_long_after_a_wrap_is_refused() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        let [_, _, low, high, last, twice] = [40_000, 5_000, 32_767, 32_768, 65_535, 0]
            .map(|seq| protected_rtp(&mut sender, &rtp(A, seq)).expect("protected"));
        for late in [&high, &twice, &forged(&low)] {
            let refused = unprotected_rtp(&mut receiver, late);
            assert_eq!(refused, Err(Refusal::AuthenticationFailed));
        }
        assert_eq!(receiver.sources_held(), 0);
        for packet in [low, high, last, twice] {
            assert!(unprotected_rtp(&mut receiver, &packet).is_ok());
        }
    }
}

/// Once a source has a packet taken, its index is estimated and tried once: a
/// number under 2^15 at another counter is refused.
#[test]
fn a_source_heard_is_tried_at_one_index() {
    for suite in Suite::ALL {
        let (mut sender, mut receiver) = ends(suite, 1);
        let (mut early, _) = ends(suite, 1);
        let packet = protected_rtp(&mut sender, &rtp(A, 40_000)).expect("protected");
        assert!(unprotected_rtp(&mut receiver, &packet).is_ok());
        let at_0 = protected_rtp(&mut early, &rtp(A, 100)).expect("protected");
        assert_eq!(unprotected_rtp(&mut receiver, &at_0), Err(Refusal::AuthenticationFailed));

        let (mut sender, mut receiver) = ends(suite, 1);
        let [first, _, _, at_1] = [100, 30_000, 60_000, 200]
            .map(|seq| protected_rtp(&mut sender, &rtp(A, seq)).expect("protected"));
        assert!(unprotected_rtp(&mut receiver, &first).is_ok());
        assert_eq!(unprotected_rtp(&mut receiver, &at_1), Err(Refusal::AuthenticationFailed));
    }
}
