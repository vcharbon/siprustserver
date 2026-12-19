//! The well-formed RTCP packets the near forms start from (RFC 3550 §6.4 to
//! §6.6): each writer's packet from arbitrary fields, and the shapes no
//! writer makes: an SR or RR with a profile extension, an SDES of several
//! chunks, and any of them padded by whole words.

use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use rtp_wire::rtcp::{write_bye, write_cname, write_receiver_report, write_sender_report};
use rtp_wire::WriteError;

use crate::strategies::{report_block, sender_info, ssrc};

/// What `write` writes.
fn written(write: impl Fn(&mut [u8]) -> Result<usize, WriteError>) -> Vec<u8> {
    let mut buf = vec![0; 1024];
    let n = write(&mut buf).expect("fits");
    buf.truncate(n);
    buf
}

/// `p`'s length field restated from its bytes, whole words.
fn restate_length(p: &mut [u8]) {
    let words = u16::try_from(p.len() / 4 - 1).expect("short packet");
    p[2..4].copy_from_slice(&words.to_be_bytes());
}

/// `p` with `tail` appended to its body.
fn with_tail(mut p: Vec<u8>, tail: &[u8]) -> Vec<u8> {
    p.extend_from_slice(tail);
    restate_length(&mut p);
    p
}

/// `p` padded by `words` words, the P bit set and the count last (RFC 3550
/// §6.4.1).
fn padded(mut p: Vec<u8>, words: u8) -> Vec<u8> {
    let count = 4 * words;
    p[0] |= 0x20;
    p.extend(std::iter::repeat_n(0, usize::from(count) - 1));
    p.push(count);
    restate_length(&mut p);
    p
}

fn sender_report() -> impl Strategy<Value = Vec<u8>> {
    (ssrc(), sender_info(), vec(report_block(), 0..3))
        .prop_map(|(s, info, blocks)| written(|b| write_sender_report(s, &info, &blocks, b)))
}

fn receiver_report() -> impl Strategy<Value = Vec<u8>> {
    (ssrc(), vec(report_block(), 0..3))
        .prop_map(|(s, blocks)| written(|b| write_receiver_report(s, &blocks, b)))
}

fn cname() -> impl Strategy<Value = Vec<u8>> {
    (ssrc(), "[a-z0-9@.]{0,24}").prop_map(|(s, cname)| written(|b| write_cname(s, &cname, b)))
}

fn bye() -> impl Strategy<Value = Vec<u8>> {
    (vec(ssrc(), 0..3), option::of("[a-z ]{0,12}"))
        .prop_map(|(s, reason)| written(|b| write_bye(&s, reason.as_deref(), b)))
}

/// An SR or RR with a profile extension of 1 to 3 words after its blocks
/// (RFC 3550 §6.4.1, §6.4.2).
fn report_with_extension() -> impl Strategy<Value = Vec<u8>> {
    (
        prop_oneof![sender_report(), receiver_report()],
        (1usize..=3).prop_flat_map(|w| vec(any::<u8>(), w * 4)),
    )
        .prop_map(|(p, extension)| with_tail(p, &extension))
}

/// An SDES of 2 to 4 chunks (RFC 3550 §6.5), each a written CNAME chunk.
fn sdes_of_chunks() -> impl Strategy<Value = Vec<u8>> {
    vec(cname(), 2..=4).prop_map(|packets| {
        let count = u8::try_from(packets.len()).expect("a 5-bit count");
        let mut p = vec![0x80 | count, 202, 0, 0];
        for packet in &packets {
            p.extend_from_slice(&packet[4..]);
        }
        restate_length(&mut p);
        p
    })
}

/// A header of version 2 with any flags, count and type over a body of the
/// words its length states.
fn any_type() -> impl Strategy<Value = Vec<u8>> {
    (
        any::<u8>(),
        prop_oneof![(200u8..=207), any::<u8>()],
        (0usize..8).prop_flat_map(|w| vec(any::<u8>(), w * 4)),
    )
        .prop_map(|(flags, packet_type, body)| {
            let mut p = vec![0x80 | (flags & 0x3f), packet_type, 0, 0];
            p.extend_from_slice(&body);
            restate_length(&mut p);
            p
        })
}

/// One RTCP packet: written, of a shape no writer makes, padded, or of any
/// type.
pub fn rtcp_packet() -> impl Strategy<Value = Vec<u8>> {
    let shaped = || prop_oneof![report_with_extension(), sdes_of_chunks()];
    let unpadded = || prop_oneof![sender_report(), receiver_report(), cname(), bye(), shaped()];
    prop_oneof![
        4 => unpadded(),
        2 => shaped(),
        2 => (unpadded(), 1u8..=3).prop_map(|(p, words)| padded(p, words)),
        1 => any_type(),
    ]
}
