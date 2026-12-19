//! RTP told from RTCP on one port (RFC 5761 §4).

use crate::rtp::{VERSION_2, VERSION_MASK};

/// The second octets of RTCP on a port it shares with RTP: the RTCP packet
/// types 192 to 223, which an RTP header shows only as a payload type of
/// 64 to 95 with the marker set, and RFC 5761 §4 forbids those payload
/// types on such a port.
const RTCP_SECOND_OCTETS: core::ops::RangeInclusive<u8> = 192..=223;

/// What a datagram on a port RTP and RTCP share is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Demux {
    Rtp,
    Rtcp,
    /// Fewer than 2 octets, or a first octet of another version than 2:
    /// neither, such as the STUN or DTLS of RFC 7983 on a bundled port.
    Neither,
}

/// What `datagram` is, by its version and its second octet (RFC 5761 §4).
/// It reads no further: the packet's own reader checks the rest.
pub fn demux(datagram: &[u8]) -> Demux {
    match datagram {
        [first, second, ..] if first & VERSION_MASK == VERSION_2 => {
            if RTCP_SECOND_OCTETS.contains(second) {
                Demux::Rtcp
            } else {
                Demux::Rtp
            }
        }
        _ => Demux::Neither,
    }
}
