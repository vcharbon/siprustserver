//! What a packet out of an element must equal a packet in by.

use rtp_trace::{MediaRecord, Packet};

/// Every field a record keeps of a datagram, its payload's length and hash
/// included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Key {
    form: u8,
    source: u32,
    seq: u16,
    timestamp: u32,
    payload_type: u8,
    marker: bool,
    len: u16,
    padding: u8,
    hash: u64,
}

impl Key {
    pub(crate) fn of(record: &MediaRecord) -> Self {
        let hash = record.seen.hash.get();
        let none = Key {
            form: 0,
            source: 0,
            seq: 0,
            timestamp: 0,
            payload_type: 0,
            marker: false,
            len: 0,
            padding: 0,
            hash,
        };
        match record.seen.packet {
            Packet::Rtp(rtp) => Key {
                form: 1,
                source: rtp.ssrc.get(),
                seq: rtp.seq.get(),
                timestamp: rtp.timestamp.get(),
                payload_type: rtp.payload_type.get(),
                marker: rtp.marker,
                len: rtp.payload_len,
                padding: rtp.padding,
                hash,
            },
            Packet::Rtcp(rtcp) => Key {
                form: 2,
                source: rtcp.sender.map(|s| s.get()).unwrap_or_default(),
                payload_type: rtcp.first_type,
                len: u16::from(rtcp.packets),
                ..none
            },
            Packet::Unreadable { len } => Key { form: 3, len, ..none },
        }
    }

    /// The RTP numbering of the packet, by which a packet out that equals
    /// no packet in is told altered from invented.
    pub(crate) fn number(self) -> Option<(u32, u16)> {
        (self.form == 1).then_some((self.source, self.seq))
    }

    /// The source the datagram names, `None` for an unreadable one.
    pub(crate) fn ssrc(self) -> Option<rtp_wire::Ssrc> {
        (self.form != 3).then(|| rtp_wire::Ssrc::new(self.source))
    }

    /// The datagram in a few words, as a fact starts: `sequence 1042 of
    /// SSRC 0x0000000a`, or `a datagram`.
    pub(crate) fn named(self) -> String {
        match self.number() {
            Some((ssrc, seq)) => format!("sequence {seq} of SSRC {ssrc:#010x}"),
            None => "a datagram".to_string(),
        }
    }
}
