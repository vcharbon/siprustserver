//! A listener's tape: each G.711 packet heard, kept with its numbering and
//! its decoded samples, so that its owner can place what was heard on the
//! media clock. Off unless [`crate::ListenConfig::tape`] is set, and bounded
//! by the listener's [`Limits`]: a packet is kept whole or not at all, and
//! one past either bound is counted in [`Tape::dropped`].

use rtp_wire::{Seq, Ssrc, Timestamp};

use crate::codec::Codec;
use crate::heard::Limits;

/// One G.711 packet heard, as it arrived: its source, sequence number,
/// timestamp and the samples its payload decodes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapedPacket {
    pub ssrc: Ssrc,
    pub seq: Seq,
    pub timestamp: Timestamp,
    pub samples: Vec<i16>,
}

/// The G.711 packets a listener kept, in arrival order, whatever their
/// source; at most [`Limits::tape_packets`] of them, holding
/// [`Limits::pcm_samples`] samples at most together.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tape {
    pub packets: Vec<TapedPacket>,
    /// The samples the kept packets hold together.
    pub samples: usize,
    /// The G.711 packets heard past a bound and not kept.
    pub dropped: u64,
}

impl Tape {
    /// The packet `seq` of `ssrc` at `timestamp`, its `payload` decoded by
    /// `codec`, kept where it fits within `limits`, else counted.
    pub(crate) fn keep(
        &mut self,
        limits: Limits,
        (ssrc, seq, timestamp): (Ssrc, Seq, Timestamp),
        codec: Codec,
        payload: &[u8],
    ) {
        let room = limits.pcm_samples.saturating_sub(self.samples);
        let fits = self.packets.len() < limits.tape_packets && payload.len() <= room;
        if !fits {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let mut samples = Vec::with_capacity(payload.len());
        codec.decode_into(payload, &mut samples);
        self.samples = self.samples.saturating_add(samples.len());
        self.packets.push(TapedPacket { ssrc, seq, timestamp, samples });
    }
}
