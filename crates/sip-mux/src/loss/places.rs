//! The fault model's draws, each a function of the endpoint's seed and the
//! datagram's place in the endpoint's flow, never of the order in which
//! datagrams of different kinds cross: a call placed again from its seed meets
//! the same faults, though a real network and its timers order it otherwise.

use std::collections::HashMap;
use std::sync::Mutex;

use sip_message::sniff::Identity;

use crate::datagram::key_of;

/// The CSeq numbers seen of one kind of datagram, in order, each with its
/// copies so far.
type Seen = Vec<(Option<u32>, u32)>;

/// Draws of probability `rate`, one per datagram told.
pub(super) struct PlaceDraws {
    rate: f64,
    seed: u64,
    seen: Mutex<HashMap<u64, Seen>>,
}

impl PlaceDraws {
    pub(super) fn new(rate: f64, seed: u64) -> Self {
        Self { rate, seed, seen: Mutex::default() }
    }

    /// The draw of the datagram of identity `id`, `inbound` or sent: `None`
    /// where it misses, else a further value to draw from. Its place is its
    /// direction, its method or status, its CSeq method, the rank of its CSeq
    /// number among those of that kind (a peer may start its own anywhere) and
    /// its copy. At rate 0 nothing is kept.
    pub(super) fn draw(&self, id: &Identity<'_>, inbound: bool) -> Option<u64> {
        if self.rate <= 0.0 {
            return None;
        }
        let kind = key_of((inbound, id.method, id.status, id.cseq_method));
        let (rank, copy) = {
            let mut seen = self.seen.lock().unwrap();
            let cseqs = seen.entry(kind).or_default();
            let rank = cseqs.iter().position(|(cseq, _)| *cseq == id.cseq).unwrap_or_else(|| {
                cseqs.push((id.cseq, 0));
                cseqs.len() - 1
            });
            cseqs[rank].1 += 1;
            (rank, cseqs[rank].1)
        };
        let drawn = key_of((self.seed, kind, rank, copy));
        let hit = (drawn as f64 / u64::MAX as f64) < self.rate;
        hit.then(|| key_of((drawn, "further")))
    }
}
