//! The numbers a source's packets leave under toward a secured side.
//!
//! They are its own until it starts again: a number far from its highest, as
//! RFC 3550 appendix A.1 tells far, believed once the next number follows it and
//! the numbering before was silent for [`RESTART_SILENCE`]. It then goes on one
//! after the highest sent, its index with it. Until then the far numbers are
//! not sent, and none is kept. Of two sources that speak in turns under one
//! SSRC, neither silent, the first heard alone is sent.
//!
//! Limits: one that starts again fewer than 100 numbers behind where it was is
//! refused until it passes the highest sent, and a receiver report crosses as it
//! is, so one on a renumbered source names the numbers it left under.

use std::time::Duration;

use rtp_wire::{Seq, SeqLimits};

/// How long a source's numbering must be silent before another one under the
/// same SSRC takes its place: provisional.
pub const RESTART_SILENCE: Duration = Duration::from_millis(100);

/// One source's numbering. `highest` is its own highest number, `shift` the
/// steps from a number of its own to the one it leaves under, `heard` the
/// instant of its latest packet, and `awaited` the number that would confirm a
/// restart, were it to come next.
#[derive(Debug)]
pub(crate) struct Numbering {
    highest: Seq,
    shift: u16,
    heard: Duration,
    awaited: Option<Seq>,
}

impl Numbering {
    /// A source first heard at `seq`, which leaves under it.
    pub(crate) fn starting(seq: Seq, at: Duration) -> Self {
        Self { highest: seq, shift: 0, heard: at, awaited: None }
    }

    /// The number the packet `seq`, arrived at `at`, leaves under; `None` while
    /// it is far from the others and no restart is confirmed.
    pub(crate) fn number(&mut self, seq: Seq, at: Duration) -> Option<Seq> {
        if self.near(seq) {
            if seq.is_after(self.highest) {
                self.highest = seq;
            }
            self.heard = self.heard.max(at);
            self.awaited = None;
            return Some(seq.advanced_by(self.shift));
        }
        let silent = at.saturating_sub(self.heard) >= RESTART_SILENCE;
        if self.awaited.replace(seq.advanced_by(1)) != Some(seq) || !silent {
            return None;
        }
        let sent = self.highest.advanced_by(self.shift).advanced_by(1);
        let shift = sent.get().wrapping_sub(seq.get());
        *self = Self { shift, ..Self::starting(seq, at) };
        Some(sent)
    }

    /// Whether `seq` is of this numbering: after the highest or shortly before.
    fn near(&self, seq: Seq) -> bool {
        let SeqLimits { max_dropout, max_misorder } = SeqLimits::RFC_3550;
        let ahead = self.highest.distance(seq).cast_unsigned();
        ahead < max_dropout || ahead.wrapping_neg() < max_misorder
    }
}
