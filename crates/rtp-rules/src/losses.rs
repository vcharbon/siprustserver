//! The RTP packets a trace recorded lost or refused, and those that reached
//! an element toward a closed direction: what explains a gap a later hop
//! shows.

use std::collections::{BTreeMap, BTreeSet};

use rtp_wire::{Seq, Ssrc};

/// How far, either way, from the latest loss of a source an earlier one is
/// kept: a quarter of the sequence space, so a number recorded lost never
/// explains the same number a wrap later.
const KEPT: u16 = 0x4000;

/// Per source, the sequence numbers recorded lost or refused, or withheld
/// by an element toward a closed direction, within [`KEPT`] of the latest
/// one.
#[derive(Debug, Clone, Default)]
pub(crate) struct Losses {
    by_source: BTreeMap<Ssrc, BTreeSet<u16>>,
}

impl Losses {
    /// `seq` of `ssrc` recorded lost or refused; the losses of `ssrc` past
    /// [`KEPT`] from it forgotten.
    pub(crate) fn record(&mut self, ssrc: Ssrc, seq: Seq) {
        let numbers = self.by_source.entry(ssrc).or_default();
        let seq = seq.get();
        let (far_from, far_to) =
            (seq.wrapping_add(KEPT).wrapping_add(1), seq.wrapping_sub(KEPT).wrapping_sub(1));
        if far_from <= far_to {
            let mut far = numbers.split_off(&far_from);
            if let Some(after) = far_to.checked_add(1) {
                numbers.append(&mut far.split_off(&after));
            }
        } else {
            numbers.split_off(&far_from);
            if let Some(after) = far_to.checked_add(1) {
                *numbers = numbers.split_off(&after);
            }
        }
        numbers.insert(seq);
    }

    /// Whether every one of the `skipped` numbers after `highest` was
    /// recorded lost or refused for `ssrc`.
    pub(crate) fn explain(&self, ssrc: Ssrc, highest: Seq, skipped: u16) -> bool {
        let Some(numbers) = self.by_source.get(&ssrc) else { return skipped == 0 };
        let (first, last) = (highest.advanced_by(1).get(), highest.advanced_by(skipped).get());
        let found = if first <= last {
            numbers.range(first..=last).count()
        } else {
            numbers.range(first..).count().saturating_add(numbers.range(..=last).count())
        };
        found == usize::from(skipped)
    }
}
