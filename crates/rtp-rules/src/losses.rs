//! The RTP packets a trace recorded lost or refused, those that reached an
//! element toward a closed direction, and those a sender skipped toward an
//! element: what explains a gap a later hop shows.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use rtp_wire::{Seq, Ssrc};

/// How far, either way, from the latest loss of a source an earlier one is
/// kept: a quarter of the sequence space, so a number recorded lost never
/// explains the same number a wrap later.
const KEPT: u16 = 0x4000;

/// Per source, the sequence numbers recorded lost or refused, withheld by an
/// element toward a closed direction, or skipped on the way to an element, within [`KEPT`] of the latest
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

    /// The `skipped` numbers after `highest` of `ssrc`, skipped by its sender.
    pub(crate) fn record_after(&mut self, ssrc: Ssrc, (highest, skipped): (Seq, u16)) {
        for seq in after(highest, skipped).into_iter().flatten() {
            self.record(ssrc, Seq::new(seq));
        }
    }

    /// Whether every one of the `skipped` numbers after `highest` was
    /// recorded for `ssrc`, or is one of `held`.
    pub(crate) fn explain(
        &self,
        ssrc: Ssrc,
        (highest, skipped): (Seq, u16),
        held: &BTreeSet<u16>,
    ) -> bool {
        let recorded = self.by_source.get(&ssrc);
        let found: BTreeSet<u16> = after(highest, skipped)
            .into_iter()
            .flat_map(|range| recorded.into_iter().flat_map(move |n| n.range(range.clone())))
            .copied()
            .chain(held.iter().copied())
            .collect();
        found.len() == usize::from(skipped)
    }
}

/// The `skipped` numbers after `highest`: none, one range or, where the
/// sequence space wraps, two; each range from its first to its last.
pub(crate) fn after(highest: Seq, skipped: u16) -> Vec<RangeInclusive<u16>> {
    let (first, last) = (highest.advanced_by(1).get(), highest.advanced_by(skipped).get());
    match (skipped, first <= last) {
        (0, _) => Vec::new(),
        (_, true) => std::iter::once(first..=last).collect(),
        (_, false) => vec![first..=u16::MAX, 0..=last],
    }
}
