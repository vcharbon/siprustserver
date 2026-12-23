//! [`WholeHistogram`]: the cells of one histogram of whole numbers, its
//! buckets stated by its family's renderer.

use std::sync::atomic::AtomicU64;

use metric_catalogue::{Family, HistogramValue};

use super::cells;

/// `N` cumulative counts by `le`, the sum and the observation count.
#[derive(Debug)]
pub(super) struct WholeHistogram<const N: usize> {
    buckets: [AtomicU64; N],
    sum: AtomicU64,
    count: AtomicU64,
}

impl<const N: usize> Default for WholeHistogram<N> {
    fn default() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            sum: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }
}

impl<const N: usize> WholeHistogram<N> {
    /// Count `n` in every bucket of `bounds` at or above it.
    pub(super) fn observe(&self, bounds: &[f64; N], n: u64) {
        let at_or_above = bounds.iter().zip(&self.buckets);
        at_or_above.filter(|(le, _)| n as f64 <= **le).for_each(|(_, cell)| cells::add(cell, 1));
        cells::add(&self.sum, n);
        cells::add(&self.count, 1);
    }

    /// Write `family` under the buckets of `bounds`.
    pub(super) fn render(&self, family: &Family, bounds: &[f64; N], s: &mut String) {
        family.render_histogram(s, |_| HistogramValue {
            buckets: bounds.iter().zip(&self.buckets).map(|(le, n)| (*le, cells::get(n))).collect(),
            sum: cells::get(&self.sum) as f64,
            count: cells::get(&self.count),
        });
    }
}
