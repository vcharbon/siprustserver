//! A delay line of fixed length.

/// The last `N` samples taken, the newest first.
#[derive(Debug, Clone)]
pub(crate) struct Line<const N: usize>([i16; N]);

impl<const N: usize> Line<N> {
    pub(crate) const fn silent() -> Self {
        Self([0; N])
    }

    /// Takes `sample`, and lets the oldest go.
    pub(crate) fn push(&mut self, sample: i16) {
        self.0.copy_within(..N.saturating_sub(1), 1);
        if let Some(newest) = self.0.first_mut() {
            *newest = sample;
        }
    }

    /// The oldest sample held.
    pub(crate) fn oldest(&self) -> i16 {
        self.0.last().copied().unwrap_or(0)
    }

    /// The sum of each sample by its tap, the newest by the first. The
    /// magnitudes of the taps add to less than 2^16, so no sum wraps.
    pub(crate) fn weighed(&self, taps: &[i16; N]) -> i32 {
        self.0.iter().zip(taps).fold(0i32, |sum, (sample, tap)| {
            sum.wrapping_add(i32::from(*sample).wrapping_mul(i32::from(*tap)))
        })
    }
}

/// `value` held to the range of a sample.
pub(crate) fn saturated(value: i32) -> i16 {
    i16::try_from(value).unwrap_or(if value < 0 { i16::MIN } else { i16::MAX })
}
