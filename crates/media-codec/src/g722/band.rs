//! One sub-band's ADPCM: the state both ends keep, and its adaptation
//! (ITU-T G.722 §6.2).

use super::tables::{linear_scale, Level};

/// The product of the Recommendation: `a` by `b`, scaled by 2^-15.
pub(super) fn times(a: i16, b: i16) -> i16 {
    i16::try_from(i32::from(a).wrapping_mul(i32::from(b)) >> 15).unwrap_or(i16::MAX)
}

/// `gain` where `a` and `b` are of one sign, `-gain` where they are not.
fn signed_gain(gain: i16, a: i16, b: i16) -> i16 {
    if (a < 0) == (b < 0) {
        gain
    } else {
        gain.saturating_neg()
    }
}

/// What tells the scale of one band from the other's.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    highest_log: i16,
    octaves: i16,
}

/// The adaptive quantizer's scale and the predictor of one sub-band.
#[derive(Debug, Clone)]
pub(super) struct Band {
    bounds: Bounds,
    log_scale: i16,
    scale: i16,
    /// The quantized differences and the zero section's coefficients, the
    /// newest first.
    differences: [i16; 6],
    zeros: [i16; 6],
    /// The partially reconstructed and the reconstructed signal, the newest
    /// first, and the pole section's coefficients.
    partials: [i16; 2],
    signals: [i16; 2],
    poles: [i16; 2],
    from_zeros: i16,
    predicted: i16,
}

impl Band {
    pub(super) const fn low() -> Self {
        Self::new(Bounds { highest_log: 18_432, octaves: 9 }, 32)
    }

    pub(super) const fn high() -> Self {
        Self::new(Bounds { highest_log: 22_528, octaves: 11 }, 8)
    }

    const fn new(bounds: Bounds, scale: i16) -> Self {
        Self {
            bounds,
            log_scale: 0,
            scale,
            differences: [0; 6],
            zeros: [0; 6],
            partials: [0; 2],
            signals: [0; 2],
            poles: [0; 2],
            from_zeros: 0,
            predicted: 0,
        }
    }

    /// What the next sample is taken to be.
    pub(super) fn predicted(&self) -> i16 {
        self.predicted
    }

    /// A value of the quantizer's tables at the scale in force.
    pub(super) fn at_scale(&self, value: i16) -> i16 {
        times(value.saturating_mul(8), self.scale)
    }

    /// Takes the codeword that stands for `level`, adapts, predicts the next
    /// sample, and returns the one reconstructed.
    pub(super) fn adapt(&mut self, level: Level) -> i16 {
        let difference = self.at_scale(level.output);
        let partial = difference.saturating_add(self.from_zeros);
        let signal = self.predicted.saturating_add(difference);
        self.rescale(level.scaling);
        self.adapt_zeros(difference);
        self.adapt_poles(partial);
        let [one, two, three, four, five, _] = self.differences;
        self.differences = [difference, one, two, three, four, five];
        let ([newer_partial, _], [newer_signal, _]) = (self.partials, self.signals);
        self.partials = [partial, newer_partial];
        self.signals = [signal, newer_signal];
        self.predict();
        signal
    }

    /// LOGSCL, LOGSCH, SCALEL and SCALEH.
    fn rescale(&mut self, scaling: i16) {
        let log = times(self.log_scale, 32_512).saturating_add(scaling);
        self.log_scale = log.clamp(0, self.bounds.highest_log);
        self.scale = linear_scale(self.log_scale, self.bounds.octaves);
    }

    /// UPZERO.
    fn adapt_zeros(&mut self, difference: i16) {
        let gain = if difference == 0 { 0 } else { 128 };
        for (zero, earlier) in self.zeros.iter_mut().zip(self.differences) {
            *zero = signed_gain(gain, difference, earlier).saturating_add(times(*zero, 32_640));
        }
    }

    /// UPPOL2, then UPPOL1.
    fn adapt_poles(&mut self, partial: i16) {
        let ([first, second], [newer, older]) = (self.poles, self.partials);
        let steered = signed_gain(first.saturating_mul(4), partial, newer).saturating_neg() >> 7;
        let gain = steered.saturating_add(signed_gain(128, partial, older));
        let second = gain.saturating_add(times(second, 32_512)).clamp(-12_288, 12_288);
        let limit = 15_360i16.saturating_sub(second);
        let first = signed_gain(192, partial, newer)
            .saturating_add(times(first, 32_640))
            .clamp(limit.saturating_neg(), limit);
        self.poles = [first, second];
    }

    /// FILTEZ, FILTEP and PREDIC.
    fn predict(&mut self) {
        let product = |sample: i16, tap: i16| times(tap, sample.saturating_mul(2));
        self.from_zeros = self
            .differences
            .iter()
            .zip(self.zeros)
            .rev()
            .fold(0i16, |sum, (sample, zero)| sum.saturating_add(product(*sample, zero)));
        let [first, second] = self.poles;
        let [newer, older] = self.signals;
        let from_poles = product(newer, first).saturating_add(product(older, second));
        self.predicted = from_poles.saturating_add(self.from_zeros);
    }
}
