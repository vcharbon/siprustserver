//! The sound put in a hole of the stream: the pitch before it, repeated and
//! faded, after the prose of ITU-T G.711 Appendix I §I.2.
//!
//! Three departures. Nothing is held back in good frames, so the join with
//! the last sample played, which is gone, is smoothed inside the hole. The
//! pitch is followed from 50 Hz. The periods run at 16 kHz as at 8.

use crate::codec::Rate;
use crate::line::saturated;

const SHORTEST_PERIOD_MS: usize = 5;
const LONGEST_PERIOD_MS: usize = 20;
const COMPARED_MS: usize = 20;

/// Three of the longest periods and the quarter before them.
const HISTORY_MS: usize = 65;

/// Each this long the sound takes one period more, up to [`MOST_PERIODS`].
const STAGE_MS: usize = 10;
const MOST_PERIODS: usize = 3;

/// The sound is whole for the first stage, then falls in a line to silence.
const SILENT_MS: usize = 60;

const RETURN_GROWTH_MS: usize = 4;
const LONGEST_RETURN_MS: usize = 10;

/// What a decoder keeps of its output to fill a hole: at most 60 ms, silent
/// by then, and blended into the first samples after it.
#[derive(Debug, Clone)]
pub(crate) struct Concealer {
    per_ms: usize,
    /// What was played last, the newest at the end.
    played: Box<[i16]>,
    /// What was played when the hole began.
    before: Box<[i16]>,
    period: usize,
    /// The samples made for the hole in hand or just left; 0 with none.
    filled: usize,
    back: Option<Return>,
}

/// The blend from the sound of a hole to the real one.
#[derive(Debug, Clone, Copy)]
struct Return {
    done: usize,
    len: usize,
}

impl Concealer {
    pub(crate) fn new(rate: Rate) -> Self {
        let per_ms = rate.per_ms();
        let silence = vec![0; HISTORY_MS.saturating_mul(per_ms)].into_boxed_slice();
        Self {
            per_ms,
            played: silence.clone(),
            before: silence,
            period: LONGEST_PERIOD_MS.saturating_mul(per_ms),
            filled: 0,
            back: None,
        }
    }

    /// Takes `pcm`, decoded in its place, and blends its head with the sound
    /// of the hole before it.
    pub(crate) fn heard(&mut self, pcm: &mut [i16]) {
        if self.filled > 0 {
            let back = self.back.unwrap_or(Return { done: 0, len: self.return_len() });
            let left = back.len.saturating_sub(back.done);
            for (n, sample) in (back.done..).zip(pcm.iter_mut().take(left)) {
                let made = self.made(self.filled.saturating_add(n));
                *sample = blended(made, *sample, n, back.len);
            }
            self.back = Some(Return { done: back.done.saturating_add(pcm.len()), ..back });
            if pcm.len() >= left {
                self.filled = 0;
                self.back = None;
            }
        }
        self.keep(pcm);
    }

    /// Fills a hole of `samples`, or its next part, into the head of `out`,
    /// and returns the samples written: none past the 60 ms of a hole. One
    /// that opens before the real sound is all back goes on with the hole
    /// before it, from the fade reached.
    pub(crate) fn conceal(&mut self, samples: usize, out: &mut [i16]) -> usize {
        if samples.min(out.len()) == 0 {
            return 0;
        }
        match self.back.take() {
            Some(back) => self.filled = self.filled.saturating_add(back.done),
            None if self.filled == 0 => self.open(),
            None => {}
        }
        let most = self.ms(SILENT_MS).saturating_sub(self.filled);
        let mut written = 0;
        for (sample, at) in out.iter_mut().take(samples.min(most)).zip(self.filled..) {
            *sample = self.made(at);
            written = at.saturating_add(1).saturating_sub(self.filled);
        }
        self.filled = self.filled.saturating_add(written);
        self.keep(out.get(..written).unwrap_or_default());
        written
    }

    pub(crate) fn reset(&mut self) {
        self.played.fill(0);
        self.filled = 0;
        self.back = None;
    }

    fn ms(&self, ms: usize) -> usize {
        ms.saturating_mul(self.per_ms)
    }

    fn open(&mut self) {
        for (kept, played) in self.before.iter_mut().zip(&self.played) {
            *kept = *played;
        }
        self.period = self.pitch();
    }

    fn keep(&mut self, pcm: &[i16]) {
        let new = pcm.len().min(self.played.len());
        self.played.rotate_left(new);
        for (kept, sample) in self.played.iter_mut().rev().zip(pcm.iter().rev()) {
            *kept = *sample;
        }
    }

    /// A quarter of a period, the blend between two stretches of the sound.
    fn quarter(&self) -> usize {
        self.period >> 2
    }

    fn return_len(&self) -> usize {
        let stages = self.filled.div_ceil(self.ms(STAGE_MS));
        let growth = self.ms(RETURN_GROWTH_MS).saturating_mul(stages.saturating_sub(1));
        self.quarter().saturating_add(growth).min(self.ms(LONGEST_RETURN_MS))
    }

    /// The period, in samples, at which the last 20 ms before the hole are
    /// most like what came before them, by the normalised correlation: the
    /// shortest of equal ones, the longest there is when none is alike.
    fn pitch(&self) -> usize {
        let (shortest, longest) = (self.ms(SHORTEST_PERIOD_MS), self.ms(LONGEST_PERIOD_MS));
        let mut best = (longest, 0i128, 1i128);
        for period in (0..self.before.len()).take(longest.saturating_add(1)).skip(shortest) {
            let (alike, energy) = self.likeness(period);
            let (alike, energy) = (i128::from(alike.max(0)), i128::from(energy.max(1)));
            let square = alike.saturating_mul(alike);
            if square.saturating_mul(best.2) > best.1.saturating_mul(energy) {
                best = (period, square, energy);
            }
        }
        best.0
    }

    /// The correlation of the last 20 ms with those a `period` earlier, and
    /// the energy of the latter, over four samples a millisecond.
    fn likeness(&self, period: usize) -> (i64, i64) {
        let (compared, stride) = (self.ms(COMPARED_MS), self.per_ms >> 2);
        let newest = self.before.iter().rev().take(compared).step_by(stride);
        let earlier = self.before.iter().rev().skip(period).take(compared).step_by(stride);
        newest.zip(earlier).fold((0i64, 0i64), |(alike, energy), (new, old)| {
            let (new, old) = (i64::from(*new), i64::from(*old));
            (alike.wrapping_add(new.wrapping_mul(old)), energy.wrapping_add(old.wrapping_mul(old)))
        })
    }

    /// The sample `at` samples into the hole, or past it while the real
    /// sound comes back.
    fn made(&self, at: usize) -> i16 {
        let (stage, silent) = (self.ms(STAGE_MS), self.ms(SILENT_MS));
        if at >= silent {
            return 0;
        }
        let periods = at.checked_div(stage).unwrap_or(0).saturating_add(1).min(MOST_PERIODS);
        let into = at.saturating_sub(stage.saturating_mul(periods.saturating_sub(1)));
        let repeated = self.repeated(periods, at);
        let whole = if periods == 1 {
            saturated(i32::from(repeated).saturating_add(self.join(at)))
        } else if into < self.quarter() {
            blended(self.repeated(periods.saturating_sub(1), at), repeated, into, self.quarter())
        } else {
            repeated
        };
        if at < stage {
            return whole;
        }
        let fallen = silent.saturating_sub(stage);
        saturated(part(i32::from(whole), silent.saturating_sub(at), fallen))
    }

    /// What the first samples of the hole add to lead on from the last one
    /// played: the step there is between the two, gone after a quarter.
    fn join(&self, at: usize) -> i32 {
        let quarter = self.quarter();
        let left = quarter.saturating_sub(at.saturating_add(1));
        let step = i32::from(self.back_by(1))
            .saturating_sub(i32::from(self.back_by(self.period.saturating_add(1))));
        part(step, left, quarter)
    }

    /// The last `periods` before the hole played over and over, at `at`, in
    /// phase with the periods played before this stage. The end of the
    /// stretch is blended with what led to its start, so it joins itself.
    fn repeated(&self, periods: usize, at: usize) -> i16 {
        let stretch = self.period.saturating_mul(periods);
        let since = self.ms(STAGE_MS).saturating_mul(periods.saturating_sub(1));
        let phase = since.checked_rem(self.period).unwrap_or(0);
        let place =
            phase.saturating_add(at.saturating_sub(since)).checked_rem(stretch).unwrap_or(0);
        let left = stretch.saturating_sub(place);
        let sample = self.back_by(left);
        let quarter = self.quarter();
        if left > quarter {
            return sample;
        }
        let lead = self.back_by(left.saturating_add(stretch));
        blended(sample, lead, quarter.saturating_sub(left), quarter)
    }

    /// The sample played `n` before the hole, the last one at 1.
    fn back_by(&self, n: usize) -> i16 {
        let place = self.before.len().checked_sub(n);
        place.and_then(|place| self.before.get(place)).copied().unwrap_or(0)
    }
}

/// From `old` to `new` in a line, at the place `at` of `len`.
fn blended(old: i16, new: i16, at: usize, len: usize) -> i16 {
    let (old, new) = (i32::from(old), i32::from(new));
    let step = part(new.saturating_sub(old), at.saturating_add(1), len.saturating_add(1));
    saturated(old.saturating_add(step))
}

/// `value` by `share` in `of`; both are counts of samples under 2^14, and
/// `value` a difference of two samples at most.
fn part(value: i32, share: usize, of: usize) -> i32 {
    let (share, of) = (i32::try_from(share).unwrap_or(0), i32::try_from(of).unwrap_or(0));
    value.saturating_mul(share).checked_div(of).unwrap_or(0)
}
