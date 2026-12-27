//! How far apart a call's changes come.

use std::str::FromStr;

use crate::rng::Rng;

/// The time from one change of a party's audio, or of the session it signals,
/// to its next one: `from_ms`, or drawn from there to below `to_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    from_ms: u64,
    to_ms: u64,
}

/// A gap that starts past it leaves a call no time for more changes than each
/// dimension draws of its own.
const SHORT_MS: u64 = 1000;

/// The longest a gap may be: a call whose changes come further apart outlasts
/// a load generator's.
const LONGEST_MS: u64 = 10_000;

impl Gap {
    /// From 100 ms to below 1200 ms.
    pub const DEFAULT: Self = Self { from_ms: 100, to_ms: 1200 };

    /// The shortest one drawn.
    pub fn from_ms(self) -> u64 {
        self.from_ms
    }

    /// Whether a call holds more changes in a row at these gaps.
    pub fn is_short(self) -> bool {
        self.from_ms <= SHORT_MS
    }

    /// The next gap of `rng`, which moves on by one draw whatever the gap is.
    pub fn draw(self, rng: &mut Rng) -> u64 {
        self.from_ms + rng.below(self.to_ms - self.from_ms)
    }
}

impl Default for Gap {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl FromStr for Gap {
    type Err = String;

    /// Reads `300`, every gap 300 ms, or `100-1200`.
    fn from_str(text: &str) -> Result<Self, String> {
        let ms = |text: &str| {
            let ms = text.parse().map_err(|_| format!("{text:?} is no gap in ms"))?;
            (ms <= LONGEST_MS).then_some(ms).ok_or(format!("{ms} ms is past {LONGEST_MS} ms"))
        };
        let (from_ms, to_ms) = match text.split_once('-') {
            Some((from, to)) => (ms(from)?, ms(to)?),
            None => (ms(text)?, ms(text)?),
        };
        match from_ms <= to_ms {
            true => Ok(Self { from_ms, to_ms }),
            false => Err(format!("{text}: the longest gap comes first")),
        }
    }
}

impl std::fmt::Display for Gap {
    /// The text it is read from.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.from_ms == self.to_ms {
            true => write!(f, "{}", self.from_ms),
            false => write!(f, "{}-{}", self.from_ms, self.to_ms),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gap_reads_as_it_is_written_and_draws_inside_its_range() {
        for text in ["0", "300", "100-1200", "0-0"] {
            let gap: Gap = text.parse().unwrap();
            assert_eq!(gap.to_string().parse(), Ok(gap), "{text}");
        }
        let mut rng = Rng::new(7);
        let range: Gap = "100-140".parse().unwrap();
        let drawn: Vec<u64> = (0..200).map(|_| range.draw(&mut rng)).collect();
        assert_eq!((drawn.iter().min(), drawn.iter().max()), (Some(&100), Some(&139)));
        let fixed: Gap = "300".parse().unwrap();
        assert!((0..20).all(|_| fixed.draw(&mut rng) == 300));
        for text in ["", "-", "-5", "1200-100", "5 ms", "20000", "1-2-3"] {
            assert!(text.parse::<Gap>().is_err(), "{text}");
        }
    }

    #[test]
    fn a_fixed_gap_leaves_a_stream_where_a_range_does() {
        let after = |gap: &str| {
            let mut rng = Rng::new(3);
            gap.parse::<Gap>().unwrap().draw(&mut rng);
            rng.next_u64()
        };
        assert_eq!(after("0"), after("1200-2000"));
    }
}
