//! What becomes of one datagram on a chain of hops: the copies that come out
//! of it, each with the time it took. Pure but for the seeded draws.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use super::Hop;
use crate::loss::RandomLoss;

/// The finest step of a jittered delay.
const JITTER_STEPS: u32 = 64;

/// One socket's crossing of the hops, its draws its own.
pub(super) struct Chain(Vec<Crossing>);

struct Crossing {
    hop: Hop,
    draw: RandomLoss,
    /// A fair coin, for a draw among many.
    coin: RandomLoss,
    /// How many more datagrams of the current run this hop loses.
    run: AtomicU8,
}

impl Chain {
    pub(super) fn new(hops: &[Hop], seed: u64) -> Self {
        let crossing = |(hop, nth): (&Hop, u64)| Crossing {
            hop: *hop,
            draw: RandomLoss::new(rate(*hop), seeded(seed, nth)),
            coin: RandomLoss::new(0.5, seeded(seed, nth.wrapping_add(1 << 32))),
            run: AtomicU8::new(0),
        };
        Self(hops.iter().zip(1u64..).map(crossing).collect())
    }

    /// The copies of one datagram that leave the chain, by the time each
    /// takes; none where it was lost.
    pub(super) fn cross(&self) -> Vec<Duration> {
        self.0.iter().fold(vec![Duration::ZERO], |copies, crossing| {
            copies.into_iter().flat_map(|took| crossing.cross(took)).collect()
        })
    }
}

impl Crossing {
    fn cross(&self, took: Duration) -> Vec<Duration> {
        match self.hop {
            Hop::Loss { burst, .. } if self.loses(burst) => Vec::new(),
            Hop::Loss { .. } => vec![took],
            Hop::Delay { by, jitter } => vec![took + by + self.share_of(jitter)],
            Hop::Duplicate { .. } if self.draw.drops() => vec![took, took],
            Hop::Duplicate { .. } => vec![took],
        }
    }

    fn loses(&self, burst: u8) -> bool {
        let left = self.run.load(Ordering::Relaxed);
        if left > 0 {
            self.run.store(left - 1, Ordering::Relaxed);
            return true;
        }
        let strikes = self.draw.drops();
        if strikes {
            self.run.store(burst.saturating_sub(1), Ordering::Relaxed);
        }
        strikes
    }

    /// A share of `jitter` drawn evenly among [`JITTER_STEPS`].
    fn share_of(&self, jitter: Duration) -> Duration {
        if jitter.is_zero() {
            return jitter;
        }
        let drawn = (0..JITTER_STEPS.trailing_zeros())
            .fold(0u32, |drawn, _| drawn * 2 + u32::from(self.coin.drops()));
        jitter * drawn / (JITTER_STEPS - 1)
    }
}

/// How often `hop` strikes a datagram it is not already losing: a run of `n`
/// is struck so that the share lost overall is the one stated.
fn rate(hop: Hop) -> f64 {
    match hop {
        Hop::Loss { percent, burst } => {
            let (lost, run) = (f64::from(percent.min(100)) / 100.0, f64::from(burst.max(1)));
            lost / (run - lost * (run - 1.0))
        }
        Hop::Duplicate { percent } => f64::from(percent.min(100)) / 100.0,
        Hop::Delay { .. } => 0.0,
    }
}

/// Seeds apart from each other for neighbouring `nth` (splitmix64).
fn seeded(seed: u64, nth: u64) -> u64 {
    let mut x = seed.wrapping_add(nth.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}
