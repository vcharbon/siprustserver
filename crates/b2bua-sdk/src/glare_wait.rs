//! RFC 3261 §14.1's wait before a UAC sends again a re-INVITE its peer
//! refused 491: a random time in units of 10 ms, in 2.1–4 s where the UAC
//! chose the dialog's Call-ID, else up to 2 s ([`glare_wait_ms`]).

/// Which of §14.1's two waits a UAC draws from, by who chose the Call-ID of
/// the dialog the refused re-INVITE was sent on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlareBand {
    /// This UAC chose the Call-ID: it dialled the leg. 2.1–4 s.
    CallIdOwner,
    /// The peer chose it: the leg is the originator's. Up to 2 s, never 0.
    NotOwner,
}

/// The resolution §14.1's wait is drawn at (its "units of 10 ms"), and the
/// shortest wait.
pub const WAIT_STEP_MS: i64 = 10;

/// §14.1's wait on a leg whose Call-ID this stack chose, in ms, both ends
/// included.
const OWNER_WAIT_MS: (i64, i64) = (2_100, 4_000);

/// §14.1's wait on the originator's leg, in ms, from one step.
const NOT_OWNER_WAIT_MS: (i64, i64) = (WAIT_STEP_MS, 2_000);

/// The wait in ms that `draw`, a uniform random number, picks in `band`: a
/// multiple of [`WAIT_STEP_MS`] inside the band, each end reachable.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "each band is a constant, low < high <= 4000: steps is 1 ..= 200, step below it"
)]
pub fn glare_wait_ms(band: GlareBand, draw: u64) -> i64 {
    let (low, high) = match band {
        GlareBand::CallIdOwner => OWNER_WAIT_MS,
        GlareBand::NotOwner => NOT_OWNER_WAIT_MS,
    };
    let steps = u64::try_from((high - low) / WAIT_STEP_MS + 1).unwrap_or(1);
    let step = i64::try_from(draw % steps).unwrap_or(0);
    low + step * WAIT_STEP_MS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every draw lands on the 10 ms grid inside its band, and the draws reach
    /// both ends of it.
    #[test]
    fn each_band_is_covered_on_the_ten_ms_grid() {
        for (band, low, high) in
            [(GlareBand::CallIdOwner, 2_100, 4_000), (GlareBand::NotOwner, 10, 2_000)]
        {
            let waits: Vec<i64> = (0..1_000u64)
                .chain(u64::MAX - 1_000..=u64::MAX)
                .map(|draw| glare_wait_ms(band, draw))
                .collect();
            assert!(waits.iter().all(|w| (low..=high).contains(w)), "{band:?}");
            assert!(waits.iter().all(|w| w % 10 == 0), "{band:?}");
            assert_eq!(waits.iter().min(), Some(&low), "{band:?}");
            assert_eq!(waits.iter().max(), Some(&high), "{band:?}");
        }
    }
}
