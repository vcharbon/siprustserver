//! Whether the packets that come behind a source's highest number are old ones, or
//! of a new numbering over numbers just used.

use rtp_wire::{ExtendedSeq, Seq, SeqLimits};

use crate::remembered::{back, Late, Remembered};
use crate::statistics::Numbers;

/// The numbers a new numbering takes of those the source used, before it is told
/// from old packets: provisional, 0.64 s of packets of 20 ms.
const TOLD_AT: u32 = 32;

/// How far apart two packets of one run may be.
const REACH: i64 = 64;

/// The packets that came behind the highest number since it last moved, the first of
/// them as far as RFC 3550 appendix A.1 takes none for reordered. Each is counted as
/// an old packet meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Behind {
    first: ExtendedSeq,
    last: ExtendedSeq,
    /// Bit `n`: the number `n` behind `last` came.
    seen: u64,
    copies: u32,
    lost: u32,
    uncounted: u32,
}

impl Behind {
    /// `run` with the packet `at`, `behind` the highest and `late` by the numbers
    /// remembered.
    pub(crate) fn with(
        run: Option<Self>,
        at: ExtendedSeq,
        behind: u64,
        late: Late,
    ) -> Option<Self> {
        let mut run = match run.map(|run| (run, at.get().saturating_sub(run.last.get()))) {
            Some((run, ahead)) if (1..REACH).contains(&ahead) => {
                let moved = u32::try_from(ahead).ok().and_then(|by| run.seen.checked_shl(by));
                Self { last: at, seen: moved.unwrap_or(0) | 1, ..run }
            }
            Some((run, ahead)) if ahead <= 0 && ahead > -REACH => {
                let by = u32::try_from(ahead.unsigned_abs()).unwrap_or(0);
                let bit = 1_u64.checked_shl(by).unwrap_or(0);
                if run.seen & bit != 0 {
                    return Some(run);
                }
                Self { first: run.first.min(at), seen: run.seen | bit, ..run }
            }
            _ if behind >= u64::from(SeqLimits::RFC_3550.max_misorder) => {
                Self { first: at, last: at, seen: 1, copies: 0, lost: 0, uncounted: 0 }
            }
            _ => return None,
        };
        let count = match late {
            Late::Copy => &mut run.copies,
            Late::Lost => &mut run.lost,
            Late::Uncounted => &mut run.uncounted,
        };
        *count = count.saturating_add(1);
        Some(run)
    }

    /// Whether the source started its numbers again: packets that fill what it lost
    /// do not tell.
    pub(crate) fn is_a_restart(&self) -> bool {
        self.copies.saturating_add(self.uncounted) >= TOLD_AT
    }

    /// Counts the run in `numbers` as a numbering of its own and no more as old
    /// packets, and answers its highest number and what is remembered of it.
    pub(crate) fn restarts(&self, numbers: &mut Numbers) -> (Seq, Remembered) {
        let [copies, lost, uncounted] =
            [self.copies, self.lost, self.uncounted].map(|count| u64::from(count));
        let through = self.last.get().abs_diff(self.first.get()).saturating_add(1);
        let taken = copies.saturating_add(lost).saturating_add(uncounted);
        numbers.expected = numbers.expected.saturating_sub(uncounted).saturating_add(through);
        numbers.lost =
            numbers.lost.saturating_add(lost).saturating_add(through).saturating_sub(taken);
        numbers.duplicated = numbers.duplicated.saturating_sub(copies);
        numbers.out_of_order = numbers.out_of_order.saturating_sub(lost.saturating_add(uncounted));
        numbers.restarts = numbers.restarts.saturating_add(1);
        let highest = self.last.seq();
        let mut remembered = Remembered::starting(highest);
        for (behind, _) in (0_u16..64).zip(0..through).skip(1) {
            let came = self.seen.checked_shr(u32::from(behind)).unwrap_or(0) & 1 != 0;
            remembered.hold(back(highest, behind), came, !came);
        }
        (highest, remembered)
    }
}
