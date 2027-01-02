//! The numbers a source went through last, each taken, lost or neither.

use rtp_wire::Seq;

const WORDS: usize = 8;

/// How many numbers are remembered, the highest included: 10 s of packets of
/// 20 ms, provisional.
pub(crate) const REMEMBERED: u16 = 512;

/// The last [`REMEMBERED`] numbers, a bit of each map to each, by the number. One in
/// neither map was never counted: it is from before the first number, or of a gap
/// forgiven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Remembered {
    taken: [u64; WORDS],
    lost: [u64; WORDS],
}

/// What a number behind the highest is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Late {
    Lost,
    /// Taken already, or too old to be remembered.
    Copy,
    Uncounted,
}

impl Remembered {
    /// `seq` alone, taken.
    pub(crate) fn starting(seq: Seq) -> Self {
        let mut numbers = Self { taken: [0; WORDS], lost: [0; WORDS] };
        mark(&mut numbers.taken, seq, true);
        numbers
    }

    /// The highest moved on to `seq`, past `skipped` numbers, `counted` lost or not.
    pub(crate) fn advance(&mut self, seq: Seq, skipped: u16, counted: bool) {
        if skipped >= REMEMBERED {
            self.taken = [0; WORDS];
            self.lost = [if counted { u64::MAX } else { 0 }; WORDS];
        } else {
            for behind in (1..REMEMBERED).take(usize::from(skipped)) {
                self.hold(back(seq, behind), false, counted);
            }
        }
        self.hold(seq, true, false);
    }

    /// `seq`, `behind` the highest, arrives.
    pub(crate) fn late(&mut self, seq: Seq, behind: u64) -> Late {
        if behind >= u64::from(REMEMBERED) || holds(&self.taken, seq) {
            return Late::Copy;
        }
        let late = if holds(&self.lost, seq) { Late::Lost } else { Late::Uncounted };
        self.hold(seq, true, false);
        late
    }

    /// `seq` is `taken`, or `lost`, or neither.
    pub(crate) fn hold(&mut self, seq: Seq, taken: bool, lost: bool) {
        mark(&mut self.taken, seq, taken);
        mark(&mut self.lost, seq, lost);
    }
}

/// The number `behind` before `seq`.
pub(crate) fn back(seq: Seq, behind: u16) -> Seq {
    Seq::new(seq.get().wrapping_sub(behind))
}

fn place(seq: Seq) -> (usize, u64) {
    let place = seq.get() % REMEMBERED;
    (usize::from(place / 64), 1_u64.checked_shl(u32::from(place % 64)).unwrap_or(0))
}

fn holds(map: &[u64; WORDS], seq: Seq) -> bool {
    let (word, bit) = place(seq);
    map.get(word).is_some_and(|word| word & bit != 0)
}

fn mark(map: &mut [u64; WORDS], seq: Seq, on: bool) {
    let (word, bit) = place(seq);
    if let Some(word) = map.get_mut(word) {
        *word = if on { *word | bit } else { *word & !bit };
    }
}
