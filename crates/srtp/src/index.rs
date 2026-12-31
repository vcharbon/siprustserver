//! The index of a packet: the 48 bits of an SRTP packet estimated from its
//! sequence number (RFC 3711 §3.3.1, appendix A), and the window that tells
//! an index not taken yet from any other (RFC 3711 §3.3.2).

use crate::refusal::Refusal;

/// The indices behind the highest one a context still tells apart (RFC 3711
/// §3.3.2 asks for 64 at least). An index further behind is refused.
pub const REPLAY_WINDOW: u64 = 1024;

const WORD_BITS: u64 = 64;
const WORDS: usize = 16;
const HALF_SEQUENCE: u32 = 1 << 15;

/// The highest index taken of one source, and which of those behind it were.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Window {
    highest: Option<u64>,
    /// Bit `b` of word `w` is the index `64 * w + b` behind the highest.
    taken: [u64; WORDS],
}

impl Window {
    /// The index of the packet numbered `seq`, by the pseudocode of RFC 3711
    /// appendix A, its rollover counters not taken modulo 2^32: one before
    /// the first counter is refused as too old, one past the last as the end
    /// of the key.
    pub(crate) fn estimate(&self, seq: u16) -> Result<u64, Refusal> {
        let Some(highest) = self.highest else { return Ok(u64::from(seq)) };
        let [_, _, r0, r1, r2, r3, s0, s1] = highest.to_be_bytes();
        let roc = u32::from_be_bytes([r0, r1, r2, r3]);
        let last = u32::from(u16::from_be_bytes([s0, s1]));
        let new = u32::from(seq);
        let roc = if last < HALF_SEQUENCE {
            if new > last.saturating_add(HALF_SEQUENCE) {
                roc.checked_sub(1).ok_or(Refusal::TooOld)?
            } else {
                roc
            }
        } else if last.saturating_sub(HALF_SEQUENCE) > new {
            roc.checked_add(1).ok_or(Refusal::KeyExhausted)?
        } else {
            roc
        };
        Ok((u64::from(roc) << 16) | u64::from(seq))
    }

    /// Whether `index` was never taken.
    pub(crate) fn check(&self, index: u64) -> Result<(), Refusal> {
        let Some(behind) = self.highest.and_then(|highest| highest.checked_sub(index)) else {
            return Ok(());
        };
        let word = usize::try_from(behind / WORD_BITS).ok().and_then(|w| self.taken.get(w));
        match word {
            None => Err(Refusal::TooOld),
            Some(word) if word & bit(behind) != 0 => Err(Refusal::Repeated),
            Some(_) => Ok(()),
        }
    }

    /// Takes `index`, which [`check`](Self::check) let through.
    pub(crate) fn take(&mut self, index: u64) {
        let highest = self.highest.map_or(index, |highest| highest.max(index));
        if let Some(ahead) = self.highest.and_then(|before| highest.checked_sub(before)) {
            self.taken = moved_back(&self.taken, ahead);
        }
        self.highest = Some(highest);
        let behind = highest.saturating_sub(index);
        let word = usize::try_from(behind / WORD_BITS).ok().and_then(|w| self.taken.get_mut(w));
        if let Some(word) = word {
            *word |= bit(behind);
        }
    }

    /// A window whose highest index is `highest`, the one index taken.
    #[cfg(test)]
    pub(crate) fn at(highest: u64) -> Self {
        let mut window = Self::default();
        window.take(highest);
        window
    }
}

/// The bit of the index `behind` the highest, in its word.
const fn bit(behind: u64) -> u64 {
    1_u64.rotate_left((behind % WORD_BITS) as u32)
}

/// `taken` with every index `ahead` further behind the highest.
fn moved_back(taken: &[u64; WORDS], ahead: u64) -> [u64; WORDS] {
    let words = usize::try_from(ahead / WORD_BITS).unwrap_or(usize::MAX);
    let bits = (ahead % WORD_BITS) as u32;
    let mut moved = [0; WORDS];
    let whole = taken.iter().copied();
    let carried = core::iter::once(0).chain(whole.clone());
    for (to, (word, below)) in moved.iter_mut().skip(words).zip(whole.zip(carried)) {
        let carry = u64::BITS.checked_sub(bits).and_then(|up| below.checked_shr(up));
        *to = word.checked_shl(bits).unwrap_or(0) | carry.unwrap_or(0);
    }
    moved
}
