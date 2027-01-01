//! The index of a packet: the 48 bits of an SRTP packet estimated from its
//! sequence number (RFC 3711 §3.3.1, appendix A), and the window that tells
//! an index not taken yet from any other (RFC 3711 §3.3.2).

use crate::refusal::Refusal;

/// The indices behind the highest one a context still tells apart (RFC 3711
/// §3.3.2 asks for 64 at least). An index further behind is refused.
pub const REPLAY_WINDOW: u64 = 1024;

/// [`REPLAY_WINDOW`] of a [`ShortProtector`](crate::ShortProtector).
pub const SHORT_WINDOW: u64 = 128;

const WORD_BITS: u64 = 64;
const HALF_SEQUENCE: u32 = 1 << 15;

/// The index of number 0 at rollover counter 1.
const FIRST_ROLLOVER: u64 = 1 << 16;

/// The highest index taken of one source, and which of those behind it were,
/// 64 a word.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Recent<const WORDS: usize> {
    highest: Option<u64>,
    /// Bit `b` of word `w` is the index `64 * w + b` behind the highest.
    taken: [u64; WORDS],
}

/// [`REPLAY_WINDOW`] indices.
pub(crate) type Window = Recent<16>;

impl<const WORDS: usize> Default for Recent<WORDS> {
    fn default() -> Self {
        Self { highest: None, taken: [0; WORDS] }
    }
}

impl<const WORDS: usize> Recent<WORDS> {
    pub(crate) const fn highest(&self) -> Option<u64> {
        self.highest
    }

    /// The index of the packet numbered `seq`: [`nearest`] to the highest one,
    /// or at rollover counter 0 when none was taken.
    pub(crate) fn estimate(&self, seq: u16) -> Result<u64, Refusal> {
        self.highest.map_or(Ok(seq.into()), |highest| nearest(highest, seq))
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

/// The index of the packet numbered `seq` whose source had `highest`, by the
/// pseudocode of RFC 3711 appendix A, its rollover counters not taken modulo
/// 2^32: one before the first counter is refused as too old, one past the last
/// as the end of the key.
fn nearest(highest: u64, seq: u16) -> Result<u64, Refusal> {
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

/// The indices, two at most, a receiver tries for the packet numbered `seq` of
/// a source it took no packet of under its key.
///
/// `carried` is the highest index of the source under the key before: its
/// rollover counter goes on (RFC 3711 §3.3.1), or the peer started it again at
/// 0. Without one, or where it goes on at 0, the counter is 0 (RFC 4568 §6.4),
/// or 1 where a low number may come after a rollover whose first packets were
/// missed.
pub(crate) fn first_indices(seq: u16, carried: Option<u64>) -> (u64, Option<u64>) {
    let at_zero = u64::from(seq);
    match carried.map(|highest| nearest(highest, seq)) {
        Some(Ok(index)) if index != at_zero => (index, Some(at_zero)),
        _ if u32::from(seq) < HALF_SEQUENCE => (at_zero, Some(at_zero | FIRST_ROLLOVER)),
        _ => (at_zero, None),
    }
}

/// The bit of the index `behind` the highest, in its word.
const fn bit(behind: u64) -> u64 {
    1_u64.rotate_left((behind % WORD_BITS) as u32)
}

/// `taken` with every index `ahead` further behind the highest.
fn moved_back<const WORDS: usize>(taken: &[u64; WORDS], ahead: u64) -> [u64; WORDS] {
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
