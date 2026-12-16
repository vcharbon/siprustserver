//! A set of lawful oddities a writer may put into what it sends: one bit per
//! oddity, named by the oddity's label. A header block's spelling
//! ([`crate::head_quirks`]) and a hand-framed multipart body
//! ([`crate::ugly_framing`]) are each such a set.

use std::marker::PhantomData;

/// One lawful oddity: its bit and its name.
pub trait Quirk: Copy + 'static {
    /// Every oddity of the kind, in label order.
    const ALL: &'static [Self];

    /// The oddity's bit, unique within its kind.
    fn bit(self) -> u16;

    /// The oddity's name.
    fn label(self) -> &'static str;
}

/// A set of `Q` oddities.
pub struct QuirkSet<Q> {
    bits: u16,
    kind: PhantomData<Q>,
}

impl<Q: Quirk> QuirkSet<Q> {
    /// The empty set.
    pub const NONE: Self = QuirkSet { bits: 0, kind: PhantomData };

    /// The set of `quirks`.
    pub fn of(quirks: &[Q]) -> Self {
        Self::raw(quirks.iter().fold(0, |acc, q| acc | q.bit()))
    }

    /// The set whose bits `bits` names, unknown bits left out.
    pub fn from_bits(bits: u16) -> Self {
        Self::raw(bits & Self::of(Q::ALL).bits)
    }

    /// The set without `q`.
    pub fn without(self, q: Q) -> Self {
        Self::raw(self.bits & !q.bit())
    }

    pub fn has(self, q: Q) -> bool {
        self.bits & q.bit() != 0
    }

    pub fn is_empty(self) -> bool {
        self.bits == 0
    }

    /// The quirks' names joined by `+`, `none` for the empty set.
    pub fn label(self) -> String {
        let names: Vec<&str> = Q::ALL.iter().filter(|q| self.has(**q)).map(|q| q.label()).collect();
        if names.is_empty() {
            "none".to_string()
        } else {
            names.join("+")
        }
    }

    fn raw(bits: u16) -> Self {
        QuirkSet { bits, kind: PhantomData }
    }
}

impl<Q> Clone for QuirkSet<Q> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Q> Copy for QuirkSet<Q> {}

impl<Q> PartialEq for QuirkSet<Q> {
    fn eq(&self, other: &Self) -> bool {
        self.bits == other.bits
    }
}

impl<Q> Eq for QuirkSet<Q> {}

impl<Q> Default for QuirkSet<Q> {
    fn default() -> Self {
        QuirkSet { bits: 0, kind: PhantomData }
    }
}

impl<Q: Quirk> std::fmt::Debug for QuirkSet<Q> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "QuirkSet({})", self.label())
    }
}
