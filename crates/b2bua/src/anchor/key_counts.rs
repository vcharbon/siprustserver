//! What a worker counted of its calls' media keys: the descriptions refused
//! for them, by the side they came on and why ([`KeysRefusedCounts`]), and the
//! renewals of a side's keys, by what they were owed for ([`KeyRenewals`]).

use b2bua_core::anchor::RenewalCause;

use super::{AnchorSideId, KeysRefused};

const SIDES: [AnchorSideId; 2] = [AnchorSideId::Caller, AnchorSideId::Callee];

/// The descriptions refused for their keys, by side and reason: an offer
/// answered 488, or a description nothing refuses, whose call ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeysRefusedCounts {
    counts: [[u64; KeysRefused::LABELS.len()]; SIDES.len()],
}

impl KeysRefusedCounts {
    /// Every count with its side and the name of its reason, the caller
    /// side's first, each in the order of [`KeysRefused::LABELS`].
    pub fn rows(&self) -> impl Iterator<Item = (AnchorSideId, &'static str, u64)> + '_ {
        SIDES.into_iter().zip(&self.counts).flat_map(|(side, row)| {
            KeysRefused::LABELS.into_iter().zip(row).map(move |(why, n)| (side, why, *n))
        })
    }

    /// These counts, the one of `side` and `why` set to `n`: counts stated by
    /// a reader that did not take them.
    pub fn with(mut self, side: AnchorSideId, why: KeysRefused, n: u64) -> Self {
        if let Some(count) = self.count(side, why) {
            *count = n;
        }
        self
    }

    pub(crate) fn add(&mut self, side: AnchorSideId, why: KeysRefused) {
        if let Some(count) = self.count(side, why) {
            *count = count.saturating_add(1);
        }
    }

    fn count(&mut self, side: AnchorSideId, why: KeysRefused) -> Option<&mut u64> {
        let row = self.counts.get_mut(SIDES.iter().position(|known| *known == side)?)?;
        row.get_mut(KeysRefused::LABELS.iter().position(|label| *label == why.label())?)
    }
}

/// Renewals of a side's keys, by what they were owed for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyRenewals {
    /// The call dialled another leg.
    pub dialled: u64,
    /// The side's party moved.
    pub moved: u64,
}

impl KeyRenewals {
    pub(crate) fn add(&mut self, cause: RenewalCause) {
        match cause {
            RenewalCause::Dialled => self.dialled += 1,
            RenewalCause::Moved => self.moved += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sip_message::sdp_secure::{AnswerRefused, OfferRefused};

    /// Every reason a description is refused for is counted under its own
    /// name, on its own side.
    #[test]
    fn each_reason_is_counted_under_its_name_and_side() {
        let reasons = [
            KeysRefused::Offer(OfferRefused::NoSrtp),
            KeysRefused::Offer(OfferRefused::NoSuite),
            KeysRefused::Offer(OfferRefused::SrtpNotAllowed),
            KeysRefused::Offer(OfferRefused::Downgrade),
            KeysRefused::Offer(OfferRefused::SuiteChanged),
            KeysRefused::Offer(OfferRefused::OwnKeyReturned),
            KeysRefused::Answer(AnswerRefused::OwnKeyReturned),
            KeysRefused::Answer(AnswerRefused::BadAnswer),
            KeysRefused::MovedInAnswer,
            KeysRefused::ForkSuite,
        ];
        for side in SIDES {
            for why in reasons {
                let mut counts = KeysRefusedCounts::default();
                counts.add(side, why);
                let counted: Vec<_> = counts.rows().filter(|(.., n)| *n > 0).collect();
                assert_eq!(counted, [(side, why.label(), 1)]);
                assert_eq!(counts, KeysRefusedCounts::default().with(side, why, 1));
            }
        }
    }
}
