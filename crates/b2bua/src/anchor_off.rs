//! The media relay anchor's hooks in a build without the `media` feature: the
//! worker is given no relay, no call carries an anchor, and each hook leaves
//! the call as it is. Each item stands in for its namesake of the feature's
//! `anchor` module, so the router reaches either through one path.

use call::Call;

/// What a discarded turn left its call holding outside the record: nothing.
pub(crate) struct Discarded;

impl Discarded {
    /// What no discarded turn leaves: no call holds an anchor without the
    /// feature, so nothing is kept outside the record.
    pub(crate) fn none() -> Self {
        Self
    }

    /// What `call`, the discarded turn's result, leaves outside the record:
    /// no call holds an anchor without the feature, so it keeps nothing.
    pub(crate) fn of(_call: &Call) -> Self {
        Self
    }

    /// Leaves `record` as it is.
    pub(crate) fn keep_on(&self, _record: &mut Call) {}
}

/// Leaves `to` as it is.
pub(crate) fn carry_anchor(_from: &Call, _to: &mut Call) {}
