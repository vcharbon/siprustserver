//! The places a dialog table stamps on a dialog where its lane's provider
//! keeps no record to search them in ([`LossVantage::stamp`], a load call's
//! loss-fact store): the UA's own BYE as it left, the peer's where its copy
//! the UA took arrived, the BYE end that followed, and each raise of the
//! remote CSeq where the request that raised it arrived. Boxed apart, made on
//! the first place stamped, so a dialog on a lane that stamps nothing holds
//! an empty pointer only.
//!
//! [`LossVantage::stamp`]: crate::dialogs::LossVantage::stamp

use crate::held::HeldBytes;

/// A BYE the table stamped: its CSeq, its top-Via branch, and its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::dialogs) struct StampedBye {
    pub(in crate::dialogs) cseq: u32,
    pub(in crate::dialogs) branch: Option<String>,
    pub(in crate::dialogs) at: u64,
}

/// One dialog's stamped places, each in its lane's order.
#[derive(Debug, Clone, Default)]
pub(super) struct Stamps {
    /// The last BYE the UA sent on the dialog, at its place as it left.
    sent_bye: Option<StampedBye>,
    /// The last BYE the UA took on the dialog, at its copy's arrival.
    taken_bye: Option<StampedBye>,
    /// The BYE that ended the dialog, the first of them.
    end: Option<StampedBye>,
    /// Each raise of the remote CSeq, and the place the request that raised
    /// it arrived at.
    raised: Vec<(u32, u64)>,
}

impl Stamps {
    /// The stamps `slot` holds, made on the first place stamped, with `stamp`
    /// itself; `None` where the lane stamps nothing.
    pub(super) fn at(
        slot: &mut Option<Box<Stamps>>,
        stamp: Option<u64>,
    ) -> Option<(&mut Stamps, u64)> {
        let at = stamp?;
        Some((slot.get_or_insert_with(Box::default), at))
    }

    /// The UA sent the BYE numbered `cseq` on `branch` at `at`.
    pub(super) fn bye_sent(&mut self, cseq: u32, branch: Option<String>, at: u64) {
        self.sent_bye = Some(StampedBye { cseq, branch, at });
    }

    /// The UA took the peer's BYE numbered `cseq` on `branch`, its copy
    /// arrived at `at`.
    pub(super) fn bye_taken(&mut self, cseq: u32, branch: Option<String>, at: u64) {
        self.taken_bye = Some(StampedBye { cseq, branch, at });
    }

    /// The BYE numbered `cseq`, the peer's when `by_peer`, ended the dialog.
    pub(super) fn bye_ended(&mut self, cseq: u32, by_peer: bool) {
        let bye = if by_peer { &self.taken_bye } else { &self.sent_bye };
        self.end = bye.as_ref().filter(|b| b.cseq == cseq).cloned();
    }

    /// The BYE that ended the dialog, as the table stamped it.
    pub(super) fn end(&self) -> Option<&StampedBye> {
        self.end.as_ref()
    }

    /// The remote CSeq rose to `cseq`, by a request arrived at `at`.
    pub(super) fn raised(&mut self, cseq: u32, at: u64) {
        self.raised.push((cseq, at));
    }

    /// The place the first request numbered above `cseq` arrived at.
    pub(super) fn first_above(&self, cseq: u32) -> Option<u64> {
        self.raised.iter().find(|(n, _)| *n > cseq).map(|(_, at)| *at)
    }
}

impl HeldBytes for Stamps {
    fn held_bytes(&self) -> usize {
        let Stamps { sent_bye, taken_bye, end, raised } = self;
        let bye = |b: &Option<StampedBye>| {
            b.as_ref().and_then(|b| b.branch.as_ref()).map_or(0, HeldBytes::held_bytes)
        };
        bye(sent_bye) + bye(taken_bye) + bye(end) + raised.held_bytes()
    }
}
