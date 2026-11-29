//! The places a dialog table stamps on a dialog where its lane's provider
//! keeps no record to search them in ([`LossVantage::stamp`], a load call's
//! loss-fact store): the UA's own BYE as it left, the peer's as the UA took
//! it, the BYE end that followed, and each raise of the remote CSeq. Boxed
//! apart, made on the first place stamped, so a dialog on a lane that stamps
//! nothing holds an empty pointer only.
//!
//! [`LossVantage::stamp`]: crate::dialogs::LossVantage::stamp

use crate::held::HeldBytes;

/// One dialog's stamped places, each in its lane's order.
#[derive(Debug, Clone, Default)]
pub(super) struct Stamps {
    /// The CSeq of the last BYE the UA sent on the dialog, and its place as
    /// it left.
    sent_bye: Option<(u32, u64)>,
    /// The CSeq of the last BYE the UA took on the dialog, and its place as
    /// the UA took it.
    taken_bye: Option<(u32, u64)>,
    /// The place of the BYE that ended the dialog, the first of them.
    end: Option<u64>,
    /// Each raise of the remote CSeq, and the place the request that raised
    /// it was taken at.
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

    /// The UA sent the BYE numbered `cseq` at `at`.
    pub(super) fn bye_sent(&mut self, cseq: u32, at: u64) {
        self.sent_bye = Some((cseq, at));
    }

    /// The UA took the peer's BYE numbered `cseq` at `at`.
    pub(super) fn bye_taken(&mut self, cseq: u32, at: u64) {
        self.taken_bye = Some((cseq, at));
    }

    /// The BYE numbered `cseq`, the peer's when `by_peer`, ended the dialog:
    /// its end stands at that BYE's own place.
    pub(super) fn bye_ended(&mut self, cseq: u32, by_peer: bool) {
        let bye = if by_peer { self.taken_bye } else { self.sent_bye };
        self.end = bye.filter(|(c, _)| *c == cseq).map(|(_, at)| at);
    }

    /// The place of the BYE that ended the dialog.
    pub(super) fn end(&self) -> Option<u64> {
        self.end
    }

    /// The remote CSeq rose to `cseq`, by a request taken at `at`.
    pub(super) fn raised(&mut self, cseq: u32, at: u64) {
        self.raised.push((cseq, at));
    }

    /// The place the first request numbered above `cseq` was taken at.
    pub(super) fn first_above(&self, cseq: u32) -> Option<u64> {
        self.raised.iter().find(|(n, _)| *n > cseq).map(|(_, at)| *at)
    }
}

impl HeldBytes for Stamps {
    fn held_bytes(&self) -> usize {
        let Stamps { sent_bye: _, taken_bye: _, end: _, raised } = self;
        raised.held_bytes()
    }
}
