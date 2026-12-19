//! What the table asks its vantage on the lane's loss facts of a verdict it
//! judges ([`LossVantage`], ADR-0071): the crossing of a dialog's end, the
//! rule a request broke on the remote sequence.
//!
//! [`LossVantage`]: crate::dialogs::LossVantage

use std::net::SocketAddr;

use rfc_rules::loss::Explanation;
use sip_message::SipRequest;

use super::{DialogId, DialogTable, StampedEnd};
use crate::dialogs::dialog_end::DialogEnd;
use crate::dialogs::verdict::VerdictKind;

impl DialogTable {
    /// The loss explanation of `request`, taken from `sender`, on a dialog
    /// `end` ended, with the BYE or the final that ended it where the table
    /// stamped it
    /// ([`LossVantage::ended_dialog`]); `None` with no vantage.
    ///
    /// [`LossVantage::ended_dialog`]: crate::dialogs::LossVantage::ended_dialog
    pub(super) fn crossing(
        &self,
        request: &SipRequest,
        sender: SocketAddr,
        end: Option<(DialogEnd, Option<StampedEnd>)>,
    ) -> Option<Explanation> {
        let (losses, end) = (self.losses.as_ref()?, end?);
        Some(losses.ended_dialog(request, sender, end))
    }

    /// `kind`, the rule `request`, taken from `sender` on the dialog `id`,
    /// broke, as a [`VerdictKind::LossExplained`] with its explanation where
    /// the lane's loss facts explain it: a CSeq gone backwards behind a lost
    /// copy of its transaction ([`LossVantage::cseq_backwards`]), a CSeq
    /// skipping over requests all lost ([`LossVantage::cseq_gap`]) (RFC 3261
    /// §12.2.2, §17.1.2.2). Any other kind, or one no loss explains, stays.
    ///
    /// [`LossVantage::cseq_backwards`]: crate::dialogs::LossVantage::cseq_backwards
    /// [`LossVantage::cseq_gap`]: crate::dialogs::LossVantage::cseq_gap
    pub(super) fn explained_by_loss(
        &self,
        id: &DialogId,
        (request, sender): (&SipRequest, SocketAddr),
        kind: VerdictKind,
    ) -> (VerdictKind, Option<Explanation>) {
        let Some(losses) = &self.losses else { return (kind, None) };
        let explanation = match kind {
            VerdictKind::CseqBackwards { cseq, .. } => {
                let higher = self.dialogs.get(id).and_then(|d| d.first_above(cseq));
                losses.cseq_backwards(request, sender, higher)
            }
            VerdictKind::CseqSkip { last, .. } => losses.cseq_gap(request, sender, last),
            _ => return (kind, None),
        };
        match explanation.excuses() {
            true => (VerdictKind::LossExplained { broke: Box::new(kind) }, Some(explanation)),
            false => (kind, None),
        }
    }
}
