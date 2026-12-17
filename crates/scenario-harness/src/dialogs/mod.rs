//! The dialog state of a simulated UA (RFC 3261 §12) and the one judge of the
//! in-dialog requests it receives, shared by the fluent agent, the reactive
//! actor and the scenario interpreter.
//!
//! - `table` — [`DialogTable`]: the dialogs one UA holds, fed from both
//!   directions, and the verdict on each received in-dialog request.
//! - `verdict` — [`DialogVerdict`]: what is wrong with a request, its rule
//!   name, and the wire answer a UA gives it.
//! - `judge` — [`DialogJudge`]: one UA's table and the verdicts it recorded,
//!   gated by the harness or handed to a driver.
//! - `loss_vantage` — [`LossVantage`]: what the table asks of its lane's loss
//!   facts while the call runs, through [`rfc_rules::loss`] (ADR-0071).
//! - `dialog_end` — [`DialogEnd`]: what ended a dialog, and which side sent
//!   it.
//! - `wire_losses` — the run's recording as that lane's provider: its loss
//!   facts, and where it shows a request's sender learned of its dialog's
//!   end.
//! - `wire_ahead` — [`AheadOfFinal`]: what the run's recording shows of a
//!   request the UA sent reaching the peer before the final that ended its
//!   dialog took effect there, or what a load call's loss-fact store shows
//!   of it.
//!
//! Two requests on an ended dialog draw no verdict:
//! - a PRACK on an early dialog a non-2xx final ended (RFC 3262 §3);
//! - a NOTIFY of a subscription the UA opened, after a BYE (RFC 5057 §5.2).
//!
//! On an early dialog the UA's own non-2xx final ended, a request of the peer
//! draws a 481 that is a finding only of a rule it broke on the early dialog
//! ([`VerdictKind::Crossed`]), until the caller's own ACK of that final, or a
//! new INVITE of the caller, reached the UA (RFC 3261 §17.2.1): till then it
//! may cross the final.
//!
//! On an early dialog a non-2xx final of either side ended, a 2xx to a
//! request the UA sent is a `dialog-ended-answered` finding only when the
//! request reached the peer after the final took effect there, the UA's own
//! final arriving or the peer sending its own, whenever the 2xx arrives: the
//! peer took one before on the live dialog (§12.3). The UA's messages are
//! taken to reach the peer in the order it sent them, so one it sent before
//! its own final, or before the peer's reached it, was so taken; on a run
//! that declares a loss model, the wire record shows when a copy arrived, and
//! on a load call, the call's loss-fact store when a copy left ahead of the
//! UA's own final.
//!
//! On a run that declares a loss model, and on a load call, the table asks
//! the lane's loss facts (the run's recording, a load call's loss-fact store)
//! whether a loss explains a verdict, as it judges it ([`LossVantage`]). On
//! a dialog a final or a BYE ended, whichever side sent it, a request of the
//! peer draws a 481 that is a finding only of a rule it broke on the dialog
//! before that end when they show it a retransmission whose lost first copy
//! the peer sent before it sent that end itself, or no later than it read
//! the UA's from its socket (§12.2.2, §15.1.2, §17.1.2.2); on a load call,
//! whose store keeps no record of the peer, the peer's BYE or non-2xx final
//! ends the dialog at its first copy the UA met, lost or not, the UA's own at
//! its first copy delivered, where it left when none is recorded (§12.3).
//! Any other, and any on a run that declares no loss model, is a
//! `dialog-ended` finding.
//!
//! A CSeq gone backwards behind a lost copy of its transaction (a later
//! request overtook it), or a CSeq skipping over requests all lost on their
//! way to the UA, is answered as ever (500, taken) and no finding
//! ([`VerdictKind::LossExplained`], RFC 3261 §12.2.2).
//!
//! A verdict fails the run unless a `dialog-…` waiver naming the receiving UA
//! opts it out (`WaiverScope::rule(DIALOG_UNKNOWN, why).on_party("alice")`);
//! one naming no UA covers nothing.

mod dialog_end;
mod judge;
mod loss_vantage;
mod reliable;
mod table;
mod verdict;
mod wire_ahead;
mod wire_losses;

pub use dialog_end::{DialogEnd, Ending};
pub use judge::{
    covers, covers_at, is_partyless_dialog_waiver, DialogJudge, DialogJudging, DialogOptIns,
    RecordedVerdict, Sender,
};
pub use loss_vantage::{LaneLosses, LossVantage};
pub use table::{BackwardsCseq, DialogState, DialogTable};
pub use verdict::{
    DialogVerdict, VerdictKind, DIALOG_CSEQ_BACKWARDS, DIALOG_CSEQ_SKIP, DIALOG_EARLY_REQUEST,
    DIALOG_ENDED, DIALOG_ENDED_ANSWERED, DIALOG_UNKNOWN,
};
pub use wire_ahead::AheadOfFinal;

#[cfg(test)]
mod tests;
