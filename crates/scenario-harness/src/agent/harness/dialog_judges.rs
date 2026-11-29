//! The dialog tables a harness judges, one per UA it binds, each reading
//! from the run's recording what the wire shows beyond the UA's own sight.

use std::net::SocketAddr;
use std::sync::Arc;

use super::Harness;
use crate::dialogs::{AheadOfFinal, DialogJudge, LossVantage};

impl Harness {
    /// A harness-judged dialog table for the UA `party` at `addr`, gated at
    /// [`finish`](Self::finish). On a fabric that runs a loss model it asks
    /// the recording's loss facts whether a loss explains a CSeq out of
    /// sequence or a request crossing the final or the BYE that ended its
    /// dialog ([`LossVantage::from_wire`]), and reads from it the requests of
    /// the UA that reached the peer before the final ending their dialog took
    /// effect there; on any other run no loss explains a verdict.
    pub(crate) fn dialog_judge(&self, party: &str, addr: SocketAddr) -> Arc<DialogJudge> {
        let judge = DialogJudge::harnessed(party, self.dialog_opt_ins.clone());
        if self.lossy {
            let channel = self.recording.channel();
            judge.explain_losses(
                LossVantage::from_wire(channel.clone(), addr),
                AheadOfFinal::from_wire(channel),
            );
        }
        let judge = Arc::new(judge);
        self.judges.borrow_mut().push(judge.clone());
        judge
    }
}
