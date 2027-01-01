//! A run told to hang up ([`crate::HangUp`]): its script stops where it stands,
//! every leg ends its own call, and what is still open at the end is named.

use pivot_schema::bundle::Failure;
use tokio::time::Instant;

use super::dispatch::opens_dialog;
use super::Runner;
use crate::gate::Inbound;
use crate::settle;

impl<'a, 'p> Runner<'a, 'p> {
    /// Whether the run was told to hang up, its script stopped the first time
    /// this reads it so: the steps the script never ran fail the flow as
    /// incomplete, and a ladder still owed repeats is dropped with it. A run
    /// told after its last step keeps the verdict its flow earned; that it was
    /// stopped is [`Outcome::hung_up`](crate::Outcome::hung_up)'s to say.
    pub(super) fn hanging_up(&mut self) -> bool {
        if self.hung_up.is_none() && self.lane.hangup.raised() {
            self.hung_up = Some(Instant::now());
            self.pending_repeats.clear();
            let pending = self.instance.cursor().pending();
            if self.abandoned.is_none() && !pending.is_empty() {
                self.instance.fail(Failure::FlowIncomplete { pending });
            }
            self.end_script(None, None);
        }
        self.hung_up.is_some()
    }

    /// The leg of an initial INVITE that reaches a run whose script ended: claimed
    /// as the flow claims one, so the close refuses it (RFC 3261 §21.4.18).
    /// `None` on any other datagram, and where no leg can claim it.
    pub(super) fn claims_late(&mut self, actor: &str, inbound: &Inbound) -> Option<String> {
        if self.abandoned.is_none() || !opens_dialog(inbound) {
            return None;
        }
        self.leg_of(actor, inbound).ok()
    }

    /// What a run told to hang up leaves open, by leg and in words, read while
    /// its close still stands; `None` on a run nobody told. An INVITE no leg
    /// claimed is open too, and named as such.
    pub(super) fn left_open(&self) -> Option<Vec<String>> {
        self.hung_up?;
        let owed = self.open_obligations();
        let mut open: Vec<String> =
            owed.iter().map(|(leg, owed)| format!("leg {leg} {owed}")).collect();
        open.extend(settle::floor(&self.instance.recording(), self.now_us()).reasons());
        Some(open)
    }
}
