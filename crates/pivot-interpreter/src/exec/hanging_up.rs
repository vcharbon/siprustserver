//! A run told to hang up ([`crate::HangUp`]): its script stops where it stands,
//! every leg ends its own call, and what is still open at the end is named.

use pivot_schema::bundle::Failure;
use tokio::time::Instant;

use super::Runner;
use crate::settle;

impl<'a, 'p> Runner<'a, 'p> {
    /// Whether the run was told to hang up, its script stopped the first time
    /// this reads it so: the steps the script never ran fail the flow as
    /// incomplete, so the verdict of a stopped run never reads as a pass of
    /// its document, and a ladder still owed repeats is dropped with it.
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

    /// What a run told to hang up leaves open, by leg and in words; `None` on
    /// a run nobody told.
    pub(super) fn left_open(&self) -> Option<Vec<String>> {
        self.hung_up?;
        let owed = self.close_obligations();
        let mut open: Vec<String> =
            owed.iter().map(|(leg, owed)| format!("leg {leg} {owed}")).collect();
        open.extend(settle::floor(&self.instance.recording(), self.now_us()).reasons());
        Some(open)
    }
}
