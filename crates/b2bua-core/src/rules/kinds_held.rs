//! What a call's record holds of a decision's statements and advertisements
//! by message kind. Where a decision's features are folded into the call,
//! each list keeps, in order, its first [`KINDS_MAX`] entries that can apply
//! to a message: in the call's stated set and in every set it holds (a leg's
//! own, the one a set reverts to), and in the advertisement arm. An entry that
//! applies to no message ([`stated_headers::can_stamp`],
//! [`capabilities::can_advertise`]: a statement of no header the stamp
//! restates among them) and an entry past the bound are left out and reported
//! with their count, once per fold and reason for the statements of every set
//! together and once for the advertisements
//! ([`BufferedObservabilityEffect::StatedTextSkipped`]); the decision stands.
//! A tree of sets past the header-updates gauge's walk is held as far as the
//! walk reaches: the gauge reads it past every cap.

use std::ops::ControlFlow;

use call::features::{FeatureActivations, StatedHeaders};
use call::message_kind::KINDS_MAX;

use crate::caps::STATED_SETS_MAX;
use crate::effects::BufferedObservabilityEffect;
use crate::rules::{capabilities, stated_headers};

/// Holds `features`' lists by message kind to the entries that can apply,
/// handing back the reports of what was left out.
pub fn hold(features: &mut FeatureActivations) -> Vec<BufferedObservabilityEffect> {
    let mut reports = features.stated_headers.as_mut().map(hold_stated).unwrap_or_default();
    if let Some(arm) = features.advertise_capabilities.as_mut() {
        let mut left = Left::default();
        left.keep(&mut arm.by_kind, capabilities::can_advertise);
        reports.extend(left.reported(
            "advertisement",
            "naming no message whose advertisement is read from a declaration, or stating no half",
        ));
    }
    reports
}

/// [`hold`] for the statements by kind of `root` and of every set it holds.
pub fn hold_stated(root: &mut StatedHeaders) -> Vec<BufferedObservabilityEffect> {
    let mut left = Left::default();
    let mut sets = vec![root];
    let _walked = bounds::bounded(STATED_SETS_MAX.saturating_add(1), || {
        let Some(set) = sets.pop() else {
            return ControlFlow::Break(());
        };
        let StatedHeaders { by_kind, legs, reverts_to, .. } = set;
        left.keep(by_kind, stated_headers::can_stamp);
        sets.extend(legs.values_mut());
        sets.extend(reverts_to.as_deref_mut());
        ControlFlow::Continue(())
    });
    left.reported(
        "stated header",
        "naming no message sent on its face that takes a statement, or stating no header free \
         to restate",
    )
}

/// The entries one fold left out of one kind of list.
#[derive(Default)]
struct Left {
    applying_to_none: usize,
    past_the_bound: usize,
}

impl Left {
    /// `list` held to its first [`KINDS_MAX`] entries that `applies` to.
    fn keep<T>(&mut self, list: &mut Vec<T>, applies: impl Fn(&T) -> bool) {
        let listed = list.len();
        list.retain(|entry| applies(entry));
        let dropped = listed.saturating_sub(list.len());
        self.applying_to_none = self.applying_to_none.saturating_add(dropped);
        let past = list.len().saturating_sub(KINDS_MAX);
        self.past_the_bound = self.past_the_bound.saturating_add(past);
        list.truncate(KINDS_MAX);
    }

    /// One report per reason an entry was left out for, `what` naming the
    /// list and `applying_to_none` why its entries apply to no message.
    fn reported(&self, what: &str, applying_to_none: &str) -> Vec<BufferedObservabilityEffect> {
        let mut reports = Vec::new();
        if self.applying_to_none > 0 {
            reports.push(BufferedObservabilityEffect::StatedTextSkipped {
                detail: format!(
                    "{what}: {} by message kind {applying_to_none}: left out of the call",
                    entries(self.applying_to_none)
                ),
            });
        }
        if self.past_the_bound > 0 {
            reports.push(BufferedObservabilityEffect::StatedTextSkipped {
                detail: format!(
                    "{what}: {} by message kind past the first {KINDS_MAX} of a list: left out \
                     of the call",
                    entries(self.past_the_bound)
                ),
            });
        }
        reports
    }
}

fn entries(n: usize) -> String {
    if n == 1 {
        "1 entry".to_string()
    } else {
        format!("{n} entries")
    }
}

#[cfg(test)]
mod tests;
