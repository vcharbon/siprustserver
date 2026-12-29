//! What a call's record holds of a decision's statements and advertisements.
//! Where a decision's features are folded into the call, each list by message
//! kind keeps, in order, its first [`KINDS_MAX`] entries that can apply
//! to a message: in the call's stated set and in every set it holds (a leg's
//! own, the one a set reverts to), and in the advertisement arm. An entry that
//! applies to no message ([`stated_headers::can_stamp`],
//! [`capabilities::can_advertise`]: a statement of no header the stamp
//! restates among them) and an entry past the bound are left out and reported
//! with their count, once per fold and reason for the statements of every set
//! together and once for the advertisements
//! ([`BufferedObservabilityEffect::StatedTextSkipped`]); the decision stands.
//! A statement of a header no built message takes (any but a
//! [`Restatement::Free`] one) is left out of every scope it stands in,
//! and one report per fold names those headers. An advertisement that a decision
//! applying no route adds to the finals stays ([`hold_stated`]): the final it
//! authors is minted with it where it carries no line of the name.
//! A tree of sets past the header-updates gauge's walk is held as far as the
//! walk reaches: the gauge reads it past every cap. An advertisement, a face's
//! or a kind's, naming a method the stack refuses or an option tag it
//! withholds is left out and reported the same way, before the bound
//! ([`capabilities::unserved_in`]).

use std::collections::BTreeSet;
use std::ops::ControlFlow;

use call::features::{
    AdvertiseCapabilitiesFeature, AdvertisedCapabilities, FeatureActivations, StatedHeaders,
};
use call::header_update::{HeaderUpdate, SipHeaderUpdates};
use call::message_kind::KINDS_MAX;
use sip_message::header::{HeaderName, Restatement};

use crate::caps::STATED_SETS_MAX;
use crate::effects::BufferedObservabilityEffect;
use crate::rules::{capabilities, stated_headers};

/// Holds `features`' lists by message kind to the entries that can apply,
/// handing back the reports of what was left out.
pub fn hold(features: &mut FeatureActivations) -> Vec<BufferedObservabilityEffect> {
    let hold_route = |stated| hold_sets(stated, |_, _| false);
    let mut reports = features.stated_headers.as_mut().map(hold_route).unwrap_or_default();
    if let Some(arm) = features.advertise_capabilities.as_mut() {
        let unserved = hold_served(arm);
        if unserved > 0 {
            reports.push(BufferedObservabilityEffect::StatedTextSkipped {
                detail: format!(
                    "advertisement: {} naming a method this stack refuses or an option tag it \
                     withholds: left out of the call",
                    entries(unserved)
                ),
            });
        }
        let mut left = Left::default();
        left.keep(&mut arm.by_kind, capabilities::can_advertise);
        reports.extend(left.reported(
            "advertisement",
            "naming no message whose advertisement is read from a declaration, or stating no half",
        ));
    }
    reports
}

/// Leaves out of `arm` each declaration, a face's or a kind's, that names
/// what the stack does not serve ([`capabilities::unserved_in`]), handing back
/// how many it left out.
fn hold_served(arm: &mut AdvertiseCapabilitiesFeature) -> usize {
    let serves = |set: &AdvertisedCapabilities| capabilities::unserved_in(set).is_empty();
    let mut left_out = 0usize;
    for face in [&mut arm.toward_originator, &mut arm.toward_originated] {
        if face.as_ref().is_some_and(|set| !serves(set)) {
            *face = None;
            left_out = left_out.saturating_add(1);
        }
    }
    let listed = arm.by_kind.len();
    arm.by_kind.retain(|kind| serves(&kind.set));
    left_out.saturating_add(listed.saturating_sub(arm.by_kind.len()))
}

/// [`hold`] for the statements of a decision that applies no route, `root` and
/// every set it holds: an advertisement added to the finals stays, for the final
/// the decision authors ([`adds_an_advertisement`]).
pub fn hold_stated(root: &mut StatedHeaders) -> Vec<BufferedObservabilityEffect> {
    hold_sets(root, adds_an_advertisement)
}

/// Holds `root` and every set it holds, the finals keeping, beside the headers
/// a built message takes, the statements `stays` names.
fn hold_sets(
    root: &mut StatedHeaders,
    stays: fn(&str, &HeaderUpdate) -> bool,
) -> Vec<BufferedObservabilityEffect> {
    let mut left = Left::default();
    let mut unrestated = BTreeSet::new();
    let mut sets = vec![root];
    let _walked = bounds::bounded(STATED_SETS_MAX.saturating_add(1), || {
        let Some(set) = sets.pop() else {
            return ControlFlow::Break(());
        };
        let StatedHeaders {
            launched_invite,
            originator_finals,
            every_message,
            by_kind,
            legs,
            reverts_to,
        } = set;
        left.keep(by_kind, stated_headers::can_stamp);
        let by_kind = by_kind.iter_mut().map(|kind| &mut kind.headers);
        for stated in [launched_invite, every_message].into_iter().chain(by_kind) {
            keep_restatable(stated, &mut unrestated, |_, _| false);
        }
        keep_restatable(originator_finals, &mut unrestated, stays);
        sets.extend(legs.values_mut());
        sets.extend(reverts_to.as_deref_mut());
        ControlFlow::Continue(())
    });
    let mut reports = left.reported(
        "stated header",
        "naming no message sent on its face that takes a statement, or stating no header free \
         to restate",
    );
    if !unrestated.is_empty() {
        let names: Vec<String> = unrestated.into_iter().collect();
        reports.push(BufferedObservabilityEffect::StatedTextSkipped {
            detail: format!(
                "stated header: {} restated on no message already built: left out of the call",
                names.join(", ")
            ),
        });
    }
    reports
}

/// Leaves out of `stated` every statement of a header no built message takes
/// but the ones `stays` keeps, adding the header's name to `unrestated`.
fn keep_restatable(
    stated: &mut SipHeaderUpdates,
    unrestated: &mut BTreeSet<String>,
    stays: impl Fn(&str, &HeaderUpdate) -> bool,
) {
    stated.retain(|name, update| {
        let kept = stated_headers::restatable(name) || stays(name, update);
        if !kept {
            unrestated.insert(HeaderName::from(name.as_str()).as_wire_str().to_string());
        }
        kept
    });
}

/// Whether `update` adds a capability advertisement: stated where a message is
/// minted, only where it carries no line of `name`.
pub(super) fn adds_an_advertisement(name: &str, update: &HeaderUpdate) -> bool {
    update.adds() && HeaderName::restatement_of(name) == Restatement::AtMint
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
