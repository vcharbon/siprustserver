//! The audit waivers an endpoint's own deviations need, derived from what its
//! spec declares: each stray it sends during the call or once its dialog
//! ended, its INVITE re-attempted on its Call-ID, its answered INVITE copied
//! late, its broken `o=` continuity, its answer on a CANCEL and its
//! establishing ACK withheld, no other. Each waiver names the endpoint's agent, the party the
//! audit charges, never its role; a deviation the call may end before sending
//! is waived conditionally.

use rfc_rules::RuleId;
use sip_message::DelayedAutomatic;

use super::{ActorCall, ActorSpec, GoalStep, LateCopy, Reattempt, Stray};
use crate::WaiverScope;

impl ActorSpec {
    /// The waivers this endpoint's declared deviations need, on its agent.
    pub fn waivers(&self) -> Vec<WaiverScope> {
        let party = self.agent.name().to_string();
        let mut out = Vec::new();
        let in_call = self.goals.iter().filter_map(|g| match g.step {
            GoalStep::Stray(stray) => Some(stray),
            _ => None,
        });
        for stray in in_call.chain(self.side_acts.after_end.map(|l| l.stray)) {
            out.extend(stray_waivers(&party, stray));
        }
        if self.side_acts.reattempt.is_some() {
            let why = format!("{party} re-attempts its INVITE on its Call-ID (RFC 3261 §8.1.3.5)");
            for rule in Reattempt::BROKEN_RULES {
                out.push(waiver(*rule, &why, &party).on_method("INVITE").conditional());
            }
        }
        if self.side_acts.late_copy == Some(LateCopy::Invite) {
            let why = format!("{party} copies its answered INVITE late (RFC 6026 §7.2)");
            let copy = waiver(RuleId::RequestCopyAfterFinal, &why, &party);
            out.push(copy.on_method("INVITE").conditional());
        }
        if self.media.origin_break().is_some() {
            let why = format!("{party} breaks its own o= continuity (RFC 3264 §8)");
            out.push(waiver(RuleId::SdpOriginContinuity, &why, &party).conditional());
        }
        if self.answers.answer_on_cancel {
            let why = format!("{party}'s answer crosses the CANCEL (RFC 3261 §9.2)");
            out.push(waiver(RuleId::No200AfterCancel, &why, &party).conditional());
        }
        if self.delayed.contains(&DelayedAutomatic::establishing_ack_withheld()) {
            let why = format!("{party} withholds its ACK: the far end's give-up is under test");
            out.push(waiver(RuleId::NoAckToDialogCreating2xx, &why, &party));
        }
        out
    }
}

impl ActorCall {
    /// The call's audit waivers: each endpoint's ([`ActorSpec::waivers`]).
    pub fn waivers(&self) -> Vec<WaiverScope> {
        self.actors.iter().flat_map(ActorSpec::waivers).collect()
    }
}

/// The rules `stray` breaks by being one, on its method, conditionally: the
/// call may end before it leaves.
fn stray_waivers(party: &str, stray: Stray) -> Vec<WaiverScope> {
    let why = format!("{party} sends {} on purpose (RFC 3261 §12.2.2)", stray.label());
    let method = stray.method.as_str();
    let rules = stray.method.broken_rules();
    rules.iter().map(|r| waiver(*r, &why, party).on_method(method).conditional()).collect()
}

fn waiver(rule: RuleId, why: &str, party: &str) -> WaiverScope {
    WaiverScope::rule(rule.token(), why).on_party(party)
}
