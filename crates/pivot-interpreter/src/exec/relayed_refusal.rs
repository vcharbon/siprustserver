//! A non-2xx INVITE final relayed under the To-tag of the callee fork it came
//! from: a forking proxy forwards a final under the tag of the branch that sent
//! it (RFC 3261 §16.7), and the final ends every early dialog of the INVITE
//! whatever tag it names (§12.3).

use sip_message::{Method, SipMessage};

use super::Runner;
use crate::close::{self, TakenInvites};
use crate::gate::{self, Inbound};
use crate::plan::CompiledStep;

/// The last non-2xx INVITE final a call's legs sent, as a relay of it reads.
pub(super) struct SentRefusal {
    /// Whether it ended the call's last callee transaction on a fork of its
    /// own: it rode a To-tag no provisional of its leg rang, and no leg of the
    /// call held an INVITE it took unanswered.
    last_on_own_fork: bool,
    /// How many INVITEs the call's legs had taken when it was sent.
    dialled: usize,
}

impl<'a, 'p> Runner<'a, 'p> {
    /// Note `message` where it is a non-2xx INVITE final `leg` just sent: it
    /// replaces what its call noted before.
    pub(super) fn note_refusal_sent(&mut self, leg: &str, message: &SipMessage) {
        let SipMessage::Response(response) = message else { return };
        if response.status() < 300 || *response.cseq().method() != Method::Invite {
            return;
        }
        let (Some(stack), Some(call)) =
            (self.stacks.get(leg), self.instance.plan().call_of_leg(leg))
        else {
            return;
        };
        let call = call.to_string();
        let own_fork = response.to().tag().is_some_and(|tag| !stack.rang(tag));
        let taken = self.taken_on_call(&call);
        let sent =
            SentRefusal { last_on_own_fork: own_fork && !taken.unanswered, dialled: taken.count };
        self.refusals.insert(call, sent);
    }

    /// Whether `inbound`, the non-2xx INVITE final `step` waits on, rides a
    /// To-tag that maps one to one onto the callee's own refusal: the tag rang
    /// on no provisional of `step`'s leg, the final answers an INVITE that leg
    /// sent, and the call's last refusal ended its last callee transaction on a
    /// fork of its own, no INVITE dialled since. A 2xx stays tag-exact.
    pub(super) fn relays_refusal_fork(&self, step: &CompiledStep, inbound: &Inbound) -> bool {
        let refusal = inbound.status.is_some_and(|status| status >= 300)
            && Method::from_wire(&inbound.cseq_method) == Method::Invite;
        if !refusal || !gate::ends_every_early_dialog(step) {
            return false;
        }
        let (Some(tag), Some(stack), Some(call)) = (
            inbound.to_tag.as_deref(),
            self.stacks.get(&step.leg),
            self.instance.plan().call_of_leg(&step.leg),
        ) else {
            return false;
        };
        let Some(sent) = self.refusals.get(call) else { return false };
        sent.last_on_own_fork
            && self.taken_on_call(call).count == sent.dialled
            && !stack.rang(tag)
            && stack.sent_invite_cseqs().any(|cseq| cseq == inbound.cseq)
    }

    /// The INVITEs the legs of `call` took, read off their recorded ladders.
    fn taken_on_call(&self, call: &str) -> TakenInvites {
        let recording = self.instance.recording();
        let plan = self.instance.plan();
        recording
            .legs()
            .iter()
            .filter(|(leg, _)| plan.call_of_leg(leg) == Some(call))
            .map(|(_, ladder)| close::taken_invites(recording.reader(), ladder))
            .fold(TakenInvites::default(), |sum, leg| TakenInvites {
                count: sum.count + leg.count,
                unanswered: sum.unanswered || leg.unanswered,
            })
    }
}
