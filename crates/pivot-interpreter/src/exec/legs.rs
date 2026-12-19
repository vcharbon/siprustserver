//! Which leg a datagram rides, and the dialog facts each leg publishes.

use scenario_harness::Agent;
use sip_message::Method;

use super::Runner;
use crate::gate::{self, GateVerdict, Inbound};
use crate::plan::CompiledStep;

impl<'a, 'p> Runner<'a, 'p> {
    /// The fork gate for `step`, under whichever §6.1 reading the plan gave its
    /// id: an ANSWERED fork gates on the tag this run minted, an OBSERVED one
    /// on what the leg has learned so far, or on any To-tag for a final to an
    /// INVITE the leg sent ([`Self::settles_a_sent_invite`]). Pure either way —
    /// binding is `deliver`'s, on consumption.
    pub(super) fn rides_fork(&self, step: &CompiledStep, inbound: &Inbound) -> GateVerdict {
        match self.early.tag_of(step) {
            Some(tag) => gate::rides_early_dialog(step, inbound, Some(tag)),
            None => match gate::rides_observed_fork(step, inbound, &self.learned) {
                GateVerdict::Rejects(_) if self.settles_a_sent_invite(step, inbound) => {
                    GateVerdict::Matches
                }
                verdict => verdict,
            },
        }
    }

    /// Whether `inbound`, the tagged final `step` waits on, answers an INVITE
    /// `step`'s leg sent: then it rides whatever To-tag it carries. The UAS
    /// picks the dialog its final settles (RFC 3261 §12.1.1): a 2xx confirms an
    /// early dialog it rang or opens one under a new tag (§13.2.2.4), and a
    /// non-2xx ends every early dialog of the INVITE whatever tag it rides
    /// (§13.2.2.3). A final on a CSeq the leg never sent answers no transaction
    /// of its own (§17.1.3).
    fn settles_a_sent_invite(&self, step: &CompiledStep, inbound: &Inbound) -> bool {
        gate::settles_the_invite(step)
            && inbound.to_tag.is_some()
            && self
                .stacks
                .get(&step.leg)
                .is_some_and(|stack| stack.sent_invite_cseqs().any(|cseq| cseq == inbound.cseq))
    }

    /// The To-tag of the fork a step names, under whichever §6.1 reading the
    /// plan gave its id: the tag this run MINTED for an ANSWERED fork, the tag
    /// the leg LEARNED for an OBSERVED one — absent there until an arrival
    /// taught it.
    pub(super) fn fork_tag_of(&self, step: &CompiledStep) -> Option<&str> {
        self.early
            .tag_of(step)
            .or_else(|| step.early.as_deref().and_then(|early| self.learned.tag(&step.leg, early)))
    }

    /// The leg a datagram on `call_id` that `actor` surfaced is attributed
    /// to: the leg carrying `call_id` on `actor`'s endpoint where one does,
    /// else the first leg carrying it on any endpoint.
    pub(super) fn leg_by_call_id(&self, actor: &str, call_id: &str) -> Option<String> {
        self.leg_on_endpoint(actor, call_id).or_else(|| {
            self.stacks
                .iter()
                .find(|(_, stack)| stack.call_id() == call_id)
                .map(|(leg, _)| leg.clone())
        })
    }

    /// The leg carrying `call_id` on the endpoint of `actor`, where one does.
    fn leg_on_endpoint(&self, actor: &str, call_id: &str) -> Option<String> {
        let plan = self.instance.plan();
        let endpoint = &plan.actor(actor)?.endpoint;
        let on_endpoint = |leg: &str| {
            plan.actor_of_leg(leg)
                .and_then(|a| plan.actor(a))
                .is_some_and(|a| a.endpoint == *endpoint)
        };
        self.stacks
            .iter()
            .find(|(leg, stack)| stack.call_id() == call_id && on_endpoint(leg))
            .map(|(leg, _)| leg.clone())
    }

    /// Which leg an arriving datagram rides, or why none does.
    ///
    /// A claim is scoped to the SOCKET the INVITE arrived on: `actor` is the one
    /// whose agent surfaced it, and only the legs on that actor's endpoint may
    /// claim it. Offering it to every endpoint would let an `arrival-order`
    /// candidate on another socket steal a dialog it never received.
    /// An initial INVITE no leg on that endpoint carries opens a dialog there,
    /// whatever leg elsewhere carries its Call-ID.
    pub(super) fn leg_of(&mut self, actor: &str, inbound: &Inbound) -> Result<String, String> {
        let known = if super::dispatch::opens_dialog(inbound) {
            self.leg_on_endpoint(actor, &inbound.call_id)
        } else {
            self.leg_by_call_id(actor, &inbound.call_id)
        };
        if let Some(leg) = known {
            return Ok(leg);
        }
        if inbound.method.as_deref().map(Method::from_wire) != Some(Method::Invite) {
            return Err(format!(
                "no leg carries Call-ID {:?}, and only an initial INVITE may open one",
                inbound.call_id
            ));
        }
        let endpoint = self
            .instance
            .plan()
            .actor(actor)
            .map(|a| a.endpoint.clone())
            .ok_or_else(|| format!("actor {actor:?} is not declared, so it hosts no claim"))?;
        let ruri_user = inbound.ruri_user.clone().unwrap_or_default();
        self.instance.claim(&endpoint, &ruri_user, inbound).map_err(|e| e.to_string())
    }

    /// Publish the stack's dialog facts into the state accessors read — the
    /// leg's own, and each fork's where the leg is ringing several (§8.1).
    pub(super) fn sync_leg_state(&mut self, leg: &str) {
        let Some(stack) = self.stacks.get(leg) else { return };
        let forks: Vec<(String, u32)> = self
            .early
            .iter()
            .filter(|(owner, _, _)| *owner == leg)
            .filter_map(|(_, id, tag)| stack.early_rseq(tag).map(|rseq| (id.to_string(), rseq)))
            .collect();
        let call_id = stack.call_id().to_string();
        let local_tag = stack.local_tag().to_string();
        let remote_tag = stack.remote_tag().map(str::to_string);
        let remote_target = stack.remote_target().to_string();
        let route_set = stack.route_set().to_vec();
        let cseq_local = stack.local_cseq();
        let cseq_remote = stack.remote_cseq();
        let rseq = stack.rseq();
        let state = self.instance.leg_mut(leg);
        state.call_id = Some(call_id);
        state.local_tag = Some(local_tag);
        state.remote_tag = remote_tag;
        state.remote_target = Some(remote_target);
        state.route_set = route_set;
        state.cseq_local = cseq_local;
        state.cseq_remote = cseq_remote;
        state.rseq = rseq;
        for (id, rseq) in forks {
            self.instance.record_early_rseq(&id, rseq);
        }
    }

    /// The agent that plays `leg`, if the lane bound one.
    /// Publish each leg's bound `host:port` to `${leg:<id>.local-hostport}`.
    pub(super) fn state_bound_addresses(&mut self) {
        let legs: Vec<String> =
            self.instance.plan().document().legs.iter().map(|l| l.id.clone()).collect();
        for leg in legs {
            if let Some(agent) = self.agent_of_leg(&leg) {
                self.instance.leg_mut(&leg).local_hostport = Some(agent.addr().to_string());
            }
        }
    }

    pub(super) fn agent_of_leg(&self, leg: &str) -> Option<Agent> {
        let actor = self.instance.plan().actor_of_leg(leg)?;
        self.lane.agents.get(actor).cloned()
    }
}
