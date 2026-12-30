//! Which leg a datagram rides, and the dialog facts each leg publishes.

use pivot_schema::bundle::{Dir, RecordedMessage};
use scenario_harness::Agent;
use sip_message::{sniff, Method};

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

    /// The leg a datagram `actor` surfaced is attributed to: the one its
    /// Call-ID names, and, once a deviation has stated a message, the only one
    /// [`Self::legs_fitting`] names. `None` where none or several do.
    pub(super) fn leg_carrying(&self, actor: &str, inbound: &Inbound) -> Option<String> {
        if self.stated.is_empty() {
            return self.leg_by_call_id(actor, &inbound.call_id);
        }
        match self.legs_fitting(actor, inbound).as_slice() {
            [only] => Some(only.clone()),
            _ => None,
        }
    }

    /// Every leg `inbound` may be for, on a run whose deviations stated a
    /// message. A response on the branch of a request a leg sent is for that
    /// leg (RFC 3261 §17.1.3), and for none where it carries another Call-ID
    /// than the request's (§8.2.6.2). Any other datagram is for each leg whose
    /// dialog has its Call-ID or that sent or took a message under it, those on
    /// `actor`'s endpoint before the others.
    fn legs_fitting(&self, actor: &str, inbound: &Inbound) -> Vec<String> {
        if inbound.status.is_some() {
            if let Some(sent) = self.legs_answered(inbound) {
                return sent;
            }
        }
        let recorded = self.instance.recording().legs();
        let carried = |leg: &String| {
            let under = |m: &RecordedMessage| {
                sniff::call_id(m.wire()).is_some_and(|id| id == inbound.call_id)
            };
            recorded.get(leg).is_some_and(|messages| messages.iter().any(under))
        };
        let mut fitting: Vec<String> = self
            .stacks
            .iter()
            .filter(|(leg, stack)| stack.call_id() == inbound.call_id || carried(leg))
            .map(|(leg, _)| leg.clone())
            .collect();
        let here = |leg: &String| self.on_endpoint_of(actor, leg);
        if fitting.iter().any(here) {
            fitting.retain(here);
        }
        fitting
    }

    /// The legs that sent a request on the branch of `response` under its
    /// Call-ID, or with none to read; `None` where no leg sent one on that
    /// branch.
    fn legs_answered(&self, response: &Inbound) -> Option<Vec<String>> {
        let branch = response.via_branch.as_deref()?;
        let on_branch = |sent: &&RecordedMessage| {
            sent.dir == Dir::Out
                && !sniff::is_response(sent.wire())
                && sniff::via_branch(sent.wire()).as_deref() == Some(branch)
        };
        let echoes = |sent: &RecordedMessage| {
            let call_id = sniff::call_id(sent.wire()).filter(|id| !id.is_empty());
            call_id.is_none_or(|id| id == response.call_id)
        };
        let mut sent_on_it = false;
        let mut answered = Vec::new();
        for (leg, messages) in self.instance.recording().legs() {
            let mut sent = messages.iter().filter(on_branch).map(echoes).peekable();
            sent_on_it |= sent.peek().is_some();
            if sent.any(|echoed| echoed) {
                answered.push(leg);
            }
        }
        sent_on_it.then_some(answered)
    }

    fn on_endpoint_of(&self, actor: &str, leg: &str) -> bool {
        let plan = self.instance.plan();
        let endpoint = |actor: &str| plan.actor(actor).map(|a| a.endpoint.as_str());
        endpoint(actor).is_some() && plan.actor_of_leg(leg).and_then(endpoint) == endpoint(actor)
    }

    /// The leg carrying `call_id` on `actor`'s endpoint where one does, else
    /// the first leg carrying it on any endpoint.
    fn leg_by_call_id(&self, actor: &str, call_id: &str) -> Option<String> {
        self.leg_on_endpoint(actor, call_id).or_else(|| {
            self.stacks
                .iter()
                .find(|(_, stack)| stack.call_id() == call_id)
                .map(|(leg, _)| leg.clone())
        })
    }

    /// The leg carrying `call_id` on the endpoint of `actor`, where one does.
    fn leg_on_endpoint(&self, actor: &str, call_id: &str) -> Option<String> {
        self.stacks
            .iter()
            .find(|(leg, stack)| stack.call_id() == call_id && self.on_endpoint_of(actor, leg))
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
            self.leg_carrying(actor, inbound)
        };
        if let Some(leg) = known {
            return Ok(leg);
        }
        if inbound.method.as_deref().map(Method::from_wire) != Some(Method::Invite) {
            let fitting =
                if self.stated.is_empty() { Vec::new() } else { self.legs_fitting(actor, inbound) };
            if fitting.len() > 1 {
                return Err(format!("it fits legs {}, and names none", fitting.join(" and ")));
            }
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
        let remote_target =
            Some(stack.remote_target()).filter(|target| !target.is_empty()).map(str::to_string);
        let route_set = stack.route_set().to_vec();
        let cseq_local = stack.local_cseq();
        let cseq_next = stack.next_cseqs();
        let cseq_remote = stack.remote_cseq();
        let rseq = stack.rseq();
        let state = self.instance.leg_mut(leg);
        state.call_id = Some(call_id);
        state.local_tag = Some(local_tag);
        state.remote_tag = remote_tag;
        state.remote_target = remote_target;
        state.route_set = route_set;
        state.cseq_local = cseq_local;
        state.cseq_next = cseq_next;
        state.cseq_remote = cseq_remote;
        state.rseq = rseq;
        for (id, rseq) in forks {
            self.instance.record_early_rseq(&id, rseq);
        }
    }

    /// Publish the two `host:port` each leg speaks between, its own bound one
    /// and the system's (`local-hostport`, `remote-hostport`, §8.1).
    pub(super) fn state_bound_addresses(&mut self) {
        let legs: Vec<String> =
            self.instance.plan().document().legs.iter().map(|l| l.id.clone()).collect();
        for leg in legs {
            if let Some(agent) = self.agent_of_leg(&leg) {
                self.instance.leg_mut(&leg).local_hostport = Some(agent.addr().to_string());
            }
            let system = self.lane.route_target_of(&leg).to_string();
            self.instance.leg_mut(&leg).remote_hostport = Some(system);
        }
    }

    /// The agent that plays `leg`, if the lane bound one.
    pub(super) fn agent_of_leg(&self, leg: &str) -> Option<Agent> {
        let actor = self.instance.plan().actor_of_leg(leg)?;
        self.lane.agents.get(actor).cloned()
    }
}
