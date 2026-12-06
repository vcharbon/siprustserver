//! The perturbation any compiled call takes: jittered dwells, hostile INVITE
//! headers under the size budget, odd INFO bodies on the confirmed dialog,
//! the offer mode and the body framings.

use std::time::Duration;

use callshapes::plan::TRANSIT;
use scenario_harness::actor::{ActorCall, Barrier, Goal, GoalStep, LegPhase};
use scenario_harness::realcall::InvitePlan;
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use crate::{payload, FuzzConfig, Rng};

/// INFOs one perturbed call carries, at most.
const MAX_INFOS: u64 = 2;

/// The bytes one header takes on the wire: name, `": "` and CRLF.
pub(crate) fn header_bytes(name: &str, value: &str) -> usize {
    name.len() + value.len() + 4
}

/// Perturb `call` in place, each change named in `notes`. With
/// `config.jitter_pct` percent, some goal delays grow by a drawn span; with
/// `config.payload_pct` percent, every INVITE gains up to four hostile headers
/// (one per name, compact forms counted as their long name, inside
/// `config.header_budget`), an initial INVITE the draws of its identity fields
/// ([`crate::identity`]), and up to two parties
/// send an INFO with an odd body once both they and the caller are confirmed,
/// before their BYE; with `config.offer_pct` percent, the offer mode and the
/// framings ([`crate::media`]); with `config.hold_pct` percent, a held ACK,
/// held or refused renegotiation finals and a held PRACK ([`crate::holds`]).
/// A call's draws are a function of `rng` alone.
pub fn perturb(rng: &mut Rng, call: &mut ActorCall, config: &FuzzConfig, notes: &mut Vec<String>) {
    if rng.chance(config.jitter_pct) {
        jitter(rng, call, notes);
    }
    if rng.chance(config.payload_pct) {
        for g in call.actors.iter_mut().flat_map(|a| a.goals.iter_mut()) {
            if let GoalStep::Invite { plan: Some(plan), .. } = &mut g.step {
                hostile_headers(rng, plan, config, notes);
                crate::identity::draw(rng, plan, config, notes);
            }
        }
        for _ in 0..rng.below(MAX_INFOS + 1) {
            odd_info(rng, call, config, notes);
        }
    }
    crate::media::draw_media(rng, call, config, notes);
    crate::holds::hold_acks(rng, call, config.hold_pct, notes);
    crate::holds::hold_answers(rng, call, config, notes);
    crate::holds::hold_pracks(rng, call, config, notes);
}

/// Some goal delays grow by up to a drawn span.
fn jitter(rng: &mut Rng, call: &mut ActorCall, notes: &mut Vec<String>) {
    let span = *rng.pick(&[TRANSIT / 2, TRANSIT * 2, TRANSIT * 6, Duration::from_millis(1500)]);
    let span_ms = span.as_millis().max(1) as u64;
    for g in call.actors.iter_mut().flat_map(|a| a.goals.iter_mut()) {
        if rng.chance(60) {
            g.delay += Duration::from_millis(rng.below(span_ms));
        }
    }
    notes.push(format!("jitter<{span_ms}ms"));
}

/// Whether `plan` holds a header `name` names, in any casing or compact form
/// (RFC 3261 §7.3.3).
pub(crate) fn holds(plan: &InvitePlan, name: &str) -> bool {
    let name = HeaderName::from(name);
    plan.headers.iter().any(|(h, _)| name.matches(h))
}

/// Up to four drawn headers on `plan`, none repeating a name it holds.
fn hostile_headers(
    rng: &mut Rng,
    plan: &mut InvitePlan,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    for _ in 0..1 + rng.below(4) {
        let (name, value, label) = payload::header(rng, config.all_chars);
        if holds(plan, &name) {
            continue;
        }
        let used: usize = plan.headers.iter().map(|(h, v)| header_bytes(h, v)).sum();
        if used + header_bytes(&name, &value) > config.header_budget {
            continue;
        }
        plan.headers.push((name, value));
        notes.push(format!("hdr:{label}"));
    }
}

/// Whether `step` sends a request on the party's dialog, sharing its CSeq
/// space.
fn sends_in_dialog(step: &GoalStep) -> bool {
    matches!(
        step,
        GoalStep::Refer { .. }
            | GoalStep::Reinvite { .. }
            | GoalStep::Update { .. }
            | GoalStep::UpdateEarly { .. }
            | GoalStep::EarlyRequest { .. }
            | GoalStep::Options { .. }
            | GoalStep::EveryOptions { .. }
            | GoalStep::InDialog { .. }
            | GoalStep::InDialogFrom { .. }
            | GoalStep::RequestTemplate { .. }
    )
}

/// One drawn party sends an INFO with an odd body on its confirmed dialog,
/// ahead of its BYE, requiring an extension no party implements of its UAS
/// or of a proxy on the path with `config.unknown_require_pct` percent; a
/// party with no BYE goal, one of `config.quiet`, or one whose goals send an
/// in-dialog request of their own before the BYE sends none: its INFO would
/// go out beside that request, and a network holding the earlier one lets the
/// INFO overtake it, refused for its lower CSeq (RFC 3261 §12.2.2).
fn odd_info(rng: &mut Rng, call: &mut ActorCall, config: &FuzzConfig, notes: &mut Vec<String>) {
    let idx = rng.below(call.actors.len() as u64) as usize;
    let caller = scenario_harness::actor::originating_role(&call.actors);
    let actor = &mut call.actors[idx];
    if config.quiet.contains(&actor.role) {
        return;
    }
    let Some(pos) =
        actor.goals.iter().position(|g| matches!(g.step, GoalStep::Bye | GoalStep::ByeWith { .. }))
    else {
        return;
    };
    if actor.goals[..pos].iter().any(|g| sends_in_dialog(&g.step)) {
        return;
    }
    let (content_type, body, label) = payload::body(rng, config.illegal);
    let mut headers = Vec::new();
    if rng.chance(50) {
        let (name, value, l) = payload::header(rng, config.all_chars);
        headers.push((name, value));
        notes.push(format!("info-hdr:{l}"));
    }
    if rng.chance(config.unknown_require_pct) {
        let names: &[&str] =
            if config.proxied { &["Require", "Proxy-Require"] } else { &["Require"] };
        let name = *rng.pick(names);
        headers.push((name.to_string(), payload::UNKNOWN_EXTENSION.to_string()));
        notes.push(format!("info-{}", name.to_ascii_lowercase()));
    }
    let sender = actor.role;
    let confirmed = Barrier::pred("fz_confirmed", move |s| {
        s.leg_at_least(caller, LegPhase::Confirmed) && s.leg(sender).phase() == LegPhase::Confirmed
    });
    let ended =
        Barrier::pred("fz_leg_ended", move |s| s.leg(sender).phase() == LegPhase::Terminated);
    let step = GoalStep::InDialog {
        method: InDialogMethod::Info,
        content_type: Some(content_type),
        body: Some(body),
        headers,
    };
    actor.goals.insert(pos, Goal::new(confirmed, step).unless(ended));
    notes.push(format!("info({sender}):{label}"));
}
