//! tel URIs (RFC 3966) in the headers of a call that accept one: the caller's
//! Request-URI, From and To (RFC 3261 §8.1.1.2, §8.1.1.3, §19.1.6), a
//! P-Asserted-Identity and a P-Preferred-Identity of one value (RFC 3325
//! §9.1, §9.2), a REFER's Refer-To and Referred-By (RFC 3515 §2.1, RFC 3892
//! §3). A number is global (`+` then digits) or local with its
//! `phone-context` (§5.1.5), an `ext` before it at times (§3), with no visual
//! separator. A field the call's plan already states (a correlation stamp, a
//! core identity) is never drawn, nor an identity header it already carries.

use scenario_harness::actor::{ActorCall, GoalStep};
use scenario_harness::realcall::InvitePlan;

use crate::{FuzzConfig, Rng};

/// A drawn tel URI: global or local, with an extension a fifth of the time.
pub fn tel_uri(rng: &mut Rng) -> String {
    let ext = rng.chance(20).then(|| format!(";ext={}", 10 + rng.below(90)));
    let ext = ext.unwrap_or_default();
    match rng.below(3) {
        0 => format!("tel:+1555{:07}{ext}", rng.below(10_000_000)),
        1 => format!("tel:555{:04}{ext};phone-context=+1", rng.below(10_000)),
        _ => format!("tel:555{:04}{ext};phone-context=example.com", rng.below(10_000)),
    }
}

/// Each field of `call` that accepts a tel URI takes one half the time, an
/// identity header inside `config.header_budget`, each named in `notes`.
pub(crate) fn draw(
    rng: &mut Rng,
    call: &mut ActorCall,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    for g in call.actors.iter_mut().flat_map(|a| a.goals.iter_mut()) {
        match &mut g.step {
            GoalStep::Invite { plan: Some(plan), .. } => invite(rng, plan, config, notes),
            GoalStep::Refer { refer_to, referred_by, .. } => {
                if rng.chance(50) {
                    let uri = tel_uri(rng);
                    if config.only.keeps("tel:refer-to") {
                        *refer_to = format!("<{uri}>");
                        notes.push("tel:refer-to".to_string());
                    }
                }
                if referred_by.is_none() && rng.chance(50) {
                    let uri = tel_uri(rng);
                    if config.only.keeps("tel:referred-by") {
                        *referred_by = Some(format!("<{uri}>"));
                        notes.push("tel:referred-by".to_string());
                    }
                }
            }
            _ => {}
        }
    }
}

/// The initial INVITE's fields that take a tel URI, where `plan` states none:
/// a From-user lane states its From, a To-user lane its To. An address takes
/// its URI in angle brackets, so the URI keeps its parameters (RFC 3261 §20).
fn invite(rng: &mut Rng, plan: &mut InvitePlan, config: &FuzzConfig, notes: &mut Vec<String>) {
    if plan.ruri.is_none() && rng.chance(50) {
        let uri = tel_uri(rng);
        if config.only.keeps("tel:ruri") {
            plan.ruri = Some(uri);
            notes.push("tel:ruri".to_string());
        }
    }
    if plan.from.is_none() && rng.chance(50) {
        let uri = tel_uri(rng);
        if config.only.keeps("tel:from") {
            plan.from = Some(format!("<{uri}>"));
            notes.push("tel:from".to_string());
        }
    }
    if plan.to.is_none() && rng.chance(50) {
        let uri = tel_uri(rng);
        if config.only.keeps("tel:to") {
            plan.to = Some(format!("<{uri}>"));
            notes.push("tel:to".to_string());
        }
    }
    for name in ["P-Asserted-Identity", "P-Preferred-Identity"] {
        if rng.chance(50) {
            let (value, note) = (format!("<{}>", tel_uri(rng)), format!("tel:{name}"));
            if config.only.keeps(&note)
                && crate::budget::try_push(plan, config.header_budget, name, value)
            {
                notes.push(note);
            }
        }
    }
}
