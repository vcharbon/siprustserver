//! The perturbation any compiled call takes ([`crate::dims`]), and the draws
//! of its payload dimensions: jittered dwells, hostile INVITE headers under
//! the size budget, odd INFO bodies on the confirmed dialog, decorated
//! dialogs.

use std::time::Duration;

use callshapes::plan::TRANSIT;
use scenario_harness::actor::media_types;
use scenario_harness::actor::{ActorCall, ActorSpec, Barrier, Goal, GoalStep, LegPhase};
use scenario_harness::decoration::Decoration;
use scenario_harness::head_quirks::{HeadQuirk, HeadQuirks};
use scenario_harness::quirk_set::Quirk as _;
use scenario_harness::realcall::InvitePlan;
use sip_message::generators::InDialogMethod;

use crate::budget::{header_bytes, try_push};
use crate::dims::Dim;
use crate::{payload, FuzzConfig, Rng};

/// INFOs one call carries, at most.
const MAX_INFOS: u64 = 2;

/// The dimensions a perturbation draws: every one but the CANCEL, which a
/// wrapper whose shape states its endings draws ([`crate::FuzzWrap`]).
const PERTURBED: [Dim; Dim::COUNT - 1] = [
    Dim::Reattempt,
    Dim::Jitter,
    Dim::Payload,
    Dim::Info,
    Dim::Decor,
    Dim::Nat,
    Dim::Contact,
    Dim::Tel,
    Dim::Video,
    Dim::Codecs,
    Dim::BareFinal,
    Dim::OriginBreak,
    Dim::Offer,
    Dim::AckHold,
    Dim::Answers,
    Dim::PrackHold,
    Dim::Stray,
    Dim::StrayLate,
    Dim::Copy,
];

/// Perturb `call` in place along every dimension but the CANCEL, each change
/// named in `notes`: every party's decoration is cleared first, so a party
/// reused across calls carries only its own call's. A call's draws are a
/// function of `rng`'s state alone, which they leave as it was.
pub fn perturb(rng: &mut Rng, call: &mut ActorCall, config: &FuzzConfig, notes: &mut Vec<String>) {
    for actor in &mut call.actors {
        actor.agent.decorate(Decoration::default());
    }
    crate::dims::draw(rng, call, config, notes, &PERTURBED);
}

/// Some goal delays grow by up to a drawn span.
pub(crate) fn jitter(
    rng: &mut Rng,
    call: &mut ActorCall,
    _config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let span = *rng.pick(&[TRANSIT / 2, TRANSIT * 2, TRANSIT * 6, Duration::from_millis(1500)]);
    let span_ms = span.as_millis().max(1) as u64;
    for g in call.actors.iter_mut().flat_map(|a| a.goals.iter_mut()) {
        if rng.chance(60) {
            g.delay += Duration::from_millis(rng.below(span_ms));
        }
    }
    notes.push(format!("jitter<{span_ms}ms"));
}

/// Every INVITE of `call` gains up to four hostile headers (one per name,
/// compact forms counted as their long name, inside `config.header_budget`),
/// an initial INVITE the draws of its identity fields ([`crate::identity`])
/// and, with `config.odd_heads`, half the time a drawn set of header-block
/// oddities ([`scenario_harness::head_quirks`]).
pub(crate) fn payload(
    rng: &mut Rng,
    call: &mut ActorCall,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    for g in call.actors.iter_mut().flat_map(|a| a.goals.iter_mut()) {
        if let GoalStep::Invite { plan: Some(plan), .. } = &mut g.step {
            hostile_headers(rng, plan, config, notes);
            crate::identity::draw(rng, plan, config, notes);
            if config.odd_heads && rng.chance(50) {
                let bits = rng.below(1 << HeadQuirk::ALL.len()) as u16;
                plan.presentation.head_quirks = HeadQuirks::from_bits(bits);
                notes.push(format!("head:{}", plan.presentation.head_quirks.label()));
            }
        }
    }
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
        if try_push(plan, config.header_budget, &name, value) {
            notes.push(format!("hdr:{label}"));
        }
    }
}

/// One or two parties of `call` send an INFO with an odd body ([`odd_info`]).
pub(crate) fn infos(
    rng: &mut Rng,
    call: &mut ActorCall,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    for _ in 0..1 + rng.below(MAX_INFOS) {
        odd_info(rng, call, config, notes);
    }
}

/// `actor` decorates its in-dialog requests and its responses
/// ([`scenario_harness::decoration`]).
pub(crate) fn decor(
    rng: &mut Rng,
    actor: &mut ActorSpec,
    config: &FuzzConfig,
    notes: &mut Vec<String>,
) {
    let decoration = decoration(rng, config);
    if !decoration.is_empty() {
        notes.push(format!("decor({}):{}", actor.role, decoration.label()));
    }
    actor.agent.decorate(decoration);
}

/// One party's decoration of its in-dialog requests and its responses: up to
/// three drawn extension headers inside half the header budget, a drawn set of
/// head quirks, and half the time a drawn reason phrase.
fn decoration(rng: &mut Rng, config: &FuzzConfig) -> Decoration {
    let mut headers: Vec<(String, String)> = Vec::new();
    for _ in 0..rng.below(4) {
        let (name, value, _) = payload::header(rng, config.all_chars);
        let extension = name.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("x-"));
        if !extension || headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            continue;
        }
        let used: usize = headers.iter().map(|(n, v)| header_bytes(n, v)).sum();
        if used + header_bytes(&name, &value) <= config.header_budget / 2 {
            headers.push((name, value));
        }
    }
    let quirks = HeadQuirks::from_bits(rng.below(1 << HeadQuirk::ALL.len()) as u16);
    let reason = rng.chance(50).then(|| rng.pick(REASONS).to_string());
    Decoration { headers, quirks, reason }
}

/// Reason phrases the grammar allows and a tidy UA never writes: empty,
/// whitespace, escapes, UTF-8, reserved marks, long (RFC 3261 §25.1).
const REASONS: &[&str] = &[
    "",
    " \t ",
    "%4F%4B %25 escaped",
    "réussi \u{1f600} 成功",
    "a;b=c, d @:/?&+$ (e) 'f' ~*!",
    "Long reason phrase that goes on and on for well past what any status line needs to say about a plain answer",
];

/// A body the peer's UA cannot process, so refuses 415 (RFC 3261 §8.2.3,
/// [`media_types`]): the drawn one under an unsupported coding, a body of the
/// unsupported type, or a multipart holding a required part of it. A drawn
/// multipart is never coded: no element, the sender's stack included, reads
/// its parts then, so none could build it.
fn unprocessable(
    rng: &mut Rng,
    content_type: String,
    body: Vec<u8>,
    headers: &mut Vec<(String, String)>,
) -> ((String, Vec<u8>), &'static str) {
    let multipart = content_type.trim_start().to_ascii_lowercase().starts_with("multipart/");
    match rng.below(3) {
        0 if !multipart => {
            headers.push(("Content-Encoding".into(), media_types::UNSUPPORTED_ENCODING.into()));
            ((content_type, body), "415-coding")
        }
        1 => ((media_types::UNSUPPORTED_TYPE.into(), b"\x00\x01fuzz\xff".to_vec()), "415-type"),
        _ => {
            let parts = format!(
                "--fz415\r\nContent-Type: text/plain\r\n\r\nread me\r\n--fz415\r\nContent-Type: \
                 {}\r\nContent-Disposition: render;handling=required\r\n\r\n\x01\x00\r\n--fz415--\r\n",
                media_types::UNSUPPORTED_TYPE
            );
            (("multipart/mixed;boundary=fz415".into(), parts.into_bytes()), "415-part")
        }
    }
}

/// One drawn party sends an INFO with an odd body on its confirmed dialog,
/// ahead of its BYE, requiring an extension no party implements of its UAS
/// or of a proxy on the path with `config.unknown_require_pct` percent; a
/// party with no BYE goal, or one of `config.quiet`, sends none. The INFO
/// waits until its sender awaits no final of its own: sent beside an earlier
/// request, a network holding that one lets the INFO overtake it, refused for
/// its lower CSeq (RFC 3261 §12.2.2).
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
    let (mut content_type, mut body, mut label) = payload::body(rng, config.illegal);
    let mut headers = Vec::new();
    if rng.chance(config.unprocessable_pct) {
        let (refused, l) = unprocessable(rng, content_type, body, &mut headers);
        (content_type, body, label) = (refused.0, refused.1, l);
    }
    if rng.chance(25) {
        let lang = *rng.pick(&["fr", "en-GB, x-klingon", "zh-Hant-TW", "i-default"]);
        headers.push(("Content-Language".to_string(), lang.to_string()));
        notes.push("info-lang".to_string());
    }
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
    let confirmed = Barrier::pred("fz_confirmed_quiet", move |s| {
        s.leg_at_least(caller, LegPhase::Confirmed)
            && s.leg(sender).phase() == LegPhase::Confirmed
            && !s.leg_awaits_own_final(sender)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_multipart_body_is_never_coded() {
        let mut rng = Rng::new(7);
        for _ in 0..300 {
            let mut headers = Vec::new();
            let ct = "multipart/mixed;boundary=bnd42".to_string();
            let ((ct, _), label) =
                unprocessable(&mut rng, ct, b"--bnd42--\r\n".to_vec(), &mut headers);
            assert_ne!(label, "415-coding", "{ct}");
            assert!(headers.iter().all(|(n, _)| n != "Content-Encoding"), "{ct}: {headers:?}");
        }
    }
}
