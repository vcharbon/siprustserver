//! Model invariants: what the call record states at the end of every turn,
//! checked before the record lands (`router::commit::commit_turn`) when
//! [`B2buaConfig::model_invariants`](crate::B2buaConfig) is on, and the
//! defects a turn's notes report (ADR-0052 §8). A violation never stops the
//! turn, but for a commit under another call's lock, which is refused
//! (ADR-0010 X2): it is kept in the process's record (its first line names the
//! invariant, the turn and the detail, then the call's dump follows), logged
//! as one error line and counted in `b2bua_model_defects_total{invariant}`.
//! A harness fails its run from the record.
//!
//! [`INVARIANTS`] is the list: one line per invariant, its name and its check.
//! A check reads the record as the turn left it and, for the monotonic ones,
//! the record as the previous turn landed it (`None` for a call's first
//! landing); the answer check also reads the request the turn handled and
//! what the turn sends.
//!
//! Not covered: the turns that land a record without `commit_turn` — a
//! request refused before the rules (foreign dialog, stray CANCEL, CSeq below
//! the dialog's), the record created for an initial INVITE before its turn
//! runs, a reclaim's materialisation and the reaper's eviction. The next turn
//! of the call checks what they left.
//!
//! The a-dialog's tag is checked against the 2xx the caller was sent while
//! that 2xx awaits its ACK (its answered INVITE), and afterwards against the
//! message ring's record of it; with the ring off nothing records the 2xx's
//! To-tag past the ACK, and only the one-live-dialog half holds.
//!
//! A timer dies with the scope it guards: no armed timer names a leg that is
//! Terminated or gone from the record, an attempt that ended or is gone, or a
//! service machine that is inactive.

use std::fmt;
use std::sync::Mutex;

use call::helpers::{callee_dialog, find_b_leg, find_leg};
use call::{Call, DialogState, EndingBy, Leg, LegState, MessageDirection};
use sip_message::{Method, SipRequest};

use crate::effects::{OutboundBody, OutboundSipEffect};
use crate::metrics::B2buaMetrics;
use crate::poison::{locked, MODEL_VIOLATIONS};
use crate::turn_notes::Defect;

/// The record before and after one turn, with the request the turn handled
/// and what it sent.
pub struct Turn<'a> {
    /// The record as the previous turn landed it.
    pub before: Option<&'a Call>,
    /// The record this turn lands.
    pub after: &'a Call,
    /// The request the turn handled, when its event is one.
    pub received: Option<&'a SipRequest>,
    /// What the turn sends.
    pub sent: &'a [OutboundSipEffect],
}

/// One invariant's check: `Err` carries the detail of the violation.
pub type Check = fn(&Turn<'_>) -> Result<(), String>;

/// Every model invariant, by name.
pub const INVARIANTS: &[(&str, Check)] = &[
    ("dialog-named-once", dialog_named_once),
    ("one-confirmed-dialog-per-leg", one_confirmed_dialog_per_leg),
    ("confirmed-a-leg-one-dialog", confirmed_a_leg_one_dialog),
    ("fronts-name-a-dialog", fronts_name_a_dialog),
    ("own-tag-names-a-dialog", own_tag_names_a_dialog),
    ("dialog-cseq-never-decreases", dialog_cseq_never_decreases),
    ("no-early-dialog-past-its-invite", no_early_dialog_past_its_invite),
    ("no-cancelled-dialog-past-its-invites-final", no_cancelled_dialog_past_its_invites_final),
    ("in-dialog-request-answered-or-relayed", in_dialog_request_answered_or_relayed),
    ("no-owed-prack-past-its-invite", no_owed_prack_past_its_invite),
    ("no-unshown-owed-prack", no_unshown_owed_prack),
    ("shown-ladder-armed-while-repeating", shown_ladder_armed_while_repeating),
    ("no-a-dialog-past-a-rejection", no_a_dialog_past_a_rejection),
    ("no-timer-on-a-terminated-leg", no_timer_on_a_terminated_leg),
    ("no-timer-on-an-ended-attempt", no_timer_on_an_ended_attempt),
    ("no-timer-of-an-inactive-machine", no_timer_of_an_inactive_machine),
    ("a-running-session-ends", a_running_session_ends),
    ("every-stored-image-reads", every_stored_image_reads),
];

/// Every name a violation is counted under: each invariant of
/// [`INVARIANTS`], then each defect a turn reports
/// ([`crate::turn_notes::DEFECTS`]), in that order.
pub const NAMES: [&str; 34] = [
    "dialog-named-once",
    "one-confirmed-dialog-per-leg",
    "confirmed-a-leg-one-dialog",
    "fronts-name-a-dialog",
    "own-tag-names-a-dialog",
    "dialog-cseq-never-decreases",
    "no-early-dialog-past-its-invite",
    "no-cancelled-dialog-past-its-invites-final",
    "in-dialog-request-answered-or-relayed",
    "no-owed-prack-past-its-invite",
    "no-unshown-owed-prack",
    "shown-ladder-armed-while-repeating",
    "no-a-dialog-past-a-rejection",
    "no-timer-on-a-terminated-leg",
    "no-timer-on-an-ended-attempt",
    "no-timer-of-an-inactive-machine",
    "a-running-session-ends",
    "every-stored-image-reads",
    crate::turn_notes::PRACK_HAS_A_LEG,
    crate::turn_notes::PRACK_HAS_A_DIALOG,
    crate::turn_notes::UNDECLARED_TRANSITION,
    crate::turn_notes::UNDECLARED_EFFECT,
    crate::turn_notes::LIFECYCLE_OUT_OF_SCOPE,
    crate::turn_notes::CALLER_INVITE_REBUILDS,
    crate::turn_notes::TERMINATION_RECORDED,
    crate::turn_notes::KEEPALIVE_WITHIN_CADENCE,
    crate::turn_notes::DELAY_WITHIN_MAXIMUM,
    crate::turn_notes::REQUEST_KEEPS_ITS_LEG,
    crate::turn_notes::STATED_TEXT_FITS,
    crate::turn_notes::STORED_IMAGE_READS,
    crate::turn_notes::FRAMEWORK_TIMER,
    crate::turn_notes::ONE_INVITE_PER_DIALOG,
    crate::turn_notes::REQUEST_TO_LEG_METHOD,
    crate::turn_notes::LANDS_UNDER_ITS_LOCK,
];

/// Check every invariant on `turn`, reporting each one violated, named with
/// `label`: kept in the record ([`violations`]), logged and counted on
/// `metrics`.
pub fn check(turn: &Turn<'_>, label: &(dyn fmt::Display + Sync), metrics: &B2buaMetrics) {
    for (name, check) in INVARIANTS {
        if let Err(detail) = check(turn) {
            let head = format!("model invariant {name} violated after {label}: {detail}");
            report(metrics, name, turn.after, head, &detail, || format!("{:#?}", turn.after));
        }
    }
}

/// Report a model defect a turn's notes carried — a step that found the
/// record unable to carry what it must do, or a rule outside what it declared
/// — as a violation is: kept in the record ([`violations`]), logged and
/// counted on `metrics`.
pub fn defect(metrics: &B2buaMetrics, defect: &Defect) {
    let head = format!("model defect {}: {}", defect.name, defect.detail);
    report(metrics, defect.name, &defect.call, head, &defect.detail, || {
        format!("{:#?}", defect.call)
    });
}

/// Report text stated from outside the stack that `call`'s message could not
/// carry and left out, `detail` naming it, as the defect
/// [`crate::turn_notes::STATED_TEXT_FITS`]: kept in the record, logged and
/// counted on `metrics`.
pub fn stated_text_skipped(metrics: &B2buaMetrics, call: &Call, detail: &str) {
    let name = crate::turn_notes::STATED_TEXT_FITS;
    let head = format!("model defect {name}: {detail}");
    report(metrics, name, call, head, detail, || format!("{call:#?}"));
}

/// One violation of `name` on `call`, headed `head` with `detail`: kept in the
/// process's record ([`violations`]) under the call's a-leg Call-ID, the first
/// since the last [`mark`] with the call's `dump`, a later one as its one line,
/// once per name, detail and call, at most [`KEPT_AFTER_FIRST`] of them; logged
/// as one error line; counted on `metrics`.
fn report(
    metrics: &B2buaMetrics,
    name: &'static str,
    call: &Call,
    head: String,
    detail: &str,
    dump: impl FnOnce() -> String,
) {
    record(
        Kept {
            what: format!("{name}: {detail}"),
            message: head,
            call_id: call.a_leg.call_id.clone(),
        },
        dump,
    );
    let call_ref = &call.call_ref;
    tracing::error!(%call_ref, invariant = name, "{detail}");
    metrics.record_model_defect(name);
}

/// Keep a wait for `what` the router loop entered on its own task, for `of`
/// ([`crate::loop_waits`]), the first since a [`mark`] with where it stands.
pub(crate) fn loop_waits(what: &str, of: &str) {
    let detail = format!("{what}, for {of}");
    let kept = Kept {
        what: detail.clone(),
        message: format!("model defect the-loop-waits-on-no-call: {detail}"),
        call_id: of.to_string(),
    };
    record(kept, || std::backtrace::Backtrace::force_capture().to_string());
}

/// How many one-line violations the record keeps past the first since a
/// [`mark`].
pub const KEPT_AFTER_FIRST: usize = 32;

/// One kept violation: its invariant and detail, its message, and the a-leg
/// Call-ID of the call it was met on.
struct Kept {
    what: String,
    message: String,
    call_id: String,
}

/// The process's record of violations, and where the last [`mark`] was
/// taken.
struct Record {
    kept: Vec<Kept>,
    mark: usize,
}

/// Every violation [`check`] kept in this process, in order. Process-wide:
/// exact under a runner that gives each test its own process.
static VIOLATIONS: Mutex<Record> = Mutex::new(Record { kept: Vec::new(), mark: 0 });

/// Keep the violation `kept`, its message its head line: with the call's
/// `dump` for the first since the mark, as its head alone for a later one, and
/// not again for one already kept on the same call.
fn record(mut kept: Kept, dump: impl FnOnce() -> String) {
    let mut record = locked(&VIOLATIONS, MODEL_VIOLATIONS);
    let since = record.mark;
    let later = record.kept.get(since..).unwrap_or_default();
    if later.is_empty() {
        kept.message = format!("{}\n{}", kept.message, dump());
        record.kept.push(kept);
        return;
    }
    let again = |k: &Kept| k.what == kept.what && k.call_id == kept.call_id;
    if later.iter().any(again) || later.len() > KEPT_AFTER_FIRST {
        return;
    }
    record.kept.push(kept);
}

/// A point in the process's record: the number of violations kept so far.
/// The first violation kept after it carries the call's dump.
pub fn mark() -> usize {
    let mut record = locked(&VIOLATIONS, MODEL_VIOLATIONS);
    record.mark = record.kept.len();
    record.mark
}

/// The violations kept in this process so far, each its message: its head
/// line, and the call's dump for the first since a mark.
pub fn violations() -> Vec<String> {
    let record = locked(&VIOLATIONS, MODEL_VIOLATIONS);
    record.kept.iter().map(|k| k.message.clone()).collect()
}

/// The a-leg Call-ID of each violation [`violations`] holds, in the same
/// order: which call met it.
pub fn violation_calls() -> Vec<String> {
    let record = locked(&VIOLATIONS, MODEL_VIOLATIONS);
    record.kept.iter().map(|k| k.call_id.clone()).collect()
}

/// Every dialog of a leg is reachable by exactly one name: its own tag is set
/// and no other dialog of the leg carries the same two tags (RFC 3261 §12).
fn dialog_named_once(turn: &Turn<'_>) -> Result<(), String> {
    for leg in legs(turn.after) {
        let mut seen = std::collections::HashSet::new();
        for d in &leg.dialogs {
            if d.our_tag.is_empty() {
                return Err(format!(
                    "leg {}: a dialog toward {} has no own tag",
                    leg.leg_id, d.peer_tag
                ));
            }
            if !seen.insert((d.our_tag.as_str(), d.peer_tag.as_str())) {
                return Err(format!(
                    "leg {}: two dialogs are named {}/{}",
                    leg.leg_id, d.our_tag, d.peer_tag
                ));
            }
        }
    }
    Ok(())
}

/// A leg's INVITE confirms one dialog (RFC 3261 §12.1, §13.2.2.4: the other
/// forks are released): no leg holds two dialogs a 2xx established and no
/// BYE completed on. The leg's own state reads off that dialog
/// ([`call::Leg::state`]).
fn one_confirmed_dialog_per_leg(turn: &Turn<'_>) -> Result<(), String> {
    for leg in legs(turn.after) {
        let confirmed: Vec<_> = leg.dialogs.iter().filter(|d| d.is_confirmed()).collect();
        if confirmed.len() > 1 {
            return Err(format!(
                "leg {} holds {} confirmed or ending dialogs {:?}",
                leg.leg_id,
                confirmed.len(),
                confirmed.iter().map(|d| (d.our_tag.as_str(), &d.state)).collect::<Vec<_>>()
            ));
        }
    }
    Ok(())
}

/// A confirmed a-leg holds exactly one live dialog — every other one the
/// answer retired — and its local tag is the To-tag of the 2xx the caller was
/// sent (RFC 3261 §12.1.1, §13.3.1.4).
fn confirmed_a_leg_one_dialog(turn: &Turn<'_>) -> Result<(), String> {
    let a = &turn.after.a_leg;
    if a.state() != LegState::Confirmed {
        return Ok(());
    }
    let live: Vec<_> = a.dialogs.iter().filter(|d| d.is_live()).collect();
    let [dialog] = live.as_slice() else {
        return Err(format!(
            "the confirmed a-leg holds {} live dialogs (local tags {:?})",
            live.len(),
            live.iter().map(|d| d.our_tag.as_str()).collect::<Vec<_>>()
        ));
    };
    let tag = dialog.our_tag.as_str();
    if let Some(answered) = call::helpers::answered_2xx(dialog) {
        if answered.dialog_tag != tag {
            return Err(format!(
                "the a-dialog's local tag {tag} is not the To-tag {} of the 2xx awaiting its ACK",
                answered.dialog_tag
            ));
        }
    }
    let invite_cseq = turn.after.a_leg_invite.cseq;
    let sent_2xx = a.messages.entries.iter().filter(|e| {
        e.direction != MessageDirection::Received
            && e.method == "INVITE"
            && e.cseq == invite_cseq
            && e.code.is_some_and(|c| (200..300).contains(&c))
    });
    for entry in sent_2xx {
        if let Some(to_tag) = entry.to_tag.as_deref().filter(|t| *t != tag) {
            return Err(format!(
                "the a-dialog's local tag {tag} is not the To-tag {to_tag} of the 2xx the caller \
                 was sent (ring seq {})",
                entry.seq
            ));
        }
    }
    Ok(())
}

/// Every callee dialog a caller-facing dialog fronts is a dialog of its leg,
/// live or retired (RFC 3261 §12.1.2).
fn fronts_name_a_dialog(turn: &Turn<'_>) -> Result<(), String> {
    let call = turn.after;
    for d in &call.a_leg.dialogs {
        for f in &d.fronts {
            let held = find_b_leg(call, &f.leg_id)
                .is_some_and(|l| callee_dialog(l, &f.peer_tag).is_some());
            if !held {
                return Err(format!(
                    "caller-facing dialog {} fronts {}:{}, which names no dialog",
                    d.our_tag, f.leg_id, f.peer_tag
                ));
            }
        }
    }
    Ok(())
}

/// The tag a leg answers its INVITE under ([`Leg::own_tag`]) names one of
/// its dialogs, and a leg whose INVITE this stack received names one as soon
/// as it holds a dialog.
fn own_tag_names_a_dialog(turn: &Turn<'_>) -> Result<(), String> {
    for leg in legs(turn.after) {
        match leg.own_tag.as_deref() {
            Some(own) if !leg.dialogs.iter().any(|d| d.our_tag == own) => {
                return Err(format!("leg {}: its own tag {own} names no dialog", leg.leg_id));
            }
            None if leg.outbound_invite().is_none() && !leg.dialogs.is_empty() => {
                return Err(format!("leg {} holds dialogs but no own tag", leg.leg_id));
            }
            _ => {}
        }
    }
    Ok(())
}

/// A dialog stays on its leg until the call record is released, and its own
/// and peer CSeq never go down across a turn (RFC 3261 §12.2.1.1, §12.2.2),
/// the dialog matched by leg and its two tags.
fn dialog_cseq_never_decreases(turn: &Turn<'_>) -> Result<(), String> {
    let Some(before) = turn.before else { return Ok(()) };
    for old_leg in legs(before) {
        let Some(leg) = find_leg(turn.after, &old_leg.leg_id) else { continue };
        for old in &old_leg.dialogs {
            let Some(d) = leg.dialogs.by_tags(&old.our_tag, &old.peer_tag) else {
                return Err(format!(
                    "leg {} dialog {}/{} is gone",
                    leg.leg_id, old.our_tag, old.peer_tag
                ));
            };
            if d.our_cseq < old.our_cseq {
                return Err(format!(
                    "leg {} dialog {}/{}: local CSeq went from {} to {}",
                    leg.leg_id, d.our_tag, d.peer_tag, old.our_cseq, d.our_cseq
                ));
            }
            if let Some(was) = old.peer_cseq {
                if d.peer_cseq.is_none_or(|now| now < was) {
                    return Err(format!(
                        "leg {} dialog {}/{}: remote CSeq went from {was} to {:?}",
                        leg.leg_id, d.our_tag, d.peer_tag, d.peer_cseq
                    ));
                }
            }
        }
    }
    Ok(())
}

/// A non-2xx final sent on the caller's INVITE ends every a-dialog it could
/// have created (RFC 3261 §12.3, §13.2.2.4): none of her dialogs is early or
/// confirmed past it.
fn no_a_dialog_past_a_rejection(turn: &Turn<'_>) -> Result<(), String> {
    let a = &turn.after.a_leg;
    let Some(status) = a.invite_final_sent().filter(|s| *s >= 300) else { return Ok(()) };
    let open = |d: &&call::Dialog| matches!(d.state, DialogState::Early | DialogState::Confirmed);
    match a.dialogs.iter().find(open) {
        Some(d) => Err(format!(
            "the caller's INVITE took {status} but her dialog {} is {:?}",
            d.our_tag, d.state
        )),
        None => Ok(()),
    }
}

/// No dialog stays early once its INVITE is over (RFC 3261 §12.1, §12.1.2):
/// past that INVITE's final, on a leg a 2xx confirmed (the other forks
/// retired), and on a leg a BYE or this stack's CANCEL ended.
fn no_early_dialog_past_its_invite(turn: &Turn<'_>) -> Result<(), String> {
    for leg in legs(turn.after) {
        let over = match (leg.invite_final(), leg.state()) {
            (Some(status), _) => format!("answered {status}"),
            (None, LegState::Confirmed | LegState::Terminated) => format!("{:?}", leg.state()),
            (None, LegState::Trying | LegState::Early) => continue,
        };
        if let Some(d) = leg.dialogs.iter().find(|d| d.state == DialogState::Early) {
            return Err(format!(
                "leg {} ({over}) holds early dialog {}/{}",
                leg.leg_id, d.our_tag, d.peer_tag
            ));
        }
    }
    Ok(())
}

/// An early dialog this stack's CANCEL is ending ends on its INVITE's final
/// (RFC 3261 §9.1, §12.1): none outlives that final, and none rides an
/// INVITE no CANCEL was sent for.
fn no_cancelled_dialog_past_its_invites_final(turn: &Turn<'_>) -> Result<(), String> {
    for leg in legs(turn.after) {
        let cancelled = DialogState::Ending(EndingBy::Cancel);
        let Some(d) = leg.dialogs.iter().find(|d| d.state == cancelled) else { continue };
        let why = match (leg.invite_final(), leg.cancel_sent()) {
            (Some(status), _) => format!("its INVITE took {status}"),
            (None, false) => "no CANCEL of its INVITE was sent".to_string(),
            (None, true) => continue,
        };
        return Err(format!(
            "leg {}: dialog {}/{} is ending by CANCEL but {why}",
            leg.leg_id, d.our_tag, d.peer_tag
        ));
    }
    Ok(())
}

/// An in-dialog request the turn handled — an ACK aside, which takes no
/// answer (§17.1.1.3) — ends the turn answered, relayed or held: a final sent
/// on its transaction (§8.2.6), or a record of its relay on the dialog it went
/// into, whose final answers it there (§8.1.3.3), or of its hold for a
/// service's later final (ADR-0055 §2).
fn in_dialog_request_answered_or_relayed(turn: &Turn<'_>) -> Result<(), String> {
    let Some(req) = turn.received else { return Ok(()) };
    let method = req.method();
    if req.to().tag().is_none() || matches!(method, Method::Ack | Method::Cancel) {
        return Ok(());
    }
    let cseq = req.cseq().seq();
    let branch = req.top_via().branch();
    let answered = turn.sent.iter().any(|e| match &e.body {
        OutboundBody::Response(r) => {
            r.status() >= 200
                && r.cseq().seq() == cseq
                && r.cseq().method() == *method
                && r.top_via().branch() == branch
        }
        _ => false,
    });
    let relayed = legs(turn.after)
        .flat_map(|l| l.dialogs.iter())
        .flat_map(|d| d.requests.iter().chain(d.sent_invite.iter()))
        .filter(|p| !p.is_own())
        .any(|p| {
            p.method == method.as_str()
                && p.inbound_cseq == i64::from(cseq)
                && p.source_call_id == req.call_id().as_str()
        });
    if answered || relayed {
        return Ok(());
    }
    Err(format!("{method} CSeq {cseq} ends the turn neither answered nor relayed"))
}

fn legs(call: &Call) -> impl Iterator<Item = &Leg> {
    std::iter::once(&call.a_leg).chain(call.b_legs.iter())
}

#[path = "model_invariants_provisionals.rs"]
mod provisionals;
use provisionals::{
    no_owed_prack_past_its_invite, no_unshown_owed_prack, shown_ladder_armed_while_repeating,
};

#[path = "model_invariants_stored.rs"]
mod stored;
use stored::every_stored_image_reads;

#[path = "model_invariants_timers.rs"]
mod timers;
use timers::{
    a_running_session_ends, no_timer_of_an_inactive_machine, no_timer_on_a_terminated_leg,
    no_timer_on_an_ended_attempt,
};

#[cfg(test)]
#[path = "model_invariants_tests.rs"]
mod tests;
