//! RFC 3261 §12.2.2 — a request naming a dialog its taker never confirmed.

use std::collections::{BTreeMap, BTreeSet};

use crate::verdict::{Decision, Evidence, Finding, RuleId, UnknownDialogRequest};
use crate::wire::{Kind, Msg, WireView};

use super::super::correlation::Parties;
use super::super::sides::Sides;
use super::super::Obligation;
use super::cancelled_early::CancelledEarly;
use super::message_facts::{local_tag_of, remote_tag_of};

/// `(user agent, Call-ID, peer tag, own tag)`: one dialog as one of its user
/// agents holds it (RFC 3261 §12). [`UnknownDialog481`] keeps each agent's
/// confirmed, accepted and ended dialogs, the early dialogs each establishing
/// INVITE's provisionals showed it ([`InviteBranch`]), and the calls that
/// carried a tagged answer it sent or took, as its walk goes: a request is
/// judged against what its taker knew before it.
type Dialog<'m> = (&'m str, &'m str, &'m str, &'m str);

/// `(user agent, Call-ID, top Via branch)`: one establishing INVITE
/// transaction (§17.1.1) as one of its user agents holds it. A caller that
/// forks on its own sends one per branch (§13.2.2.3 read at a UAC).
type InviteBranch<'m> = (&'m str, &'m str, &'m str);

/// How long an OPEN observation must keep running past an in-dialog request
/// before "the taker never answered it" reads as silence rather than
/// truncation. One second — the §17.2 reasoning of
/// [`crate::rules::capability::ANSWER_WINDOW_US`]; in a CLOSED observation it
/// collapses.
pub const UNKNOWN_DIALOG_WINDOW_US: u64 = 1_000_000;

/// **§12.2.2 — an in-dialog request for an unknown dialog is answered with the
/// 481 a UAS owes when it does not recreate the dialog.** A request carrying
/// both tags claims to ride a dialog; a UAS that has no such dialog cannot
/// serve it — the state the request assumes does not exist — and says so with
/// 481 Call/Transaction Does Not Exist. Serving it instead (the
/// test UA answers whatever it is handed) hides a stale or mis-copied dialog id
/// that a real UAS would refuse.
///
/// The occasion is ONE in-dialog request the user agent TOOK on a call where
/// this vantage carried at least one tagged answer it sent or took — without
/// that there is nothing to say which dialogs the agent has, and the request is
/// not an occasion at all. The agent is every socket its transactions tie on
/// the call ([`Parties`]), so a dialog its answers created at one socket is
/// known at the socket it takes requests at. Charges the socket that took the
/// request; the 481 discharges it, from whichever socket the taker answers its
/// transaction (`Sides`).
///
/// **A dialog is known by both its tags (§12), each read from the agent's
/// side**: the peer's and the agent's own (`Dialog`). Read so, the key is
/// direction-independent, and one relay face that carried both directions of
/// a call knows both of its peers and is not charged for either. A request
/// whose To tag is not the one the agent's answers carried names no dialog.
///
/// **A non-2xx final to an establishing INVITE (sent without a To-tag) ends
/// every early dialog that INVITE transaction's provisionals created (§12.3)**,
/// on its own branch only, whatever To tag the final carries, so a request
/// the UAS takes after sending that final names none. A dialog a 2xx accepted
/// stays, and every other tagged answer shows its dialog, except an answer to
/// a CANCEL, whose tag §9.2 copies while §12.1 creates no dialog from it, and
/// an answer to a request already on an unknown dialog. A request is judged
/// once, at its first copy. A PRACK on the ended dialog is left to
/// [`crate::rules::prack::Prack2xxOr481`], which judges it by the `RSeq` it
/// names, and its answers show no dialog. A request the strict reading
/// refuses ([`Msg::refused`]) owes its 400 instead and is no occasion.
///
/// **A BYE with no To tag matches no dialog (§15.1.2)**: it is an occasion
/// like a request on an unknown dialog, though §15.1.2 asks its 481 as a
/// SHOULD.
///
/// **ACK and CANCEL are not occasions.** An ACK elicits no response at all
/// (§17.1.1.3), so it cannot be answered 481; a CANCEL is matched by
/// transaction, not by dialog (§9.1).
///
/// **A BYE on the early dialog its sender CANCELled names that CANCEL**
/// (`own_cancel_msg`; clauses at `CancelledEarly::own_cancel_of`): §12.2.2 lets
/// a UAS accept a To tag it issued, and RFC 5407 §2's Mortal early dialog
/// accepts a BYE. The decision stays `Violated`, gating being consumer policy;
/// the CANCEL clause is this audit's scoping, not RFC text.
pub struct UnknownDialog481;

impl Obligation for UnknownDialog481 {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let mut confirmed: BTreeSet<Dialog<'_>> = BTreeSet::new();
        let mut tagged_seen: BTreeSet<(&str, &str)> = BTreeSet::new();
        // The confirmed dialogs a 2xx to an INVITE accepted: no later non-2xx
        // final ends them.
        let mut accepted: BTreeSet<Dialog<'_>> = BTreeSet::new();
        // The early dialogs a non-2xx final ended.
        let mut ended: BTreeSet<Dialog<'_>> = BTreeSet::new();
        // `(Call-ID, branch)` of every INVITE sent without a To-tag: the
        // establishing transactions whose non-2xx final ends an early dialog.
        let mut establishing: BTreeSet<(&str, &str)> = BTreeSet::new();
        let mut early_of: BTreeMap<InviteBranch<'_>, BTreeSet<Dialog<'_>>> = BTreeMap::new();
        // Requests on an unknown dialog, awaiting the final the taker sent on
        // their transaction (0 = none yet).
        let mut unknown: Vec<usize> = Vec::new();
        let sides = Sides::of(wire.msgs);
        let parties = Parties::of(wire.msgs);
        let cancelled_early = CancelledEarly::of(wire.msgs, &parties);
        let mut answers: BTreeMap<(&str, &str, &str), u16> = BTreeMap::new();
        let mut out: Vec<Finding> = Vec::new();

        for (mi, msg) in wire.msgs.iter().enumerate() {
            let call = msg.call_id.as_str();
            let branch = msg.via_branch.as_deref().filter(|b| !b.is_empty());
            match &msg.kind {
                Kind::Request { method } => {
                    let hop_by_hop =
                        method.eq_ignore_ascii_case("ACK") || method.eq_ignore_ascii_case("CANCEL");
                    let from_tag = msg.from_tag.as_deref().unwrap_or_default();
                    let to_tag = msg.to_tag.as_deref().unwrap_or_default();
                    if method.eq_ignore_ascii_case("INVITE") && to_tag.is_empty() {
                        if let Some(branch) = branch {
                            establishing.insert((call, branch));
                        }
                    }
                    let tagless_bye = method.eq_ignore_ascii_case("BYE") && to_tag.is_empty();
                    // A retransmission is the same request again, judged at
                    // its first copy.
                    if msg.repeat
                        || msg.refused
                        || hop_by_hop
                        || from_tag.is_empty()
                        || (to_tag.is_empty() && !tagless_bye)
                        || call.is_empty()
                    {
                        continue;
                    }
                    let Some(branch) = branch else { continue };
                    let taker = parties.took(msg);
                    if !tagged_seen.contains(&(taker, call)) {
                        continue; // nothing says which dialogs this endpoint has
                    }
                    let dialog = (taker, call, from_tag, to_tag);
                    if confirmed.contains(&dialog) {
                        out.push(finding_481(mi, msg, Decision::Compliant));
                        continue;
                    }
                    answers.entry((msg.dst.as_str(), call, branch)).or_insert(0);
                    if method.eq_ignore_ascii_case("PRACK") && ended.contains(&dialog) {
                        continue;
                    }
                    unknown.push(mi);
                }
                Kind::Response { status } => {
                    // A tagged answer names both halves: the peer tag this
                    // endpoint learns, and the one it minted itself, and shows
                    // the dialog — except a non-2xx final on an establishing
                    // INVITE's branch, which ends the early dialogs that
                    // branch's provisionals showed (§12.3) unless a 2xx
                    // accepted them.
                    let tagged = (200..300).contains(status)
                        || (*status > 100 && msg.to_tag.as_deref().is_some_and(|t| !t.is_empty()));
                    let both = msg.from_tag.as_deref().is_some_and(|t| !t.is_empty())
                        && msg.to_tag.as_deref().is_some_and(|t| !t.is_empty());
                    let invite = msg.cseq_method.eq_ignore_ascii_case("INVITE");
                    let on_establishing = branch
                        .filter(|b| invite && establishing.contains(&(call, *b)))
                        .unwrap_or_default();
                    let ends = *status >= 300 && !on_establishing.is_empty();
                    let early = (101..200).contains(status) && !on_establishing.is_empty();
                    let answers_unknown =
                        branch.is_some_and(|b| answers.contains_key(&(sides.uas(msg), call, b)));
                    let shows_dialog =
                        !msg.cseq_method.eq_ignore_ascii_case("CANCEL") && !answers_unknown;
                    if tagged && both && !call.is_empty() {
                        for (agent, sent) in
                            [(parties.sent_by(msg), true), (parties.took(msg), false)]
                        {
                            tagged_seen.insert((agent, call));
                            if !shows_dialog {
                                continue;
                            }
                            let key =
                                (agent, call, remote_tag_of(msg, sent), local_tag_of(msg, sent));
                            let invite_branch = (agent, call, on_establishing);
                            if ends {
                                let created = early_of.remove(&invite_branch).unwrap_or_default();
                                end_early_dialogs(
                                    &mut confirmed,
                                    &mut ended,
                                    &accepted,
                                    created,
                                    key,
                                );
                                continue;
                            }
                            confirmed.insert(key);
                            ended.remove(&key);
                            if invite && (200..300).contains(status) {
                                accepted.insert(key);
                            }
                            if early {
                                early_of.entry(invite_branch).or_default().insert(key);
                            }
                        }
                    }
                    if *status >= 200 {
                        if let Some(branch) = branch {
                            if let Some(at) = answers.get_mut(&(sides.uas(msg), call, branch)) {
                                if *at == 0 {
                                    *at = *status;
                                }
                            }
                        }
                    }
                }
            }
        }

        for mi in unknown {
            let msg = &wire.msgs[mi];
            let branch = msg.via_branch.as_deref().unwrap_or_default();
            let answered = answers
                .get(&(msg.dst.as_str(), msg.call_id.as_str(), branch))
                .copied()
                .unwrap_or(0);
            let decision = if answered == 481 {
                Decision::Compliant
            } else if answered == 0
                && !wire.obs.absence_decidable(msg.at_us, UNKNOWN_DIALOG_WINDOW_US)
            {
                Decision::Undecidable(
                    "the observation stopped inside the window — truncation, not silence",
                )
            } else {
                let method = match &msg.kind {
                    Kind::Request { method } => method.as_str(),
                    Kind::Response { .. } => "",
                };
                Decision::Violated(Evidence::UnknownDialogRequest(UnknownDialogRequest {
                    unknown_dialog_msg: mi,
                    unknown_dialog_hop: msg.hop,
                    unknown_dialog_ts_us: msg.at_us,
                    method: method.to_string(),
                    from_tag: msg.from_tag.clone().unwrap_or_default(),
                    to_tag: msg.to_tag.clone().unwrap_or_default(),
                    answered_status: answered,
                    own_cancel_msg: cancelled_early.own_cancel_of(mi),
                }))
            };
            out.push(finding_481(mi, msg, decision));
        }
        out.sort_by_key(|f| f.anchor);
        out
    }
}

/// §12.3: the non-2xx final whose key is `final_key` ends `created`, the early
/// dialogs its INVITE transaction's provisionals showed the agent, whatever To
/// tag each carries (each fork's, §12.1.2), and its own, except one a 2xx
/// accepted.
fn end_early_dialogs<'m>(
    confirmed: &mut BTreeSet<Dialog<'m>>,
    ended: &mut BTreeSet<Dialog<'m>>,
    accepted: &BTreeSet<Dialog<'m>>,
    created: BTreeSet<Dialog<'m>>,
    final_key: Dialog<'m>,
) {
    for dialog in created.into_iter().chain([final_key]) {
        if !accepted.contains(&dialog) {
            confirmed.remove(&dialog);
            ended.insert(dialog);
        }
    }
}

/// One §12.2.2 occasion, charged to the endpoint that TOOK the request — the
/// UAS that owed the 481 — with its sender as the taker of that answer.
fn finding_481(mi: usize, msg: &Msg, decision: Decision) -> Finding {
    Finding {
        rule: RuleId::UnknownDialog481,
        emitter: msg.dst.to_string(),
        taker: msg.src.to_string(),
        cseq: msg.cseq,
        relayed: false,
        anchor: mi,
        decision,
    }
}
