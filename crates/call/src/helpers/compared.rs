//! The compared fields of a call record and the closed exempt list
//! (ADR-0055 §7). Every field of the record is compared except the exempt
//! ones, so a field added to the record is compared until it is named here:
//! the comparison below destructures every struct it walks, borrowing both
//! sides, and a new field does not build until it is placed.
//!
//! The exempt fields are what a write changes without changing the call:
//!
//! - the maximum of two copies stands: each dialog's local and remote CSeq
//!   (RFC 3261 §12.2.1.1), the message and turn counters, the copies of a
//!   taken 2xx an INVITE record counts and the latest of them re-ACKed, the
//!   timer generation, the limiter's change counter (no change number either
//!   copy reserved is reused);
//! - the union of two copies stands: the CDR events, each leg's message ring,
//!   an item both hold counted once however its two clock frames read it;
//! - the container's value stands: the keepalive request records, the
//!   keepalive and limiter-refresh ledger entries, the ladder rungs a quiet
//!   turn moves (none changes a dialog), the trace fields, the leg-id space
//!   the node acting on the call mints from, the answered requests a copy of
//!   one is recognised by, with their finals;
//! - the later of the two stands where the primary takes its backup's copy
//!   ([`with_later_answer_deadlines`]), the container's elsewhere: the answer
//!   deadline of a service's HTTP request, which sending that request again
//!   moves. The request itself is compared.

use std::collections::VecDeque;
use std::hash::Hash;

use lookup_map::LookupMap;

use crate::model::{
    Call, CdrEvent, Dialog, EarlierAck, InviteExchange, Ladder, Leg, MessageEntry, MessageRing,
    Provisional, ReAckedCopy, RequestRecord, Shown, TimerEntry, TimerType, Unacked2xx,
};

use super::instants::REANCHOR_DEADBAND_MS;
use super::leg::LegsById;
use super::sequence::raise_sequences;

/// Whether `a` and `b` agree on every compared field.
pub fn same_state(a: &Call, b: &Call) -> bool {
    let Call {
        call_ref,
        a_leg,
        b_legs,
        attempts,
        active_peer,
        callback_context,
        billing_context,
        a_leg_invite,
        limiter,
        timers,
        timer_generation: _,
        cdr_events: _,
        state,
        created_at,
        received_at,
        trace_id: _,
        root_span_id: _,
        sampled: _,
        worker_index,
        emergency,
        features,
        policy_update_headers,
        policy_update_body,
        active_rules,
        ext,
        message_count: _,
        event_count: _,
        terminating_refresh_legs,
        relay_first_18x,
        promote_pem,
        transfer,
        subscriptions,
        reroute,
        provisionals,
        message_seq: _,
        decision_log,
        decision_ordinal,
        setup_cancelled,
        termination,
        message_turn: _,
        sm_cursors,
        tag_seed,
        leg_space: _,
        answered: _,
        awaited,
        consult_spent_ms,
        snoozes,
        caller_peer,
    } = a;
    *call_ref == b.call_ref
        && same_leg(a_leg, &b.a_leg)
        && all_pairs(b_legs, &b.b_legs, same_leg)
        && *attempts == b.attempts
        && *active_peer == b.active_peer
        && *callback_context == b.callback_context
        && *billing_context == b.billing_context
        && *a_leg_invite == b.a_leg_invite
        && limiter.same_but_change(&b.limiter)
        && timers
            .iter()
            .filter(|t| compared_timer(t))
            .eq(b.timers.iter().filter(|t| compared_timer(t)))
        && *state == b.state
        && *created_at == b.created_at
        && *received_at == b.received_at
        && *worker_index == b.worker_index
        && *emergency == b.emergency
        && *features == b.features
        && *policy_update_headers == b.policy_update_headers
        && *policy_update_body == b.policy_update_body
        && *active_rules == b.active_rules
        && *ext == b.ext
        && *terminating_refresh_legs == b.terminating_refresh_legs
        && *relay_first_18x == b.relay_first_18x
        && *promote_pem == b.promote_pem
        && *transfer == b.transfer
        && *subscriptions == b.subscriptions
        && *reroute == b.reroute
        && all_pairs(provisionals, &b.provisionals, same_provisional)
        && *decision_log == b.decision_log
        && *decision_ordinal == b.decision_ordinal
        && *setup_cancelled == b.setup_cancelled
        && *termination == b.termination
        && *sm_cursors == b.sm_cursors
        && *tag_seed == b.tag_seed
        && *awaited == b.awaited
        && *consult_spent_ms == b.consult_spent_ms
        && *snoozes == b.snoozes
        && *caller_peer == b.caller_peer
}

/// Whether `a` and `b` hold as many items, pairwise `same`.
fn all_pairs<T>(a: &[T], b: &[T], same: impl Fn(&T, &T) -> bool) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y))
}

/// Whether `a` and `b` are both absent, or both present and `same`.
fn same_option<T>(a: &Option<T>, b: &Option<T>, same: impl Fn(&T, &T) -> bool) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => same(x, y),
        _ => false,
    }
}

fn same_leg(a: &Leg, b: &Leg) -> bool {
    let Leg {
        leg_id,
        call_id,
        source,
        dialogs,
        local_uri,
        remote_uri,
        contact,
        invite_request_uri,
        invite,
        own_tag,
        ext,
        kind,
        attempt,
        ring,
        in_session_timer,
        adopted,
        messages: _,
        sdp_session,
        sdp_facts,
        home,
        peer,
        zone,
        came_elsewhere,
        session_timer,
    } = a;
    *leg_id == b.leg_id
        && *call_id == b.call_id
        && *source == b.source
        && dialogs.len() == b.dialogs.len()
        && dialogs.iter().zip(b.dialogs.iter()).all(|(x, y)| same_dialog(x, y))
        && *local_uri == b.local_uri
        && *remote_uri == b.remote_uri
        && *contact == b.contact
        && *invite_request_uri == b.invite_request_uri
        && same_option(invite, &b.invite, same_record)
        && *own_tag == b.own_tag
        && *ext == b.ext
        && *kind == b.kind
        && *attempt == b.attempt
        && *ring == b.ring
        && *in_session_timer == b.in_session_timer
        && *adopted == b.adopted
        && *sdp_session == b.sdp_session
        && *sdp_facts == b.sdp_facts
        && *home == b.home
        && *peer == b.peer
        && *zone == b.zone
        && *came_elsewhere == b.came_elsewhere
        && *session_timer == b.session_timer
}

fn same_dialog(a: &Dialog, b: &Dialog) -> bool {
    let Dialog {
        our_tag,
        peer_tag,
        state,
        our_cseq: _,
        peer_cseq: _,
        remote_target,
        route_set,
        fronts,
        shown,
        shows_media,
        requests,
        sent_invite,
        untaken_invite,
        answered_invite,
        refused_invite,
        cached_sdp,
        sdp_session,
        owed_answer,
        subscriptions,
        subscribed,
        peer_first_refer,
        queued,
        retry_waits,
        pending_targets,
        target_revision,
    } = a;
    let compared = |r: &&RequestRecord| !r.is_keepalive();
    *our_tag == b.our_tag
        && *peer_tag == b.peer_tag
        && *state == b.state
        && *remote_target == b.remote_target
        && *route_set == b.route_set
        && *fronts == b.fronts
        && *shown == b.shown
        && *shows_media == b.shows_media
        && requests.iter().filter(compared).count() == b.requests.iter().filter(compared).count()
        && requests
            .iter()
            .filter(compared)
            .zip(b.requests.iter().filter(compared))
            .all(|(x, y)| same_record(x, y))
        && same_option(sent_invite, &b.sent_invite, same_record)
        && *untaken_invite == b.untaken_invite
        && same_option(answered_invite, &b.answered_invite, same_record)
        && *refused_invite == b.refused_invite
        && *cached_sdp == b.cached_sdp
        && *sdp_session == b.sdp_session
        && *owed_answer == b.owed_answer
        && *subscriptions == b.subscriptions
        && *subscribed == b.subscribed
        && *peer_first_refer == b.peer_first_refer
        && *queued == b.queued
        && same_option(retry_waits, &b.retry_waits, |x, y| same_record(x, y))
        && *pending_targets == b.pending_targets
        && *target_revision == b.target_revision
}

/// A request record, the rung of the 2xx ladder it holds left out.
fn same_record(a: &RequestRecord, b: &RequestRecord) -> bool {
    let RequestRecord {
        method,
        origin,
        usage,
        outbound_cseq,
        sent,
        deadline_ms,
        inbound_cseq,
        source_vias,
        source_call_id,
        source_from,
        source_dialog,
        source_to,
        cancelled,
        cancel_relayed,
        cancel_image,
        offered_100rel,
        offered,
        offer_crossed,
        source_timestamp,
        relayed_by,
        author,
        resend_barred,
        invite,
    } = a;
    *method == b.method
        && *origin == b.origin
        && *usage == b.usage
        && *outbound_cseq == b.outbound_cseq
        && *sent == b.sent
        && *deadline_ms == b.deadline_ms
        && *inbound_cseq == b.inbound_cseq
        && *source_vias == b.source_vias
        && *source_call_id == b.source_call_id
        && *source_from == b.source_from
        && *source_dialog == b.source_dialog
        && *source_to == b.source_to
        && *cancelled == b.cancelled
        && *cancel_relayed == b.cancel_relayed
        && *cancel_image == b.cancel_image
        && *offered_100rel == b.offered_100rel
        && *offered == b.offered
        && *offer_crossed == b.offer_crossed
        && *source_timestamp == b.source_timestamp
        && *relayed_by == b.relayed_by
        && *author == b.author
        && *resend_barred == b.resend_barred
        && same_option(invite, &b.invite, same_exchange)
}

fn same_exchange(a: &InviteExchange, b: &InviteExchange) -> bool {
    let InviteExchange {
        ack_branch,
        emitted_ack,
        emitted_ack_at_ms,
        earlier_acks,
        copies_received: _,
        re_acked_copy: _,
        awaited_ack_cseq,
        answered_2xx,
        dialled,
        final_sent,
        rejection,
        provisional,
        answer_preempted,
        sent_at_ms,
        ended_at_timer_b,
        retries_left,
        retry_of,
        kept_unsent,
        due,
    } = a;
    let same_2xx = |x: &Unacked2xx, y: &Unacked2xx| {
        let Unacked2xx { dialog_tag, cseq, emission } = x;
        *dialog_tag == y.dialog_tag && *cseq == y.cseq && emission.same_at_rest(&y.emission)
    };
    *ack_branch == b.ack_branch
        && *emitted_ack == b.emitted_ack
        && *emitted_ack_at_ms == b.emitted_ack_at_ms
        && earlier_acks.len() == b.earlier_acks.len()
        && earlier_acks.iter().zip(&b.earlier_acks).all(|(x, y)| same_earlier_ack(x, y))
        && *awaited_ack_cseq == b.awaited_ack_cseq
        && same_option(answered_2xx, &b.answered_2xx, same_2xx)
        && *dialled == b.dialled
        && *final_sent == b.final_sent
        && *rejection == b.rejection
        && *provisional == b.provisional
        && *answer_preempted == b.answer_preempted
        && *sent_at_ms == b.sent_at_ms
        && *ended_at_timer_b == b.ended_at_timer_b
        && *retries_left == b.retries_left
        && *retry_of == b.retry_of
        && *kept_unsent == b.kept_unsent
        && *due == b.due
}

/// An earlier ACK, its 2xx's copy count and last re-ACKed copy left out
/// (exempt, ADR-0055 §7).
fn same_earlier_ack(a: &EarlierAck, b: &EarlierAck) -> bool {
    let EarlierAck { ack, invite_cseq, ack_branch, copies_received: _, re_acked_copy: _ } = a;
    *ack == b.ack && *invite_cseq == b.invite_cseq && *ack_branch == b.ack_branch
}

/// A reliable provisional, the rung of its shown ladder left out.
fn same_provisional(a: &Provisional, b: &Provisional) -> bool {
    let Provisional { id, responder_sdp, responder, shown } = a;
    let same_shown = |x: &Shown, y: &Shown| {
        let Shown { tag, rseq, invite_cseq, carried_sdp, ladder } = x;
        let same_ladder = match (ladder, &y.ladder) {
            (Ladder::Repeating(e), Ladder::Repeating(f)) => e.same_at_rest(f),
            (l, m) => l == m,
        };
        *tag == y.tag
            && *rseq == y.rseq
            && *invite_cseq == y.invite_cseq
            && *carried_sdp == y.carried_sdp
            && same_ladder
    };
    *id == b.id
        && *responder_sdp == b.responder_sdp
        && *responder == b.responder
        && same_option(shown, &b.shown, same_shown)
}

/// `container` with the exempt fields of `other` merged in: the higher of
/// each counter and dialog sequence, the union of the CDR events and of each
/// leg's message ring, an item both hold counted once however its two clock
/// frames read it; a limiter release either copy owes stays owed. Every other
/// field is the container's.
pub fn merge_exempt(container: Call, other: &Call) -> Call {
    let mut merged = raise_sequences(container, other);
    let their_legs = LegsById::of(other);
    raise_copy_counts(&mut merged.a_leg, &their_legs);
    for leg in merged.b_legs.iter_mut() {
        raise_copy_counts(leg, &their_legs);
    }
    merged.timer_generation = merged.timer_generation.max(other.timer_generation);
    merged.limiter.merge_change(&other.limiter);
    merged.message_seq = merged.message_seq.max(other.message_seq);
    merged.message_turn = merged.message_turn.max(other.message_turn);
    merged.message_count = merged.message_count.max(other.message_count);
    merged.event_count = merged.event_count.max(other.event_count);
    merged.cdr_events =
        union_one_for_one(&merged.cdr_events, &other.cdr_events, event_but_instant, |e| {
            e.timestamp
        });
    let theirs = |leg: &Leg| their_legs.same_as(leg).map(|l| &l.messages);
    merged.a_leg.messages = union_ring(&merged.a_leg.messages, theirs(&merged.a_leg));
    for leg in merged.b_legs.iter_mut() {
        leg.messages = union_ring(&leg.messages, theirs(leg));
    }
    merged
}

/// `landed`, a turn's record on `before` holding the same legs, without what
/// the turn added to the exempt lists: each leg's message ring as `before`
/// holds it, the rows added since counted as dropped, no CDR event and no
/// answered request more, both lists oldest first. Its counters and sequences
/// stand.
pub fn without_growth(mut landed: Call, before: &Call) -> Call {
    let legs = LegsById::of(before);
    let restore = |leg: &mut Leg| {
        let Some(was) = legs.same_as(leg) else { return };
        let added = leg.messages.entries.iter().filter(|e| e.seq > before.message_seq).count();
        leg.messages = was.messages.clone();
        let added = u32::try_from(added).unwrap_or(u32::MAX);
        leg.messages.dropped = leg.messages.dropped.saturating_add(added);
    };
    restore(&mut landed.a_leg);
    landed.b_legs.iter_mut().for_each(restore);
    landed.cdr_events.truncate(before.cdr_events.len());
    let mut held = before.answered.iter();
    landed.answered.retain(|a| held.any(|b| b == a));
    landed
}

/// `leg` with, for every 2xx a dialog `other` holds too counts the copies of
/// — the one to its last sent INVITE, and each one whose earlier ACK that
/// INVITE keeps — the higher count of that 2xx's copies and the later of the
/// copies the two re-ACKed, wherever each copy counts it: one copy may have
/// sent a later INVITE while the other has not.
fn raise_copy_counts(leg: &mut Leg, other: &LegsById<'_>) {
    let Some(theirs) = other.same_as(leg) else { return };
    let theirs = theirs.dialogs.indexed();
    for d in leg.dialogs.iter_mut() {
        let Some(t) = theirs.same_as(d) else { continue };
        let (Some(mine), Some(their_invite)) = (d.sent_invite.as_mut(), t.sent_invite.as_ref())
        else {
            continue;
        };
        let cseq = mine.outbound_cseq;
        let Some(x) = mine.invite.as_mut() else { continue };
        if let Some(counts) = copy_counts(their_invite, cseq) {
            raise(&mut x.copies_received, &mut x.re_acked_copy, counts);
        }
        for a in &mut x.earlier_acks {
            if let Some(counts) = copy_counts(their_invite, a.invite_cseq) {
                raise(&mut a.copies_received, &mut a.re_acked_copy, counts);
            }
        }
    }
}

/// The count of the copies of the 2xx to the INVITE numbered `cseq`, and the
/// last of them re-ACKed, as `record`, a dialog's last sent INVITE, holds
/// them: on its own exchange when it is that INVITE, on the earlier ACK it
/// keeps of that INVITE otherwise.
fn copy_counts(record: &RequestRecord, cseq: i64) -> Option<(u32, Option<ReAckedCopy>)> {
    let x = record.invite.as_ref()?;
    if record.outbound_cseq == cseq {
        return Some((x.copies_received, x.re_acked_copy));
    }
    super::earlier_ack(x, cseq).map(|a| (a.copies_received, a.re_acked_copy))
}

/// `copies` and `re_acked` raised to the higher count and the later re-ACKed
/// copy of the two.
fn raise(copies: &mut u32, re_acked: &mut Option<ReAckedCopy>, theirs: (u32, Option<ReAckedCopy>)) {
    *copies = (*copies).max(theirs.0);
    *re_acked = later_re_acked(*re_acked, theirs.1);
}

/// The later of two re-ACKed copies of one 2xx: the later arrival, the higher
/// copy number between two arrivals at one instant.
fn later_re_acked(a: Option<ReAckedCopy>, b: Option<ReAckedCopy>) -> Option<ReAckedCopy> {
    a.into_iter().chain(b).max_by_key(|c| (c.at_ms, c.copy))
}

/// `taken`, the other copy's body that the acting copy `own` plays on from,
/// with what `own` runs on its own: the leg-id space it mints from and its
/// exempt ledger entries, never the other copy's.
pub fn with_own_running(mut taken: Call, own: &Call) -> Call {
    taken.leg_space = own.leg_space;
    taken.timers.retain(|t| !exempt_timer(t));
    taken.timers.extend(own.timers.iter().filter(|t| exempt_timer(t)).cloned());
    taken
}

/// `taken`, the other copy's body that replaces the copy `live` here, with
/// `live`'s answer deadline of each service HTTP request both hold where it is
/// the later: `live` sent that request last.
pub fn with_later_answer_deadlines(mut taken: Call, live: &Call) -> Call {
    for entry in taken.timers.iter_mut().filter(|t| http_answer_deadline(t)) {
        let later = |t: &&TimerEntry| t.key == entry.key && t.fire_at > entry.fire_at;
        if let Some(own) = live.timers.iter().find(later) {
            *entry = own.clone();
        }
    }
    taken
}

/// The entries of `ours` and those of `theirs` it lacks ([`union_one_for_one`]),
/// by the call-wide sequence; the higher eviction count.
fn union_ring(ours: &MessageRing, theirs: Option<&MessageRing>) -> MessageRing {
    let Some(theirs) = theirs else { return ours.clone() };
    let mut entries =
        union_one_for_one(&ours.entries, &theirs.entries, entry_but_instant, |e| e.at_ms);
    entries.sort_by_key(|e| (e.seq, e.at_ms));
    MessageRing { entries, dropped: ours.dropped.max(theirs.dropped) }
}

/// `ours`, then each item of `theirs` no item of `ours` stands for, one for
/// one. An item stands for another equal to it but for the instant
/// (`but_instant`) whose instant (`at`) reads at most twice
/// [`REANCHOR_DEADBAND_MS`] apart: one event read through two re-anchored
/// clock frames (ADR-0055 §9). Taken in instant order, each item of `theirs`
/// pairs with the earliest unpaired one of `ours` it may stand for, which
/// pairs as many as can be.
fn union_one_for_one<'a, T: Clone, K: Hash + Eq>(
    ours: &'a [T],
    theirs: &'a [T],
    but_instant: impl Fn(&'a T) -> K,
    at: impl Fn(&T) -> i64,
) -> Vec<T> {
    let mut unpaired: LookupMap<K, VecDeque<i64>> = LookupMap::new();
    for item in in_instant_order(ours, &at) {
        unpaired.entry(but_instant(item)).or_default().push_back(at(item));
    }
    let mut union = ours.to_vec();
    for item in in_instant_order(theirs, &at) {
        let alike = unpaired.get_mut(&but_instant(item));
        if !alike.is_some_and(|instants| pair_earliest(instants, at(item))) {
            union.push(item.clone());
        }
    }
    union
}

fn in_instant_order<T>(items: &[T], at: impl Fn(&T) -> i64) -> Vec<&T> {
    let mut in_order: Vec<&T> = items.iter().collect();
    in_order.sort_by_key(|t| at(t));
    in_order
}

/// Take the earliest of `unpaired`, instants in order, an item read `at` may
/// stand for; `false` where there is none. The ones too early for `at` are
/// dropped: no later item stands for them either.
fn pair_earliest(unpaired: &mut VecDeque<i64>, at: i64) -> bool {
    let window = REANCHOR_DEADBAND_MS.unsigned_abs().saturating_mul(2);
    let near = |instant: &i64| instant.abs_diff(at) <= window;
    let too_early = unpaired.iter().take_while(|i| **i < at && !near(i)).count();
    unpaired.drain(..too_early);
    unpaired.front().is_some_and(near) && unpaired.pop_front().is_some()
}

/// All of a CDR event but its instant.
fn event_but_instant(event: &CdrEvent) -> impl Hash + Eq + '_ {
    let CdrEvent { event_type, timestamp: _, leg_id, status_code, reason, decision_ordinal } =
        event;
    (event_type, leg_id, status_code, reason, decision_ordinal)
}

/// All of a message-ring entry but its instant.
fn entry_but_instant(entry: &MessageEntry) -> impl Hash + Eq + '_ {
    let MessageEntry {
        seq,
        at_ms: _,
        direction,
        method,
        cseq,
        code,
        to_tag,
        from_tag,
        decision_ordinal,
        headers,
        turn,
    } = entry;
    let message = (direction, method, cseq, code, to_tag, from_tag, headers);
    (seq, message, decision_ordinal, turn)
}

/// Whether `timer` is an exempt ledger entry: the keepalive, the limiter
/// refresh, a ladder rung.
fn exempt_timer(timer: &TimerEntry) -> bool {
    matches!(timer.timer_type(), TimerType::Keepalive | TimerType::LimiterRefresh | TimerType::Rung)
}

/// Whether `timer` is the answer deadline of a service's HTTP request.
fn http_answer_deadline(timer: &TimerEntry) -> bool {
    matches!(timer.timer_type(), TimerType::ServiceHttpAnswer { .. })
}

fn compared_timer(timer: &TimerEntry) -> bool {
    !exempt_timer(timer) && !http_answer_deadline(timer)
}
