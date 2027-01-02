//! The worker's plain counters: no labels, bumped by one, read whole. Each is
//! declared once, by a row naming its family (metric name and help), its
//! storage and its two accessors; the row gives the family, the storage, the
//! accessors, the render line, and the family's place at the head of
//! [`WORKER`](super::WORKER), in row order. Adding one is a row here and
//! `METRIC_CONTRACT_BLESS=1` on metric-contract's `catalogue.names`.

use std::sync::atomic::{AtomicU64, Ordering};

use metric_catalogue::{Family, Labels};

use crate::metrics::B2buaMetrics;

macro_rules! plain_counters {
    ($( $family:ident = ($name:literal, $help:literal $(,)?) => $field:ident, $bump:ident, $get:ident; )+) => {
        $( pub const $family: Family = Family::counter($name, Labels::None, $help); )+

        /// Every plain counter's family, in row order.
        pub const FAMILIES: &[Family] = &[$($family),+];

        /// The plain counters' storage.
        #[derive(Debug, Default)]
        pub(in crate::metrics) struct PlainCounters {
            $( $field: AtomicU64, )+
        }

        impl B2buaMetrics {
            $(
                pub fn $bump(&self) {
                    self.inner.plain.$field.fetch_add(1, Ordering::Relaxed);
                }

                pub fn $get(&self) -> u64 {
                    self.inner.plain.$field.load(Ordering::Relaxed)
                }
            )+
        }

        /// Writes every plain counter, in row order.
        pub(in crate::metrics) fn render(metrics: &B2buaMetrics, s: &mut String) {
            $( $family.render_value(s, metrics.$get()); )+
        }
    };
}

plain_counters! {
    UNEXPLAINED_ACKS = (
        "b2bua_unexplained_acks_total",
        "ACKs the dialog gate dropped, the dialog untouched: each names an INVITE the call record holds no final sent for, on a call no other owner served. One increment is one such ACK, not a defect and not a lost write: a re-INVITE refused statelessly before it reached the call, a live copy's write on its way, a returned primary's lost round (the callee's repeat of its 2xx ends that call), or the caller's ACK of her first INVITE ahead of the answer's write",
    ) => unexplained_acks, bump_unexplained_ack, unexplained_acks_total;
    LATE_2XX_DROPPED = (
        "b2bua_late_2xx_dropped_total",
        "2xx responses the dialog gate dropped unread and unanswered, the dialog untouched: each answers an INVITE whose round on its dialog ended with no 2xx taken (rejected, or past its Timer B) and that no client transaction holds any more, so it is owed no ACK (RFC 6026 section 7.2). The peer repeats it to 64*T1 and then ends the dialog with a BYE; the transaction layer counts those its transactions absorbed on b2bua_txn_late_2xx_dropped_total",
    ) => late_2xx_dropped, bump_late_2xx_dropped, late_2xx_dropped_total;
    WRONG_HOME_REQUESTS = (
        "b2bua_wrong_home_requests_total",
        "requests of a call held here, other than its initial INVITE, that name no leg of the call on the home they arrived on (ADR-0080): their leg lives on another home, or their call mark names no leg of the call. Each answered 481 from the home it reached, an ACK dropped, its call untouched. Zero on a node of one home; a party writing in a dialog of another network otherwise",
    ) => wrong_home_requests, bump_wrong_home_request, wrong_home_requests_total;
    WRONG_HOME_RESPONSES = (
        "b2bua_wrong_home_responses_total",
        "responses of a call held here that no client transaction of the home they arrived on owned and that name no leg of the call on that home (ADR-0080): their leg lives on another home, or their call mark names no leg of the call. Each dropped unread, its call untouched; a 2xx among them answers an INVITE no transaction of that home holds, owed no ACK there (RFC 6026 section 7.2). Zero on a node of one home; a party of one network sending the node a response of a dialog of another network otherwise",
    ) => wrong_home_responses, bump_wrong_home_response, wrong_home_responses_total;
    ANOTHER_PEER_REQUESTS = (
        "b2bua_another_peer_requests_total",
        "requests of a call held here, other than its initial INVITE, sent by an authenticated peer no leg of the call is with. Each answered 481, an ACK dropped, its call untouched; a CANCEL among them ended that peer's own INVITE alone. Zero where no peer is authenticated; a peer writing in the dialog of another otherwise",
    ) => another_peer_requests, bump_another_peer_request, another_peer_requests_total;
    ANOTHER_PEER_RESPONSES = (
        "b2bua_another_peer_responses_total",
        "responses of a call held here that no client transaction owned, sent by an authenticated peer no leg of the call is with. Each dropped unread, its call untouched. Zero where no peer is authenticated",
    ) => another_peer_responses, bump_another_peer_response, another_peer_responses_total;
    RESPONSE_MARKS_REWRITTEN = (
        "b2bua_response_marks_rewritten_total",
        "responses that answered a client transaction and mark another call or leg on their Via than the request they answer. Each taken for the call its request was sent for. Zero with peers that copy the Via as RFC 3261 section 8.2.6.2 asks; a peer reaching for another call otherwise",
    ) => response_marks_rewritten, bump_response_marks_rewritten, response_marks_rewritten_total;
    MESSAGE_CAP_LIFETIME_CROSSED = (
        "b2bua_message_cap_lifetime_crossed_total",
        "calls that crossed max_messages_per_call_lifetime: more events offered over the call's life than any healthy call sees, counted at dispatch until the call's release is queued; each is sent one verdict that ends it",
    ) => message_cap_lifetime_crossed, bump_message_cap_lifetime_crossed, message_cap_lifetime_crossed_total;
    DISPATCH_CAPPED_REFUSALS = (
        "b2bua_dispatch_capped_refusals_total",
        "events refused on a call past its lifetime cap: a BYE is answered 200 where refused, any other request but ACK 481 (a CANCEL matching no transaction statelessly); responses and Cancelled notices keep their room and are never refused; a new INVITE is counted on b2bua_new_calls_total instead",
    ) => capped_refusals, bump_capped_refusal, capped_refusals_total;
    DISPATCH_CAPPED_REQUEST_ANSWERED = (
        "b2bua_dispatch_capped_request_answered_total",
        "non-INVITE requests refused on a call past its lifetime cap and answered where refused: BYE 200, any other 481",
    ) => capped_request_answered, bump_capped_request_answered, capped_request_answered_total;
    MESSAGE_CAP_TERMINATED = (
        "b2bua_message_cap_terminated_total",
        "calls ended for taking more SIP messages than B2BUA_MAX_MESSAGES_PER_CALL between two keepalives: a party that never stops sending, or two that answer each other for ever",
    ) => message_cap_terminated, bump_message_cap_terminated, message_cap_terminated_total;
    EVENT_CAP_TERMINATED = (
        "b2bua_event_cap_terminated_total",
        "calls ended for handling more events than B2BUA_MAX_EVENTS_PER_CALL between two keepalives, messages, timer fires and answers together, their messages under their own limit: a loop of the node's own, a defect of the B2BUA or of a service",
    ) => event_cap_terminated, bump_event_cap_terminated, event_cap_terminated_total;
    DISPATCH_QUEUE_DROPS = (
        "b2bua_dispatch_queue_drops_total",
        "events dropped: per-call queue full (a non-INVITE request's transaction is forgotten so its retransmission is admitted again; an in-dialog INVITE is answered with a Retry-After); a new INVITE is counted on b2bua_new_calls_total instead",
    ) => queue_drops, bump_queue_drop, queue_drops_total;
    DISPATCH_CAP_DROPS = (
        "b2bua_dispatch_cap_drops_total",
        "events hitting the global call cap with no queue for their call: a non-INVITE request's transaction is forgotten so its retransmission is admitted again, an in-dialog INVITE is answered 500 with a Retry-After; a new INVITE is counted on b2bua_new_calls_total instead",
    ) => cap_drops, bump_cap_drop, cap_drops_total;
    DISPATCH_RELEASE_DISCARDS = (
        "b2bua_dispatch_release_discards_total",
        "events offered behind a call's release with no new call waiting there, discarded unrun; a new INVITE, and every event after it, waits for the call's next queue instead",
    ) => release_discards, bump_release_discard, release_discards_total;
    DISPATCH_SATURATION = (
        "b2bua_dispatch_saturation_total",
        "handler bodies that waited for a permit of the shared pool (global handler concurrency)",
    ) => saturation, bump_saturation, saturation_total;
    DISPATCH_NEW_CALL_SHARE_WAITS = (
        "b2bua_dispatch_new_call_share_waits_total",
        "new-call handler bodies that waited for a permit of the new-call share",
    ) => new_call_share_waits, bump_new_call_share_wait, new_call_share_waits_total;
    HANDLER_TIMEOUTS = (
        "b2bua_handler_timeouts_total",
        "handler executions that timed out",
    ) => handler_timeouts, bump_handler_timeout, handler_timeouts_total;
    FORCE_PURGE = (
        "b2bua_force_purge_total",
        "calls force-purged (loop guard)",
    ) => force_purge, bump_force_purge, force_purge_total;
    FAST_REJECT_TERMINATING = (
        "b2bua_fast_reject_terminating_total",
        "requests fast-rejected on a terminating call",
    ) => fast_reject_terminating, bump_fast_reject_terminating, fast_reject_terminating_total;
    // A `/call/new` decision result (route or reject) that landed on a call
    // whose initial INVITE the caller already CANCELed — recorded on the call,
    // never applied: no b-leg launch, no second final on the a-leg's completed
    // transaction. A non-zero rate measures the caller-gives-up-
    // during-routing race, not a fault.
    DECISION_DROPPED_CANCELLED = (
        "b2bua_decision_dropped_cancelled_total",
        "decision results (route/reject) recorded and not applied because the caller CANCELed the initial INVITE while the decision was in flight (the 487 is the transaction's one final; no b-leg is launched)",
    ) => decision_dropped_cancelled, bump_decision_dropped_cancelled, decision_dropped_cancelled_total;
    TERMINATION_UNRECORDED = (
        "b2bua_termination_unrecorded_total",
        "calls that reached Terminated with no termination record (a path to terminal states no cause) — expected 0",
    ) => termination_unrecorded, bump_termination_unrecorded, termination_unrecorded_total;
    // Second-final refusal (RFC 3261 §17.2.1): a final the call layer authored
    // toward the a-leg's initial INVITE while that transaction already carried
    // one — refused at the a-leg response seam, never built. A rule made
    // progress on a call already answered or going away; expected 0 in any
    // healthy run.
    SECOND_FINAL_REFUSED = (
        "b2bua_second_final_refused_total",
        "finals toward the a-leg's initial INVITE refused because that transaction already carries one (RFC 3261 §17.2.1); a rule made progress on an answered or going-away call — expected 0",
    ) => second_final_refused, bump_second_final_refused, second_final_refused_total;
    // Late-provisional refusal (RFC 3261 §13.3.1.1 / §17.2.1): a provisional
    // the call layer authored toward the a-leg's initial INVITE while that
    // transaction already sent its final — refused at the a-leg response
    // seam, never built. A rule showed a ringing leg to an answered caller;
    // expected 0 in any healthy run.
    PROVISIONAL_AFTER_FINAL_REFUSED = (
        "b2bua_provisional_after_final_refused_total",
        "provisionals toward the a-leg's initial INVITE refused because that transaction already sent its final (RFC 3261 §13.3.1.1 / §17.2.1); a rule showed a ringing leg to an answered caller — expected 0",
    ) => provisional_after_final_refused, bump_provisional_after_final_refused, provisional_after_final_refused_total;
    // Going-away gate: an asynchronous trigger (timer fire, transaction
    // timeout, internal-event fold) that landed on a Terminating/Terminated
    // call and matched a rule that is not a teardown rule — absorbed before
    // it ran. Measures the race between a call's own clocks and its teardown,
    // not a fault; a rule named here on a live call would have made progress.
    GOING_AWAY_ABSORBED = (
        "b2bua_going_away_absorbed_total",
        "asynchronous triggers (timer fire / transaction timeout / internal-event fold) absorbed on a Terminating or Terminated call because the rule they matched is not a teardown rule; the race between a call's own clocks and its teardown, not a fault",
    ) => going_away_absorbed, bump_going_away_absorbed, going_away_absorbed_total;
    EARLY_DIALOGS_UNTRACKED = (
        "b2bua_early_dialogs_untracked_total",
        "early dialogs of a dialled leg an anchored call stopped tracking or never tracked past the cap of early dialogs a leg: one that stated no description first, else, for a new one that states a description, the oldest one not attached, else the new one; a callee forking past the cap",
    ) => early_dialogs_untracked, bump_early_dialogs_untracked, early_dialogs_untracked_total;
    EARLY_ANSWERS_CLOSED = (
        "b2bua_early_answers_closed_total",
        "anchored calls answered by an early dialog of which the stack holds no address (dropped past the cap, never seen, or a hold from one that never stated an address) with a 2xx stating none: the relay's callee side is closed, no media forwarded either way, until the party offers again",
    ) => early_answers_closed, bump_early_answers_closed, early_answers_closed_total;
    ANCHOR_SIDES_CLOSED = (
        "b2bua_anchor_sides_closed_total",
        "relay sides an anchored call told closed, no media forwarded either way: the attached early dialog ended with no other described one alive, an answer gave the callee side no address of its winner's, or a party receives at an address family the side lacks",
    ) => anchor_sides_closed, bump_anchor_sides_closed, anchor_sides_closed_total;
    LATE_PRACK_ANSWERED = (
        "b2bua_late_prack_answered_total",
        "PRACKs that reached this node after their call's release and named a reliable provisional it showed, answered 200 (RFC 3262 §3), each PRACK transaction once, its copies not counted; the caller's PRACK crossing the final",
    ) => late_prack_answered, bump_late_prack_answered, late_prack_answered_total;
    FOREIGN_INVITE_COPY_DROPPED = (
        "b2bua_foreign_invite_copies_dropped_total",
        "initial INVITEs whose stickiness cookie names another worker as primary and that copy no replica this node holds, dropped with no final, their transaction relinquished with nothing sent, placing them would dial a second call: while that worker is heard on its replication stream, up to 750 ms after its last frame included, with no confirmation of its death pending; once held while the stream confirms its death and the stream refutes it; past the most held for one worker while unheard; while no stream from it runs and it reads neither dead nor departed; while a record of the call the INVITE's identity and CSeq opened is here, which its takeover serves; or when the store cannot tell. One whose primary reads dead or departed here is answered the bare 503 once that worker refuses a connect or the start bound from its receipt has passed, and counted in b2bua_new_calls_total{reason=\"primary_dead\"}",
    ) => foreign_invite_copy_dropped, bump_foreign_invite_copy_dropped, foreign_invite_copies_dropped_total;
    HELD_CANCEL_REBUILT = (
        "b2bua_held_cancels_rebuilt_total",
        "CANCELs a call's record holds as sent whose image did not read, rebuilt from their INVITE where a node seeded the INVITE's client transaction from the record (RFC 3261 §9.1); a stored image is the stack's own bytes — expected 0",
    ) => held_cancel_rebuilt, bump_held_cancel_rebuilt, held_cancels_rebuilt_total;
    // Another incarnation's event: a timer fire, transaction timeout,
    // callout result or late message of an earlier call on the same
    // callRef, dropped before the live call's rules read it. Measures the
    // race between a call's end and a retry born on its callRef, not a fault.
    OTHER_INCARNATION_DROPPED = (
        "b2bua_other_incarnation_dropped_total",
        "events of an earlier call on the same callRef (timer fire / transaction timeout / callout result / late message) dropped before the live call's rules read them; the race between a call's end and a retry born on its callRef, not a fault",
    ) => other_incarnation_dropped, bump_other_incarnation_dropped, other_incarnation_dropped_total;
    // Injectable store-fault seam (ADR-0023): `store_fault_rejected` = live
    // lookups that failed CLOSED with a 500 final (initial-INVITE dialog-
    // existence check or in-dialog request fetch); `store_fault_audit_skipped`
    // = keepalive/audit cycles skipped FAIL-OPEN (call kept up, timer re-armed
    // so liveness detection resumes next interval — a store fault alone never
    // tears down an established call). Both stay 0 unless a `StoreFaults`
    // handle is armed.
    STORE_FAULT_REJECTED = (
        "b2bua_store_fault_rejected_total",
        "live store lookups that failed CLOSED (a 500 final to the initial INVITE or in-dialog request; a faulted ACK is dropped un-answered; 0 unless a fault is armed)",
    ) => store_fault_rejected, bump_store_fault_rejected, store_fault_rejected_total;
    STORE_FAULT_AUDIT_SKIPPED = (
        "b2bua_store_fault_audit_skipped_total",
        "keepalive/audit cycles skipped FAIL-OPEN on a store fault (call kept up, timer re-armed; 0 unless a fault is armed)",
    ) => store_fault_audit_skipped, bump_store_fault_audit_skipped, store_fault_audit_skipped_total;
    HANDLER_PANICS = (
        "b2bua_handler_panics_total",
        "panics caught on a call's path: a handler body or an outbox entry of a turn (each on a live call a reaper strike instead of a silent call leak), an event's intake by the router or its letting go once a dead verdict is refuted (the event is lost), a call's step of the bulk reclaim (taken again) or a call's timer (that timer is lost)",
    ) => handler_panics, bump_handler_panic, handler_panics_total;
    REAPER_SWEEPS = (
        "b2bua_reaper_sweeps_total",
        "reaper sweep ticks executed",
    ) => reaper_sweeps, bump_reaper_sweep, reaper_sweeps_total;
    REAPER_SWEEP_PANICS = (
        "b2bua_reaper_sweep_panics_total",
        "reaper sweep steps that panicked; the next pass runs one interval later — expected 0",
    ) => reaper_sweep_panics, bump_reaper_sweep_panic, reaper_sweep_panics_total;
    REPL_FRAMES_REFUSED = (
        "b2bua_repl_frames_refused_total",
        "replication frames the transport refused unsent (past the frame cap); each is skipped and the stream goes on — expected 0",
    ) => repl_frames_refused, bump_repl_frame_refused, repl_frames_refused_total;
    REPL_STREAMS_REFUSED = (
        "b2bua_repl_streams_refused_total",
        "replication streams a peer refused at connect for another protocol version; the puller pulls again after its backoff — expected 0",
    ) => repl_streams_refused, bump_repl_stream_refused, repl_streams_refused_total;
    DEPARTURE_TAKEOVER_PANICS = (
        "b2bua_departure_takeover_panics_total",
        "departed-peer calls whose takeover panicked; the sweep goes on with the next call — expected 0",
    ) => departure_takeover_panics, bump_departure_takeover_panic, departure_takeover_panics_total;
    DEAD_NOTICES_REFUSED = (
        "b2bua_dead_notices_refused_total",
        "a front proxy's dead notices (X-Worker-Dead) refused unsigned, badly signed, stale, or with no cluster key to check them (ADR-0050 §3) — expected 0",
    ) => dead_notices_refused, bump_dead_notice_refused, dead_notices_refused_total;
    DEAD_VERDICTS_TAKEN = (
        "b2bua_dead_verdicts_taken_total",
        "a front proxy's dead verdicts on another worker taken: each runs the takeover of the calls this node backs for it with work in flight once this node's Backup flow from that worker confirms it, an open stream ending with no frame or, with the stream down, one connect made at once refused or run out (ADR-0047 D1)",
    ) => dead_verdicts_taken, bump_dead_verdict_taken, dead_verdicts_taken_total;
    DEAD_VERDICTS_UNCONFIRMED = (
        "b2bua_dead_verdicts_unconfirmed_total",
        "taken dead verdicts this node's Backup flow from that worker spoke against, a frame of the incarnation it streamed at the verdict or a write of another generation arriving after it, on the open stream or on the one connect a down stream makes at once, or the stream open past its silence bound: the proxy misread a live worker, or a restarted one holds its calls again, and nothing was taken over; one per pending wait (ADR-0047 D1)",
    ) => dead_verdicts_unconfirmed, bump_dead_verdict_unconfirmed, dead_verdicts_unconfirmed_total;
    ROUTED_DROPPED = (
        "b2bua_routed_dropped_total",
        "messages a front proxy routed here for a call another worker holds and no copy here serves, left to that worker and dropped, not relayed: no cluster key, no SIP address known for it, an envelope past the largest datagram, or a message that came on a connection, whose request is refused (ADR-0047 D1)",
    ) => routed_dropped, bump_routed_dropped, routed_dropped_total;
    ROUTED_RELAYED = (
        "b2bua_routed_relayed_total",
        "messages a front proxy routed here for a call another worker holds and no copy here serves, relayed unchanged to that worker while this node's Backup flow from it heard it, or once that flow refuted its death (ADR-0047 D1)",
    ) => routed_relayed, bump_routed_relayed, routed_relayed_total;
    RELAY_REFUSED = (
        "b2bua_relay_refused_total",
        "relay envelopes this worker refused: malformed, naming another worker, or not verifying under the cluster key; each is dropped — expected 0",
    ) => relay_refused, bump_relay_refused, relay_refused_total;
    STORE_RECONCILED_ORPHAN_STAMPS = (
        "b2bua_store_reconciled_orphan_stamps_total",
        "last-touched stamps of no resident call the reaper sweep dropped; each is a store write a panic cut short — expected 0",
    ) => store_reconciled_orphan_stamps, bump_store_reconciled_orphan_stamp, store_reconciled_orphan_stamps_total;
    STORE_RECONCILED_MISSING_STAMPS = (
        "b2bua_store_reconciled_missing_stamps_total",
        "resident calls with no last-touched stamp the reaper sweep stamped; each is a store write a panic cut short — expected 0",
    ) => store_reconciled_missing_stamps, bump_store_reconciled_missing_stamp, store_reconciled_missing_stamps_total;
    STORE_RECONCILED_ORPHAN_INDEX = (
        "b2bua_store_reconciled_orphan_index_total",
        "routing-index entries naming a call they are not of, gone or resident, the reaper sweep dropped; each is a store write a panic cut short — expected 0",
    ) => store_reconciled_orphan_index, bump_store_reconciled_orphan_index, store_reconciled_orphan_index_total;
    STORE_RECONCILED_MISSING_INDEX = (
        "b2bua_store_reconciled_missing_index_total",
        "resident calls whose routing-index keys were not all theirs the reaper sweep indexed again, never taking a key another call holds; each is a store write a panic cut short — expected 0",
    ) => store_reconciled_missing_index, bump_store_reconciled_missing_index, store_reconciled_missing_index_total;
    STORE_RECONCILED_ORPHAN_TAKEOVER = (
        "b2bua_store_reconciled_orphan_takeover_total",
        "takeover marks of no resident call the reaper sweep dropped; each is a store write a panic cut short — expected 0",
    ) => store_reconciled_orphan_takeover, bump_store_reconciled_orphan_takeover, store_reconciled_orphan_takeover_total;
    STORE_RECONCILED_ORPHAN_ENVELOPE = (
        "b2bua_store_reconciled_orphan_envelope_total",
        "store envelopes of no resident call the reaper sweep dropped; each is a store write a panic cut short — expected 0",
    ) => store_reconciled_orphan_envelope, bump_store_reconciled_orphan_envelope, store_reconciled_orphan_envelope_total;
    REPLICA_REAP_PANICS = (
        "b2bua_replica_reap_panics_total",
        "replica reap steps that panicked, a pass or one expired body of it, what that body owed released at once; the next pass runs one interval later — expected 0",
    ) => replica_reap_panics, bump_replica_reap_panic, replica_reap_panics_total;
    REPL_RECORD_PANICS = (
        "b2bua_repl_record_panics_total",
        "replicated records whose handling panicked, the stream going on past each: a backup drops the call's replica and tells its primary, a node taking the call back stores the record unread; the drop of a copy a bootstrap's last pass did not carry counts too, and on the serving side an entry whose read, send or refusal panicked (its call has no backup from then on) or a stream's task that did — expected 0",
    ) => repl_record_panics, bump_repl_record_panic, repl_record_panics_total;
    REAPER_VERDICTS = (
        "b2bua_reaper_verdicts_total",
        "reaper verdicts injected (stale + fatal-error + discharge + release synthetic events)",
    ) => reaper_verdicts, bump_reaper_verdict, reaper_verdicts_total;
    REAPER_DISCHARGED = (
        "b2bua_reaper_discharged_total",
        "strike-2 discharges: the rules path itself failed for a call and the snapshot was forced terminal directly (ALARM: expected ~0)",
    ) => reaper_discharged, bump_reaper_discharged, reaper_discharged_total;
    UNRECOVERABLE_CALLS = (
        "b2bua_unrecoverable_calls_total",
        "calls whose record does not rebuild their caller's INVITE, discharged with nothing on the wire (ADR-0052 §11; ALARM: expected 0)",
    ) => unrecoverable_calls, bump_unrecoverable_call, unrecoverable_calls_total;
    UNRECOVERABLE_MEETINGS = (
        "b2bua_unrecoverable_meetings_total",
        "copies of the other owner not taken at a meeting because they do not rebuild the caller's INVITE; the live copy keeps serving (ADR-0052 §11; ALARM: expected 0)",
    ) => unrecoverable_meetings, bump_unrecoverable_meeting, unrecoverable_meetings_total;
    // replication (peer-to-peer HA; separate namespace `b2bua_repl_*`). These
    // localise an HA failure to a layer: `flush_propagated` rising on the PRIMARY
    // proves it is attempting to replicate (the proxy cookie stamped
    // `topology.bak`); the per-stream `applied` breakdown (below) proves the
    // replica actually arrived; `takeover_resolved`/`hydrated` prove a failed-over
    // in-dialog request found + loaded the replica on the backup. The TRUE resident
    // backup count is the sampled `repl_meta_backup` gauge (not a counter-derived
    // estimate).
    REPL_FLUSH_PROPAGATED = (
        "b2bua_repl_flush_propagated_total",
        "primary flushes that propagated to a backup peer (topology.bak set)",
    ) => repl_flush_propagated, bump_repl_flush_propagated, repl_flush_propagated_total;
    // A body is refused on either side of the codec's nesting bound
    // (`call::codec::MAX_DEPTH`): the call it carries has no replica.
    REPL_FLUSH_UNENCODABLE = (
        "b2bua_repl_flush_unencodable_total",
        "flushes skipped because the call body did not encode or nests past the codec's bound: the call has no replica (ALARM: expected 0)",
    ) => repl_flush_unencodable, bump_repl_flush_unencodable, repl_flush_unencodable_total;
    REPL_BODY_UNDECODABLE = (
        "b2bua_repl_body_undecodable_total",
        "replicated call bodies refused at decode: malformed or nested past the codec's bound (ALARM: expected 0)",
    ) => repl_body_undecodable, bump_repl_body_undecodable, repl_body_undecodable_total;
    REPL_TAKEOVER_RESOLVED = (
        "b2bua_repl_takeover_resolved_total",
        "in-dialog requests whose callRef was recovered from the replica index (acting-backup)",
    ) => repl_takeover_resolved, bump_repl_takeover_resolved, repl_takeover_resolved_total;
    REPL_TAKEOVER_HYDRATED = (
        "b2bua_repl_takeover_hydrated_total",
        "calls hydrated from a backup replica to serve a failed-over request",
    ) => repl_takeover_hydrated, bump_repl_takeover_hydrated, repl_takeover_hydrated_total;
    // Reverse copies a live primary's copy contains; the meeting is `router::reclaim`.
    REPL_REVERSE_FLUSH_REFUSED = (
        "b2bua_repl_reverse_flush_refused_total",
        "a backup's reverse flush for a call this primary serves live that the live copy contains (ADR-0055 §7): the primary kept its own copy",
    ) => repl_reverse_flush_refused, bump_repl_reverse_flush_refused, repl_reverse_flush_refused_total;
    REPL_MET_AHEAD = (
        "b2bua_repl_met_ahead_total",
        "a call this node took back met its backup's later write ahead of a turn of it (ADR-0045 item 12)",
    ) => repl_met_ahead, bump_repl_met_ahead, repl_met_ahead_total;
    // Copies of one call that met diverged; the meeting is `router::reclaim`.
    REPL_COPIES_DIVERGED = (
        "b2bua_repl_copies_diverged_total",
        "a copy of a call this node serves live met the other owner's copy and neither contained the other (ADR-0055 §7): the call was ended cleanly",
    ) => repl_copies_diverged, bump_repl_copies_diverged, repl_copies_diverged_total;
    // Refusals of a `Terminated` replica; the rule is `router::materialise`.
    REPL_TAKEOVER_REFUSED_TERMINATED = (
        "b2bua_repl_takeover_refused_terminated_total",
        "backup-replica lookups refused because the body is Terminated (a released takeover copy): the message falls to the orphan 481/drop instead of re-serving a call that already ended",
    ) => repl_takeover_refused_terminated, bump_repl_takeover_refused_terminated, repl_takeover_refused_terminated_total;
    // Fail-back (ADR-0011 X11 / ADR-0014): `reclaimed` = calls a rebooted primary
    // re-materialised into its live map (active reclaim); `self_release` = acting-
    // backup takeover copies the backup *self-released* once the transaction(s) it
    // served reached a terminal state (ADR-0014). After a kill_worker+reclaim,
    // `self_release` ≈ takeover copies shed and the active/sipp gap reaps to ~0.
    REPL_RECLAIMED = (
        "b2bua_repl_reclaimed_total",
        "calls a rebooted primary re-materialised into its live map + re-armed (active reclaim, ADR-0011 X11)",
    ) => repl_reclaimed, bump_repl_reclaimed, repl_reclaimed_total;
    REPL_SELF_RELEASE = (
        "b2bua_repl_self_release_total",
        "acting-backup takeover copies self-released once their served transaction(s) reached a terminal state (ADR-0014, replaces the Deactivate handback)",
    ) => repl_self_release, bump_repl_self_release, repl_self_release_total;
    REPL_STAND_DOWN = (
        "b2bua_repl_stand_down_total",
        "acting-backup takeover copies stood down on a write of their primary that covers every write the copy made, or on its delete (ADR-0047 D7)",
    ) => repl_stand_down, bump_repl_stand_down, repl_stand_down_total;
    REPL_TERMINAL_LOST = (
        "b2bua_repl_terminal_lost_total",
        "backup-held deferred terminals whose primary, a member that reads ready here or that no dead verdict here holds, never reclaimed them past the replica TTL: limiter released + memory freed by the periodic reap, but NO CDR — the accepted lost-CDR double-failure (ADR-0020 X3) — or a replica the reap could not decode, judge or write the CDR of, or a reclaimed call that could not be parked and whose body did not read or CDR did not write. Stays ~0 in a healthy cluster",
    ) => repl_terminal_lost, bump_repl_terminal_lost, repl_terminal_lost_total;
    REPL_BOOTSTRAP_SEEDED = (
        "b2bua_repl_bootstrap_seeded_total",
        "rebooted-primary bootstrap passes that reached the first catch-up Noop (peer streamed the full bak:{me} keyset)",
    ) => repl_bootstrap_seeded, bump_repl_bootstrap_seeded, repl_bootstrap_seeded_total;
    REPL_BOOTSTRAP_STALLED = (
        "b2bua_repl_bootstrap_stalled_total",
        "cold flows, either flow, whose bootstrap hard deadline ran out before their first catch-up Noop, while connecting, backing off or streaming (ADR-0011 X5): the bootstrap completes best-effort, a stream open then keeps streaming, and a peer never reached stops holding readiness. On a flow that reached its peer a warning line names the bodies applied; bodies past them may be missing, and no caught-up read is made until a catch-up Noop (b2bua_repl_bootstrap_dropped_total)",
    ) => repl_bootstrap_stalled, bump_repl_bootstrap_stalled, repl_bootstrap_stalled_total;
    CONFIG_GENERATION_MISSING = (
        "b2bua_config_generation_missing_total",
        "calls this node ended because it does not hold the config generation they pinned at their creation (ADR-0076 section 6): an established call BYEd on both legs under the termination cause supervisor, a call in setup refused or CANCELled under the cause admission, each with a CDR event of reason generation-missing. This counter alone tells these endings from the other endings of either cause. A backstop: every node holds each generation a live call may pin, so any increment is a generation installed late or retired early",
    ) => config_generation_missing, bump_config_generation_missing, config_generation_missing_total;
}
