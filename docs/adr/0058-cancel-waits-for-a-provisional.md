# The CANCEL waits for a provisional, without bound

**Status:** accepted (2026-10-11). Supersedes ADR-0028.

**Owner:** `crates/sip-txn/src/layer/client.rs` (the CANCEL gate, the
provisional flush, the Timer-E ladder), `crates/sip-txn/src/layer/seed.rs`
(the seeded client INVITE's state), `crates/rfc-rules/src/rules/cancel.rs`
(`cancel-after-1xx`).

## Context

RFC 3261 §9.1: *"If no provisional response has been received, the CANCEL
request MUST NOT be sent; rather, the client MUST wait for the arrival of a
provisional response before sending the request."* A UAS that has not answered
may not have built the INVITE server transaction: an early CANCEL draws a 481
while Timer-A retransmits keep ringing a call nobody can cancel.

The rules emit `cancel_to_leg` / `cancel_pending_reinvite` whenever the call
decides to abandon a leg (caller CANCEL, no-answer, service watchdogs); only
the transaction layer knows the branch's response history. The wait has no
bound: a grace window after which the CANCEL goes regardless sends the CANCEL
§9.1 forbids.

The front proxy is stateless (§16.11, ADR-0022 X4) and relays a callee's
`100 Trying` to the worker like any response, so a worker's b-leg branch sees
the callee's first provisional on every path, through the proxy or direct.

## Decision

### X1 — The client transaction holds a CANCEL until the first provisional

`sip-txn`'s `send_request` is the seam. A CANCEL whose branch matches a client
INVITE transaction:

- **in `Trying` (no response)** is held on the transaction and flushed on its
  first provisional (a 100 included), however late — on a live transaction,
  an orphaned one (ADR-0034) and one that gave up alike. A branch that never
  draws a provisional never sees it: the INVITE ends at Timer B, is held 64·T1
  past its `Timeout`, and the held CANCEL dies with it.
- **in `Proceeding`** goes on the wire at once.
- **in `Completed` or `Accepted`, or matching no transaction** is
  suppressed: the final already resolved the request (§9.2).

A newer CANCEL replaces a held one. Counters: `cancels_held`,
`held_cancels_flushed`, `held_cancels_dropped` (never on the wire: a final came
first, or the transaction ended with no provisional); held == flushed +
dropped.

A client INVITE rebuilt from a replicated record (ADR-0014) opens `Proceeding`
only when the record holds a provisional for it — a dialog on the initial
INVITE's leg — and `Trying` otherwise, so the survivor's CANCEL obeys the same
wait. A CANCEL the record says was sent with no provisional on record is still
held when the node that sent it dies: the record keeps the headers it stated
(`OutboundInvite::cancel_headers`), and the seed carries it rebuilt, held on
the `Trying` transaction until the callee's first provisional reaches the
survivor. A `Trying` seed re-sends its INVITE at the seed, as a client in
`Trying` retransmits (§17.1.1.2): the callee's
server transaction answers that retransmission with its latest provisional
(§17.2.1), which the survivor takes — a reliable one PRACKed — and which
releases a CANCEL held on it (carried by the seed or sent later by the
survivor). A callee that answers nothing ends at what ADR-0044 §4 leaves of
the first-response deadline and of Timer B; an INVITE whose hop was reported
dead is re-sent once and ends at what is left of its Timer B (ADR-0044). Past it the seed sends nothing and holds the CANCEL for the 64·T1 of
the give-up. A primary that takes back its own ended call seeds the same way.

### X2 — The caller is answered without waiting for the callee

A caller's CANCEL of its own INVITE is answered by the server transaction (200
to the CANCEL, 487 to the INVITE) once the call's turn that takes the CANCEL
releases both, 200 ms after it arrived at the latest (ADR-0055 §3); the b-leg
CANCEL the call emits then follows X1.

### X3 — `cancel-after-1xx` gates

The rule is a hard gate on every lane but a `{Proxy}`-only one (a transparent
relay forwards its upstream's CANCEL at the upstream's timing). Only a 1xx the
emitter took on the branch before the CANCEL discharges it; elapsed time does
not.

### X4 — An on-wire CANCEL retransmits on a Timer-E ladder

A CANCEL is a non-INVITE request (§9.1) and owes §17.1.2.2 retransmission over
UDP. It reuses its INVITE's branch and builds no client transaction of its own
(a map entry would displace the INVITE's), so the ladder rides the INVITE
client transaction as a sub-state of the parked datagram: every send that
leaves a live transaction behind it arms a `CancelRetransmit` timer paced T1 →
doubling → capped at T2. The ladder stops on the first response whose CSeq
method is CANCEL, on the INVITE taking a final, on transaction death, and at its
own 64·T1 ceiling, which gives up on the CANCEL only. A superseding CANCEL
replaces the parked datagram. Counter: `cancel_retransmits`.

## Consequences

- A callee that has sent nothing is not CANCELed: its INVITE resolves on the
  callee's own final or the worker's Timer B, and the call that abandoned it
  rides its terminating backstop until that leg resolves
  (`silent_callee_abandoned_via_lb__reject__delayed_crossing_200_still_reaped`).
  A 2xx it sends after the call was released is ACKed and the dialog it
  created BYEd by the orphaned transaction (ADR-0034).
- A callee that has sent a 100 alone is CANCELed on the wire when the call
  abandons it, behind the front proxy as on a direct path
  (`trying_only_callee_abandoned_via_lb__reject__is_cancelled`).
- After a takeover the callee's 100 releases a CANCEL held at the kill: it
  carries no Record-Route, but the proxy's Via on the INVITE carries the cookie
  naming the dead node and its backup (ADR-0031 D4), so the front proxy fails
  it over to the survivor, whose rebuilt transaction takes it as a provisional
  (`a_cancel_held_at_the_kill_is_sent_by_the_survivor_on_the_callees_100`;
  `unrung_callee_after_a_loss.rs`, the callee who never rings). A 100 matching no
  transaction materialises the call only while its copy holds that INVITE's
  CANCEL, a re-INVITE's or a dialling INVITE's past Timer B
  (`dead_hop_answers_after_a_loss.rs`); any other is dropped.
- A relayed re-INVITE whose sender was answered before the loss is rebuilt with
  its CANCEL held until the target's next provisional, and his late final is
  ACKed, never relayed. From 64·T1 past its first copy it is sent no more, and
  held until 64·T1 past its bound: the record does not tell a target who rang,
  under no Timer B, from a silent one. So a silent one's 2xx is ACKed there,
  where with no loss it draws nothing for 64·T1 past Timer B. This stack's own,
  ended at Timer B, is held 64·T1 past it and its 2xx is owed nothing
  (`settled_reinvite_after_a_loss.rs`).

## Pinned by

`sip-txn/tests/it/cancel_hold.rs`, `sip-txn/tests/it/cancel_retransmit.rs`
(X4), `sip-txn/tests/it/seed.rs`
(`a_cancel_on_a_seed_with_no_provisional_waits_for_one`),
`b2bua-harness/tests/it/cancel_before_provisional.rs`,
`failover-harness/tests/it/abandoned_callee_via_lb.rs`,
`failover-harness/tests/it/inflight_resend.rs`,
`failover-harness/tests/it/held_cancel_takeover.rs`,
`failover-harness/tests/it/last_turn_of_an_ending_call.rs`,
`b2bua/src/router/materialise/seeds/tests.rs`,
`rfc-rules/src/rules/cancel/tests.rs`
(`a_pre_1xx_cancel_is_violated_however_late`).
