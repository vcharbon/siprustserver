# The rewrite point: each message class, the alternatives, the tests

Appendix to [ADR-0078](../0078-every-message-a-call-sends-passes-one-rewrite-point.md).

## What the point is handed, by message class

A caller `a` (face `Originator`) and a callee `b-1` (face `Originated`). `from` is
`Outbound::from_leg`; "not handed" means the message leaves as the stack built it.

| message | toward | provenance | from | site |
| --- | --- | --- | --- | --- |
| dialled INVITE | b-1 | Relayed | a | `decision/route_fold.rs`, `rules/actions/create_leg.rs` |
| 18x, 2xx, a refusal relayed | a | Relayed | b-1 | `relay_response.rs`, `relay_pending_response.rs` |
| a decided reject, a stack final | a | Authored | none | `respond.rs` |
| the failure restated from the callee's final | a | Relayed | the failed leg | `respond.rs` (`relay_failure_to_a_leg`) |
| ACK of a 2xx | either | Relayed | the other | `relay_request.rs`, `evidence.rs` |
| ACK the stack owes (its own 2xx's) | either | Authored | none | `ack_leg.rs` |
| re-INVITE, INFO, UPDATE, other in-dialog | either | Relayed | the other | `relay_request.rs` |
| the answers to them | either | Relayed | the other | `relay_response.rs` |
| keepalive OPTIONS | either | Probe | none | `originate.rs` (the in-dialog request) |
| BYE carrying a peer's BYE | the other | Authored | the BYE's leg | `bye.rs` via `relayed_teardown.rs` |
| BYE queued behind the INVITE transaction | the other | Authored | the BYE's leg | `bye.rs` (`send_queued_bye`) |
| BYE on the stack's own account (timeout, decision) | either | Authored | none | `bye.rs` |
| 200 to a BYE | the BYE's leg | Authored | none | `respond.rs` |
| CANCEL carrying the caller's | b-1 | Authored | a | `teardown.rs` (`send_cancel`) |
| CANCEL to the callee whose early BYE ends the call | b-1 | Authored | none | `teardown.rs` (`send_cancel`) |
| CANCEL of a pending re-INVITE | the other | Authored | the originator | `reinvite_cancel.rs` |
| the dialog gate's 481, a stray CANCEL's 481, a store fault's 500 | the request's leg | Authored | none | `router/dialog_gate.rs`, `stray_cancel.rs`, `store_fault_gate.rs` |
| the 200 and 500 of a call whose generation is not held, a tripped turn's 500 | the request's leg | Authored | none | `router/generation_missing.rs`, `tripped.rs` |
| the answer owed to a request its queue discarded, the call resident | the request's leg | Authored | none | `router/owed.rs` (`OwedAnswer::on`) |
| the 482 to a merged copy, the 500 to a new INVITE on the identity, a store fault's 500 to either, the call resident | a | Authored | none | `router/initial_turn.rs` (`rewrite_resident_answer`) |
| a router answer with no record: a refused, unroutable or unborn initial INVITE (the admission ladder, a store fault with no call resident, a caller INVITE the stack cannot rebuild), a discharged identity's 503, an out-of-dialog OPTIONS, an unheld call's answer, a released call's late PRACK, an owed answer to a call not resident | | | | not handed: no call to read (`admit.rs`, `initial_turn.rs`, `discharged.rs`, `ingress.rs`, `unroutable.rs`, `unheld.rs`, `late_prack.rs`, `owed.rs`) |
| 100 Trying | a | | | not handed |
| a retained repeat (2xx, ACK, ladder) | | | | not handed: the rebound image leaves |
| a CANCEL's 200, the 487 ending a cancelled INVITE | | | | not handed: the transaction layer's |
| the ACK and the BYE of a late 2xx once the call is released | b-1 | | | not handed: the transaction layer's (ADR-0034). With a point set, the BYE built from a record's seed states the CANCEL's `Reason` and no stated header (`rules/crossed_cancel.rs`) |
| the ACK of a non-2xx, the transaction layer's or a turn's | | | | not handed: the copies of one final draw one ACK (`OutboundTxnMode::HopAck`) |
| to a media leg, to no leg | | | | not handed |

The failure restated to the caller from the callee's final names the leg whose failure the
decision answered (`authored_final.rs`, `failed_leg_answered`). A message toward the leg whose
event it answers names no source leg: a CANCEL to a callee whose own BYE ends the call carries
nothing of hers back to her.

## Every CANCEL a takeover can hold, and what it is sent again from

A node serving a call from its record seeds the INVITE's client transaction with the CANCEL the
record says was sent, released by the callee's next provisional (RFC 3261 §9.1). Each image is
the CANCEL as it left, the point's edits on it (§5 of the ADR).

| CANCEL | held as | sent again from | test |
| --- | --- | --- | --- |
| the caller's CANCEL of the dialled INVITE, relayed | `OutboundInvite::cancel_sent` | `OutboundInvite::cancel_image` | `cancel_repeated_by_the_survivor.rs`: rewritten, stated |
| the stack's own CANCEL of the dialled INVITE (a ring deadline, a callee's early BYE, a teardown) | the same | the same | `cancel_repeated_by_the_survivor.rs`: the stack's own |
| the caller's CANCEL of a relayed re-INVITE, relayed (ADR-0065) | `RequestRecord::cancel_relayed` | `RequestRecord::cancel_image` | `cancel_repeated_by_the_survivor.rs`: a re-INVITE's, rewritten, stated |
| the stack's own CANCEL of a pending re-INVITE it ends (`reject_pending_reinvite`) | the relay `cancelled` | not seeded: the round is closed, so neither the re-INVITE nor its CANCEL is | none |
| a CANCEL held with no image (its build refused, `relay::unbuilt`; a leg with no handle seeds nothing) | sent, no image | rebuilt from the INVITE | `seeds/tests.rs`: `a_cancelled_b_leg_seeds_its_held_cancel_as_it_left` |
| a CANCEL whose image does not read, or reads as another request | sent, an image | rebuilt from the INVITE, counted (`b2bua_held_cancels_rebuilt_total`); the INVITE's seed stands | `seeds/tests.rs`: `an_unreadable_held_cancel_is_rebuilt`, `a_held_cancel_image_of_another_request_is_rebuilt`; `materialise/tests.rs`: `a_takeover_counts_the_held_cancel_it_rebuilds` |

## What is refused before the copy is built

The edit set is first folded: the last edit of each header stands, and an edit stating the
header's current lines, in order, is dropped, a removal of a header the message does not carry
among them, so a set of removals and restatements alone always applies. A change of order is a
change (RFC 3261 §7.3.1). What stands is then refused, before any copy is built, where its
lines are more than the copy's head may hold, or its own bytes more than the copy may hold
toward an IP literal; where a name is no token (`write_check::header_name`) or not
`Restatement::Free`, or is `Reason` where `Restating::reason_taken` is false; where a line
fails `write_check::header_lines`, or passes the line bound and is none of the header's current
lines, each paired once. These are cheap refusals: a set they let through is judged on the copy.

## A carried line

A line of the copy is carried where it pairs with a line of the message as built of the same
header, by its key (a compact form, an odd casing and the long name alike), with the same value,
each line of the message paired once. The copy writes a known header under its long name, so a
line a peer wrote `SUBJECT:` leaves as `Subject:` and is still the line it carries. Every line
of the copy past the line bound is carried, whether an edit names its header or not.

## A message built past a bound

The stack can build a message past the bounds a receiving parser reads under: a relayed final
carrying the caller's Via lines and the callee's own may hold more head lines than
`max_header_lines`, or a line a peer sent at the bound that the stack lengthens (a tag on its
`To`). It leaves so with no point, which is the stack's behaviour and not the point's to change.
The point lets the copy carry such a line and hold as many head lines as the message as built,
so an edit set that removes a header from it, or puts a line within the bound in place of
another, is applied; one that adds a head line, or a line past the line bound it does not carry,
is discarded. Toward an IP literal the copy may hold as many bytes as the message as built
written under its long names: the copy writes a compact name (`s`, `k`) in its long form, so a
removal from a message the stack built past the largest UDP payload under compact names still
applies though it saves fewer bytes than the long names add.

## The point's own judgement

A point that must never be discarded (one that would rather send a message with fewer edits than
leave it as built) asks `commits(outbound, edits)` before it answers. `commits` runs the landing
pass's own checks on a copy built from `Outbound::built` toward `Outbound::destination`, under
`Outbound::config` and `Outbound::restating`, and drops the copy; the landing pass then runs the
same function on what the point answers. A point that restates the checks instead holds a second
implementation, which refuses more than the engine or less after each change of the checks. The
cost is one more copy of a message the point edits. The property test holds `commits` to the
landing pass's verdict on every drawn case.

## Rejected alternatives

- **Measuring each edit by the name it states.** A compact name (`s`) is written in its long
  form (`Subject`): the line the next hop reads is longer than the edit's. The copy is what is
  measured.
- **A measure of the applier's own.** Each one drifted from the parser's (Unicode white space
  trimmed where the parser trims SP and HTAB only); the parser's measure is the one measure.
- **Holding every copy to the bounds alone.** A message the stack built past a bound could
  then take no edit, not even one that makes it smaller.
- **A new line as long as the message's longest.** One long line of a peer's would license a
  new line of any header past the bound, one the next hop refuses.
- **A carried line matched by the name written.** The copy writes a known header under its
  long name: a long line a compact or odd-cased name wrote would no longer match itself, and
  every edit of such a message would be discarded.
- **A trait object on the dependencies.** It would carry state and effects into the landing
  pass, which is pure (ADR-0052); a function pointer on the configuration reads only its input
  and rides the pin.
- **Its own copy of the limits.** A second list of the headers the stack binds and of the size
  bounds would drift from the stack's; the applier runs the stack's checks on a copy instead.
- **Applying what passes, dropping what does not.** A partial edit set may break what the
  embedder means by it (a pair of headers, one of them refused); all or nothing keeps the
  message either as the embedder states it or as the stack built it.
- **Refusing the message, or ending the call, on a refused edit.** A rewrite is an
  embellishment of a message the stack already holds correct; the call goes on.
- **A model defect on a discard.** The model invariant check names engine faults; a discard is
  the embedder's, counted by its sink.
- **The source leg derived in the pass.** The pass would infer it from provenance and the leg
  set, and guess wrong for a BYE carrying a hang-up or a CANCEL carrying a cancellation.

## Tests

- `crates/b2bua-core/src/rewrite/tests.rs`: a header no built message takes (`Via`,
  `Call-ID`, `Supported`) discards every edit; `Reason` on a final that keeps its own cause; a
  removal; a line the wire cannot carry whole, a single-valued header twice; a retained 2xx
  rebound, a request record rebound; a new request's head lines left, and one past; a final past
  the largest UDP payload toward an IP literal; no point; the messages not handed, a media leg
  among them. `rewrite/bound_tests.rs`: edits and lines past what a head holds, on a response
  and an in-dialog request; a line past the parser limits; a line measured by the compact
  name's long form, on a response and on a new request at first ingress; removals of absent
  headers, however many, and a removal naming no token, changing nothing; a removal-only set
  naming an absent `Reason` applied; a final built past the head taking a removal and a
  restatement, refusing an added line; a final built with a long line carrying it and taking
  no new line past the bound; a final built past the datagram taking no edit that makes it
  larger, and under compact names taking a removal; a header set twice counted by its last set; an edit stating a header's current
  lines; a point that panics. `rewrite/apply/tests.rs`: an edit set past the datagram refused
  before a copy is built. `rewrite/carried_tests.rs`: a long line written under a compact or
  odd-cased name carried; a restatement of a long line beside a removal no edit; a header of
  several lines carrying its long line through an edit that changes, adds or moves another; a
  long line carried once. `rewrite/property_tests.rs`: for drawn messages and edit sets, the
  stack's parser the oracle, every changed message reads under the node's limits or fails them
  by no more than the message as built, each of its lines past the line bound is carried, and
  toward an IP literal it holds no more bytes than the bound or the message as built; every
  discarded one leaves as built, and no set of removals and restatements alone is discarded.
- `crates/sip-message/src/parser/line_length.rs`: a line's measure, and the parser reading a
  line at it and refusing it one byte under. `write_check.rs`: the writer's check passes a line
  exactly where the parser reads it.
- `crates/b2bua-harness/tests/it/rewrite_point/compact_forms.rs`: a relayed INFO naming
  extension headers by their compact forms crosses under the long names, and a point removing
  the long names removes the lines.
- `crates/b2bua-core/tests/it/rewrite_past_the_head.rs`: a relayed 200 of 140 lines loses
  the header the point removes.
- `crates/b2bua-core/tests/it/rules/teardown_source_leg.rs`: the source leg of a queued BYE, of
  a restated failure and of the evidence ACK.
- `crates/b2bua-harness/tests/it/rewrite_point/`: on full calls each way, the RFC audit on
  (`classes.rs`), the dialled INVITE, relayed 18x, 2xx and 486, a 2xx and an ACK repeated, the
  relayed ACKs, re-INVITEs and INFOs and their answers, the probes, the BYE carrying a
  hang-up and its 200, a decided reject, the CANCEL of a call and of a re-INVITE, a PRACK the
  stack owes, a re-dialled attempt's INVITE, a CANCEL to a callee that hung up early, and the
  transaction layer's answers unmarked. Not reached there: a straggler ACK, a BYE on the
  stack's own account, a synthesized 503, a session refresh, a NOTIFY and the unheld ACK and
  BYE of a 2xx; each passes the same pass over its effect.
- `crates/b2bua-core/src/rule_chain/unheld_final_landing_tests.rs`: the three ACKs of a non-2xx
  a turn builds leave as built, the unheld ACK and BYE of a 2xx edited.
  The router's own answers (`side_paths.rs`, `router_answers.rs`: a generation not held, a
  tripped cap, a capped BYE, an INVITE on a resident call's identity, a store fault on a copy,
  an answer held to the datagram toward where its server transaction sends it, not toward the
  top Via's sent-by). A no-op point leaving the wire byte for byte, the pinned
  configuration across a generation switch, on a turn and on a router answer, the notes and a
  discard reaching the sink, a panicking point (`seam.rs`); a turn fenced off after its write
  noting nothing (`fenced.rs`).
- `crates/failover-harness/tests/it/stated_bye_repeated_by_the_survivor.rs`: a BYE the point
  wrote on, held unanswered as the primary dies, is sent again by the survivor carrying the
  line, from the request record's rebound image. `cancel_repeated_by_the_survivor.rs`: the
  same for the CANCELs of the table above. `rewrite_notes_of_a_deferred_end.rs`: a takeover
  copy's end deferred to its live primary reports the notes of what it sends.
