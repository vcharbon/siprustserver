# The rewrite point: each message class, the alternatives, the tests

Appendix to [ADR-0075](../0075-every-message-a-call-sends-passes-one-rewrite-point.md).

## What the point is handed, by message class

A caller `a` (face `Originator`) and a callee `b-1` (face `Originated`). `from` is
`Outbound::from_leg`; "not handed" means the message leaves as the stack built it.

| message | toward | provenance | from | site |
| --- | --- | --- | --- | --- |
| dialled INVITE | b-1 | Relayed | a | `decision/route_fold.rs`, `rules/actions/create_leg.rs` |
| 18x, 2xx, a refusal relayed | a | Relayed | b-1 | `relay_response.rs`, `relay_pending_response.rs` |
| a decided reject, a stack final | a | Authored | none | `respond.rs` |
| the failure restated from the callee's final | a | Relayed | none | `respond.rs` (`relay_failure_to_a_leg`) |
| ACK of a 2xx | either | Relayed | the other | `relay_request.rs`, `evidence.rs` |
| ACK the stack owes (its own 2xx's) | either | Authored | none | `ack_leg.rs` |
| re-INVITE, INFO, UPDATE, other in-dialog | either | Relayed | the other | `relay_request.rs` |
| the answers to them | either | Relayed | the other | `relay_response.rs` |
| keepalive OPTIONS | either | Probe | none | `originate.rs` (the in-dialog request) |
| BYE carrying a peer's BYE | the other | Authored | the BYE's leg | `bye.rs` via `relayed_teardown.rs` |
| BYE queued behind the INVITE transaction | the other | Authored | none | `bye.rs` (`queued_bye`) |
| BYE on the stack's own account (timeout, decision) | either | Authored | none | `bye.rs` |
| 200 to a BYE | the BYE's leg | Authored | none | `respond.rs` |
| CANCEL carrying the caller's | b-1 | Authored | a | `teardown.rs` (`send_cancel`) |
| CANCEL of a pending re-INVITE | the other | Authored | the originator | `reinvite_cancel.rs` |
| the dialog gate's 481, a stray CANCEL's 481, a store fault's 500 | the request's leg | Authored | none | `router/dialog_gate.rs`, `stray_cancel.rs`, `store_fault_gate.rs` |
| 100 Trying | a | | | not handed |
| a retained repeat (2xx, ACK, ladder) | | | | not handed: the rebound image leaves |
| a CANCEL's 200, the 487 ending a cancelled INVITE, the ACK of a non-2xx | | | | not handed: the transaction layer's |
| to a media leg, to no leg | | | | not handed |

The failure restated to the caller from the callee's final names no source leg: its image is
the call's, not a leg's (`authored_final.rs`). A point that needs the leg reads the latest
attempt from `Outbound::call`.

## Rejected alternatives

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
  the largest UDP payload toward an IP literal; no point; the messages not handed.
- `crates/b2bua-harness/tests/it/rewrite_point/`: on full calls each way, the RFC audit on
  (`classes.rs`), the dialled INVITE, relayed 18x, 2xx and 486, a 2xx and an ACK repeated, the
  relayed ACKs, re-INVITEs and INFOs and their answers, the probes, the BYE carrying a
  hang-up and its 200, a decided reject, the CANCEL of a call and of a re-INVITE, a PRACK the
  stack owes, and the transaction layer's answers unmarked. Not reached there: an ACK for a
  lost non-2xx, a straggler ACK, a queued BYE, a BYE on the stack's own account, a
  restated failure, a synthesized 503, a session refresh, a NOTIFY, the evidence and unheld
  answers; each passes the same pass over its effect.
  The router's own answers (`side_paths.rs`). A no-op point leaving the wire byte for byte, the
  pinned configuration across a generation switch, the notes and a discard reaching the sink
  (`seam.rs`).
- `crates/failover-harness/tests/it/stated_bye_repeated_by_the_survivor.rs`: a BYE the point
  wrote on, held unanswered as the primary dies, is sent again by the survivor carrying the
  line, from the request record's rebound image.
