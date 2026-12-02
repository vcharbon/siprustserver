# Every message a call sends passes one rewrite point as it leaves

**Status:** accepted

**Owner:** the types in `crates/b2bua-sdk/src/rewrite.rs`; the configuration's field in
`crates/b2bua-sdk/src/config.rs` (`B2buaConfig::outbound_rewrite`); the pass and its applier in
`crates/b2bua-core/src/rewrite.rs` and `rewrite/apply.rs`; the source leg on
`OutboundSipEffect::from_leg` in `crates/b2bua-core/src/effects.rs`; the router's own answers in
`crates/b2bua/src/router/mod.rs` (`RouterCtx::rewrite_answer`); the sink in
`crates/b2bua/src/node/deps.rs` (`B2buaDeps::rewrite_notes`).

Amends ADR-0052 §6 (the landing pass runs the rewrite point after the stated headers),
ADR-0017 X2 (an embedder edits after both owners, within the decision layer's columns) and
ADR-0051 §5 (a third backstop, §7 here). The
[appendix](appendix/0075-every-message-a-call-sends-passes-one-rewrite-point.md) holds each
message class and what the point is handed for it, the rejected alternatives and the tests.

## Context

An embedder composing the B2BUA into a product edits headers on the messages its calls send:
by the leg a message goes to, by its kind, by what the peer's message it carries forward held.
The decision layer states headers once per call at the route (ADR-0017, the stated headers);
it is not asked again per message, and it does not see the message as built. An embedder's
edits need the message as it leaves, every message of the call, the same on every node.

## Decision

### 1. The point

`B2buaConfig::outbound_rewrite: Option<OutboundRewrite>`, `None` by default, where
`OutboundRewrite = fn(&Outbound<'_>) -> Rewrite`. A function pointer, not a trait object: it
reads nothing but its input, holds no state and costs a branch when `None`. It is a node value:
every generation (ADR-0073) carries the node's. Where the node has a point, the landing pass runs
under the configuration the call pinned, so `Outbound::config` is the pinned one; where it has
none, under the node's, since the pass reads no other generation value.

`Outbound` hands the point the call's record as the turn leaves it, the pinned configuration,
the leg the message goes to and its face, the message's kind (`SentMessage`), its provenance,
the leg whose message it carries forward (`from_leg`), the start line, the head lines and what
the message takes (`Restating`: a `Reason` edit, the head lines left under a first-ingress
bound). `Rewrite` answers header edits (`Edit`: a name and its lines, none to remove it) and
notes, `&'static str` counted by the embedder.

### 2. Where it runs, and what it skips

The landing pass runs it on each outbound effect after `stamp_outbound`, so it sees the stated
headers and can edit over them. Every answer the router gives outside a turn with the call's
record in hand runs it through `rewrite_answer`, `Authored`, no source leg, under the pinned
configuration (the node's where it does not hold that generation), toward where its
server transaction sends it: the dialog gate's `481`, a stray CANCEL's `481`,
a store fault's `500`, the `200` and `500` of a call whose generation the node no longer holds,
a tripped turn's `500`, the answer owed to a request its queue discarded, and the `482` and
`500` to an INVITE on its identity, the call resident. An answer with no record to read is not
handed (the appendix lists both). Nor is a retained
datagram's repeat (its bytes left once already), a message to no leg, to a leg the record does
not hold or to a media leg, a `100 Trying`, or what the transaction layer builds on its own (a
CANCEL's `200`, the `487` ending a cancelled INVITE, the ACK of a non-2xx final).

### 3. All or nothing, the stack the one judge

The edits are applied to a copy of the message and judged there by the checks every message the
stack writes is held to, no second copy of them. The copy is held to the parser's bounds, its
head lines (`max_header_lines`) and its longest line as the parser measures one (`name: value`,
`max_header_length`), a new request's to the first-ingress bound too (`head_bound`,
`header_length`), or to what the message as built measures where that is more: an edit set that
leaves a message no worse is applied though the stack built it past a bound. Before any edit is
applied, cheap refusals that never accept alone: no more edits, or lines, than the copy may
hold; each name a token (`write_check::header_name`, a removal's too) and `Restatement::Free`,
`Reason` only where `Restating::reason_taken`; each line through `write_check::header_lines`
and no longer, as the edit names it, than a line may be; the edits' own bytes within
`max_udp_payload` toward an IP literal where the message as built was. An edit stating a
header's current lines is no edit. The copy is built in one pass over the head, held whole at
`freeze`, then measured as written, every line by its written name, and held within
`max_udp_payload` where the message as built was. One refusal discards the copy: the message
leaves as built and `DISCARDED` is noted on its face. A rewrite never refuses a message and
never ends a call.

### 4. The source leg

`OutboundSipEffect::from_leg` names the leg whose message this one carries forward: a relayed
request or response, a relayed ACK, the BYE or CANCEL that carries a peer's hang-up or
cancellation to the other leg. It is set at each such site and `None` on the stack's own
account. A BYE queued behind a leg's INVITE transaction keeps it; the failure restated to the
caller names the failed leg; a message to the leg whose event it answers names none. Deriving it
from the effect afterwards was rejected: a site knows it, the pass would guess.

### 5. Rebinding

Every image the call retains of a message the point changed is rebound to the message as it
left (`call::helpers::restate_retained`): a ladder's repeat, the launched INVITE's handle, a
dialog's request records, and the CANCEL of a dialled INVITE (`OutboundInvite::cancel_image`)
or of a relayed re-INVITE (`RequestRecord::cancel_image`), each image seeding the client
transaction a takeover rebuilds. A retransmission is the request as it left (RFC 3261 §9.1,
§17.1.1.2, §17.1.2.2) on every node. The appendix lists every CANCEL a takeover can hold and the
image it is sent again from.

### 6. Notes

Each note, the point's own and the engine's, becomes `Noted { face, note }` on the turn's
buffered effects (`BufferedObservabilityEffect::RewriteNoted`), handed to the embedder's sink,
`B2buaDeps::rewrite_notes`, as the turn queues its messages behind its write: a turn fenced off
before then sends nothing and notes nothing. A router answer's notes are handed as it is built
to leave.
No sink drops them. The engine logs none per call.

### 7. A point that panics

A panic in the point is a discard: the message leaves as built, `PANICKED` is noted on its face,
and the call goes on. The catch (`catch_unwind`) wraps the call of the point alone, in
`b2bua-core/src/rewrite.rs` (`answered`): the point is the only code in the pass the stack does
not own, and a function of its borrowed input, so its unwinding leaves no partial state, the
condition of ADR-0051 §5's backstops. A catch around the turn would lose the turn. The point
is held to no-panic as production code is; the process's panic hook still reports one, at most
once per site per interval.

## Consequences

- The pure core stays pure: the point is a function of its input; the pass is in the landing
  pass, before the model invariant check, persistence and effects.
- A no-op point leaves the wire byte for byte as `None` does (the harness proves it).
- A discarded edit, and a panic, is a note, not a model defect: the embedder counts its own.
- The applier's work is bounded by the head and the edit set, each read once.
- A message the stack built past a parser bound still leaves, as it does with no point: the
  point does not make that worse, and does not cure it.
- A router answer takes the point but not the call's stated headers.
- The embedder owns what it edits; the decision layer's statements and the core's headers keep
  the owners of ADR-0017 X2, since every edit outside `Restatement::Free` is discarded.
