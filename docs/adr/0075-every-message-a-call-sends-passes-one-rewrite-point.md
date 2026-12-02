# Every message a call sends passes one rewrite point as it leaves

**Status:** accepted

**Owner:** the types in `crates/b2bua-sdk/src/rewrite.rs`; the configuration's field in
`crates/b2bua-sdk/src/config.rs` (`B2buaConfig::outbound_rewrite`); the pass and its applier in
`crates/b2bua-core/src/rewrite.rs` and `rewrite/apply.rs`; the source leg on
`OutboundSipEffect::from_leg` in `crates/b2bua-core/src/effects.rs`; the router's own answers in
`crates/b2bua/src/router/mod.rs` (`RouterCtx::rewrite_answer`); the sink in
`crates/b2bua/src/node/deps.rs` (`B2buaDeps::rewrite_notes`).

Amends ADR-0052 §6 (the landing pass runs the rewrite point after the stated headers) and
ADR-0017 X2 (an embedder edits after both owners, within the decision layer's columns). The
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
every generation (ADR-0073) carries the node's, and the pass reads it from the configuration the
call pinned, so `Outbound::config` is the pinned one.

`Outbound` hands the point the call's record as the turn leaves it, the pinned configuration,
the leg the message goes to and its face, the message's kind (`SentMessage`), its provenance,
the leg whose message it carries forward (`from_leg`), the start line, the head lines and what
the message takes (`Restating`: a `Reason` edit, the head lines left under a first-ingress
bound). `Rewrite` answers header edits (`Edit`: a name and its lines, none to remove it) and
notes, `&'static str` counted by the embedder.

### 2. Where it runs, and what it skips

The landing pass runs it on each outbound effect after `stamp_outbound`, so it sees the stated
headers and can edit over them. The router's own answers outside a turn (the dialog gate's
`481`, a stray CANCEL's `481`, a store fault's `500`) run it through `rewrite_answer`, with
`Authored` provenance and no source leg. It is not handed: a retained datagram's repeat (its
bytes left once already), a message to no leg, to a leg the record does not hold or to a media
leg, a `100 Trying`, and the messages the transaction layer builds on its own (a CANCEL's `200`,
the `487` ending a cancelled INVITE, the ACK of a non-2xx final).

### 3. All or nothing, the stack the one judge

The edits are applied to a copy of the message and judged there by the checks every message the
stack writes is held to, no second copy of them: each name `Restatement::Free`, `Reason` only
where `Restating::reason_taken`, each line through `write_check::header_lines` (held to the
first-ingress bound on a new request), the copy whole at `freeze`, a new request's head within
`head_bound`, the copy within `max_udp_payload` toward an IP literal wherever the message as
built was. One refusal discards the copy: the message leaves as built and `DISCARDED` is noted
on its face. A rewrite never refuses a message and never ends a call.

### 4. The source leg

`OutboundSipEffect::from_leg` names the leg whose message this one carries forward: a relayed
request or response, a relayed ACK, the BYE or CANCEL that carries a peer's hang-up or
cancellation to the other leg. It is set at each such site and `None` on the stack's own
account. Deriving it from the effect afterwards was rejected: a site knows it, the pass would
guess.

### 5. Rebinding

Every image the call retains of a message the point changed is rebound to the message as it
left (`call::helpers::restate_retained`): a ladder's repeat, the launched INVITE's handle, and a
dialog's request records, whose image seeds the client transaction a takeover rebuilds. A
retransmission is the request as it left (RFC 3261 §17.1.1.2, §17.1.2.2) on every node.

### 6. Notes

Each note, the point's own and the engine's `DISCARDED`, becomes `Noted { face, note }` on the
turn's buffered effects (`BufferedObservabilityEffect::RewriteNoted`), handed after commit to the
embedder's sink, `B2buaDeps::rewrite_notes`. No sink drops them. The engine logs none per call.

## Consequences

- The pure core stays pure: the point is a function of its input; the pass is in the landing
  pass, before the model invariant check, persistence and effects.
- A no-op point leaves the wire byte for byte as `None` does (the harness proves it).
- A discarded edit is a note, not a model defect: the embedder counts its own refusals.
- A queued BYE (sent once the leg's INVITE transaction ends) names no source leg: the queue
  keeps the request, not its cause.
- The embedder owns what it edits; the decision layer's statements and the core's headers keep
  the owners of ADR-0017 X2, since every edit outside `Restatement::Free` is discarded.
