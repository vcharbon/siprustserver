# The transfer and the release reroute take the new peer's offer to A

**Status:** accepted

**Owner:** `crates/b2bua-core/src/rules/refer_transfer/machine/` (`c_ringing.rs`, `realign.rs`),
`crates/b2bua-core/src/rules/release_reroute.rs`.

## Context

Two treatments of an established call join its caller A to a new peer C: a REFER transfer, which
dials C with a held offer, and a release reroute, which dials C once the release event is raised.
A may change her session (hold, port, codec, a stream taken down) after her INVITE. An offer to
C built from A's INVITE describes media she no longer holds (RFC 3264 §8), and an answer of hers
re-used as an offer is the flow RFC 3725 §5 says SHOULD NOT be used.

## Decision

The realign is RFC 3725 §4.1 flow I. The INVITE that asks C carries no offer: the transfer's
c-realign re-INVITE, the reroute's dialling INVITE. C offers in its 2xx. The a-realign re-INVITE
carries that offer to A, who answers from the session she holds now. The ACK of C's 2xx waits for
that answer and carries it (RFC 3261 §13.2.2.4).

The reroute's INVITE leaves out A's session description alone: the rest of her body, or the parts
the route attaches, ride. A session description the route substitutes is no offer of A's: it is
sent, C's 2xx answers it and is ACKed at once.

Rejected: offering C A's INVITE description, stale once she has changed her session; offering C
the last description she stated, which after a hold is a held one and which the call would have to
keep and replicate.

## Consequences

- While C's ACK is held, the bound on A's answer runs at most 60·T1 (30 s), inside C's 64·T1
  give-up (§13.3.1.4): `refer_reinvite_answer_sec` and `release_reroute_guard_sec` above 30 s do
  not lengthen it. What holds the a-realign back, an INVITE in progress on A's dialog (ADR-0064)
  or her refusal for now (ADR-0075), spends the same 30 s.
- A rollback while C's ACK is held ACKs C with every stream rejected, then BYEs it.
- An offerless dialling INVITE states no `100rel`, so C's offer comes in its 2xx, never in a
  provisional whose PRACK would owe the answer (RFC 3262 §5).
- An answer given in a reliable provisional stands where the 2xx after it carries none (RFC 3262
  §5): A's to the a-realign goes in C's ACK, C's to a substitute offer goes in the a-realign. It is
  read for the INVITE it answered alone, never for a retry of it.
- A 2xx of the reroute's C that leaves no description, its offer or its answer (RFC 3261 §13.2.1),
  fails the reroute: C is ACKed and BYEd, A is not re-INVITEd.
