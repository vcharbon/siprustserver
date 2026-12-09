# The transfer realigns the target offerless

**Status:** accepted

**Owner:** `crates/b2bua-core/src/rules/refer_transfer/machine/` (`c_ringing.rs`, `realign.rs`).

## Context

A REFER transfer dials the target C with a held offer, then realigns C and the transferee A
by re-INVITE. A may change her session (hold, port, codec, a stream taken down) between her
INVITE and the transfer. An offer to C built from A's INVITE describes media she no longer
holds (RFC 3264 §8), and an answer of hers re-used as an offer is the flow RFC 3725 §5 says
SHOULD NOT be used.

## Decision

The realign is RFC 3725 §4.1 flow I. The c-realign re-INVITE carries no offer; C offers in
its 2xx. The a-realign re-INVITE carries that offer to A, who answers from the session she
holds now. The ACK of C's 2xx waits for that answer and carries it (RFC 3261 §13.2.2.4).
Rejected: offering C A's INVITE description, which is stale once she has changed her session.

## Consequences

- While C's ACK is held, A's realign watchdog runs at most 60·T1 (30 s), inside C's 64·T1
  give-up (§13.3.1.4): `refer_reinvite_answer_sec` above 30 s does not lengthen it.
- A rollback while C's ACK is held ACKs C with every stream rejected, then BYEs it.
- The release reroute still dials its replacement from A's INVITE body and offers A the new
  leg's answer; it does not follow this decision.
