# No INVITE leaves a dialog with one in progress; a rule asking for one is a defect

**Status:** accepted

**Owner:** `crates/b2bua-core/src/rules/actions/mod.rs` (`invite_may_leave`), its callers in
`originate.rs` (`send_reinvite`, `send_request_to_leg`) and `relay_request.rs`;
`crates/call/src/helpers/dialog.rs` (`invite_in_progress`, `invite_glare`);
`crates/b2bua-sdk/src/open_offer.rs` (§4).

## Context

RFC 3261 §14.1: *"A UAC MUST NOT initiate a new INVITE transaction within a dialog while
another INVITE transaction is in progress in either direction."* Inbound, the core rule
`reinvite-glare` refuses a peer's INVITE that would be relayed onto such a dialog (§14.2). The
executor itself sent whatever INVITE an action asked for. Two state machines that each ask
for a re-INVITE on one leg in the same turn put both on the wire at once; a peer processing
one of them strands the other's offer and its 2xx un-ACKed.

Two answers were weighed: queue the second INVITE until the first transaction ends, or
refuse it.

## Decision

### §1 What is in progress

An INVITE transaction is in progress on a dialog while any of these holds
(`call::helpers::invite_in_progress`):

- an INVITE this side sent on it, own or relayed, has no 2xx taken: it awaits its final, or
  the ACK of its 2xx is not composed;
- a 2xx this side took has its ACK owed and not sent (RFC 6026 *Accepted*);
- a 2xx this side sent awaits the peer's ACK;
- the peer's INVITE on it has no final from this side: relayed and unanswered, or the
  originator's dialog-creating INVITE. A relayed INVITE is the peer's by the dialog it was
  sent on (`RequestRecord::sent_on`), whatever dialog of the call its relay is on: it stays
  the originator's once she is bridged to another leg.

A non-2xx final closes this side's INVITE (`close_rejected_invite_round`). The Timer B of
an INVITE this side originated, with no response (RFC 3261 §17.1.1.2), ends it in progress:
the record keeps it marked (`ended_at_timer_b`). A late 2xx to a re-INVITE whose round
ended with no 2xx taken, rejected or past Timer B, is owed nothing (RFC 6026 §7.2): the
client transaction absorbs it while it lives, the dialog gate drops it after, no ACK leaves,
and the peer, never ACKed, ends the dialog with a BYE at 64·T1 (§13.3.1.4). A dialling
INVITE's late 2xx confirms a dialog no call holds: it is ACKed and that dialog BYEd
(§13.2.2.4, §15).

### §2 The INVITE is refused, never queued

A re-INVITE action, an in-dialog INVITE request, or the relay of a peer's INVITE onto such a
dialog is not sent. The turn reports the defect `one-invite-in-progress-per-dialog`
(ADR-0052 §8): its detail names the rule refused, the leg, the dialog, and what holds it,
with the CSeq and the rule that sent this side's INVITE. Production logs it with the call's
dump and counts it in `b2bua_model_defects_total{invariant}`; a harness run fails on it unless
the scenario takes it. A refused relay answers its sender as glare: 491, or 500 where the
sender's own INVITE is unanswered (§14.2).

Queuing lost: an offer built for the dialog as it stood may be stale once the first
transaction ends, the queue would reorder offer/answer behind the rule's back, and it would
hide the rule's error. A rule that needs a second renegotiation waits for the first's
final and ACK, and asks then.

### §3 Every producer waits on its own

The release reroute ACKs the answer that calls for its re-INVITE earlier in the same action
list. The transfer realign holds the ACK of the target's offering 2xx until the originator
answers the a-realign (ADR-0074). The early-media promotion's resync is called for by the
callee's 200, which may overtake the caller's ACK of the promoted 200: the resync then waits
in the promotion's state (`PendingResync`) and leaves on that ACK (`promote-resync-on-a-ack`).

The a-realign of the transfer and of the release reroute, due while an INVITE between the
originator and her peer is in progress on her dialog, waits the same way in the state of its
treatment, bounded by the transfer's re-INVITE watchdog or the reroute guard. It leaves in the
turn of the message that ends that INVITE:

| in progress on her dialog | released by |
| --- | --- |
| her re-INVITE, relayed on or answered 2xx | her ACK of its final |
| this side's refusal of her re-INVITE (§5) | her ACK of it |
| her peer's re-INVITE, relayed to her | her refusal, relayed to him; or his ACK of her 2xx, relayed to her |
| the same, CANCELled as he left | her final; this side ACKs a 2xx |
| the same, answered 2xx and un-ACKed as he left | his BYE; this side ACKs her 2xx (§13.2.2.4) |

The rules are `*-a-realign-on-ack` and `*-a-realign-on-final`, and `transfer-referrer-bye` for
the last row: in the reroute a BYE of either party ends the call. Only her final to the a-realign
itself answers it (`answers_own_reinvite`): her final to a relayed INVITE never completes nor
fails the treatment. A refusal met later is a rule defect, ticketed on its own.

### §4 An unanswered offer holds its dialog for the peer's offers

An offer this stack sent on a dialog, relayed or its own, in an INVITE, an UPDATE or a PRACK,
holds that dialog until the peer answers it (RFC 3264 §4). The peer's UPDATE offer on it draws
491 (RFC 3311 §5.2) and its re-INVITE draws 491 as glare (`open_offer`, `invite_glare`); a
bodiless UPDATE is still relayed. An offer of this stack's own holds the dialog it rides for the
other party too: that party's offer, which would be relayed onto it, draws the same 491. Of the
UPDATEs and PRACKs on that dialog the guard reads this stack's own only: a relayed UPDATE
still unanswered draws its sender's next UPDATE a 500 (RFC 3311 §5.2), and holds nothing
else. A description in any other method offers nothing. The executor does not refuse this stack's own re-INVITE
toward a party whose UPDATE offer it relayed and has not answered; a rule asking for one is
owed the wait for that final, which §3's producers do not make (they wait for INVITEs only).

### §5 A refusal awaiting its ACK holds this side's own INVITE

A final of 300 or more this side sends to the peer's INVITE on a confirmed dialog leaves its
server transaction Completed until the peer's ACK confirms it (RFC 3261 §17.2.1), and until
then this side initiates no INVITE there (§14.1 rule 2). The turn that sends it notes it on
the dialog (`Dialog::refused_invite`, `call::helpers::refusal_unacknowledged`); the router sends
a final so noted through `send_refusal_awaiting_ack`, whose transaction hands that ACK up once.
The ACK of any other non-2xx final, the router's own included, ends at its transaction. The
dialog gate marks the ACK naming the noted refusal (`Resolved::acked_refusal`), and it clears
the note before any rule reads it; a turn past Timer H drops the note. Only a rule matching
with `taking_refusal_acks` sees that ACK: `relay-ack`, which absorbs it, and the rules
releasing what waits on it. A rule written for the ACK of a 2xx never sees it.

The peer's next INVITE meets no glare for it, and the executor does not refuse this side's
re-INVITE for it. A re-INVITE taking retries (ADR-0075) asked while the note stands waits
unsent as a retry that is due does: `ReinviteRetry` is armed once, at that refusal's Timer H,
and the re-INVITE leaves in the turn of the ACK, or at Timer H. The core's re-INVITE retry and
the promotion's resync wait so. The transfer's and the release reroute's
a-realign wait for that ACK in their own state (§3), and so does a service's re-INVITE.

A node lost after the ACK reached it and before its turn replicated leaves the note to Timer H
on the node taking over, which has no transaction to repeat the refusal. A re-INVITE waiting
on `ReinviteRetry` then leaves at Timer H; one waiting in a rule's state for an ACK that never
comes is ended by what bounds that rule's treatment (§3).

## Consequences

- No call is left with two INVITEs crossing on one dialog. A refused re-INVITE leaves its
  treatment where it stood: the transfer and the release reroute end by their watchdogs.
- `send_request_to_leg` with `INVITE` takes the same refusal.
