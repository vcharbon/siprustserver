# No INVITE leaves a dialog with one in progress; a rule asking for one is a defect

**Status:** accepted

**Owner:** `crates/b2bua-core/src/rules/actions/mod.rs` (`invite_may_leave`), its callers in
`originate.rs` (`send_reinvite`, `send_request_to_leg`) and `relay_request.rs`;
`crates/call/src/helpers/dialog.rs` (`invite_in_progress`, `invite_glare`);
`crates/b2bua-sdk/src/open_offer.rs` (§4).

## Context

RFC 3261 §14.1 forbids a UAC a new INVITE in a dialog while one is in progress in either
direction. Inbound, `reinvite-glare` refuses a peer's INVITE that would be
relayed onto such a dialog (§14.2).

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
client transaction absorbs it, then the dialog gate drops it, and the peer, never ACKed, ends
the dialog with a BYE at 64·T1 (§13.3.1.4).

### §2 The INVITE is refused, never queued

A re-INVITE action, an in-dialog INVITE request, or the relay of a peer's INVITE onto such a
dialog is not sent. The turn reports the defect `one-invite-in-progress-per-dialog`
(ADR-0052 §8): its detail names the rule refused, the leg, the dialog, and what holds it,
with the CSeq and the rule that sent this side's INVITE. A refused relay answers its sender as
glare: 491, or 500 where the sender's own INVITE is unanswered (§14.2).

Queuing lost: an offer built for the dialog as it stood may be stale once the first
transaction ends, and a queue would hide the rule's error.

### §3 Every producer waits on its own

The transfer and the release reroute hold the ACK of the new peer's offering 2xx until the
originator answers the a-realign (ADR-0074). The early-media promotion's resync is called for
by the callee's 200, which may overtake the caller's ACK of the promoted 200, or her final to
an UPDATE offer of a fork's (§4): the resync then waits in the promotion's state
(`PendingResync`) and leaves on that ACK (`promote-resync-on-a-ack`) or that final
(`promote-resync-on-update-final`).

The a-realign of the transfer and of the release reroute, due while an INVITE is in progress on
the originator's dialog or an UPDATE offer unanswered there, waits the same way in the state of
its treatment, bounded by the transfer's re-INVITE watchdog or the reroute guard. It leaves in
the turn of the message that ends what holds her dialog, the last one where several do:

| holding her dialog | released by |
| --- | --- |
| her re-INVITE, relayed on or answered 2xx | her ACK of its final |
| this side's refusal of her re-INVITE (§5) | her ACK of it |
| her peer's re-INVITE, relayed to her | her refusal, relayed to him; or his ACK of her 2xx, relayed to her |
| the same, CANCELled as he left | her final; this side ACKs a 2xx |
| the same, answered 2xx and un-ACKed as he left | his BYE; this side ACKs her 2xx (§13.2.2.4) |
| her UPDATE offer, relayed to her peer | his final, relayed to her; or his BYE, which answers it 487 |
| her peer's UPDATE offer, relayed to her | her final, relayed to him, his BYE taken or not |
| the promotion's resync, sent or waiting for its retry | her 2xx, ACKed; her refusal ends the call |
| the transfer's a-realign, for the reroute's | the same |

In the reroute a BYE of either party ends the call. Another INVITE of this stack's own releases
nothing: the bound ends it. Only her final to the a-realign itself answers it
(`answers_own_reinvite`).

Of a transfer and a release reroute, the reroute gives her last peer. The replacement's 2xx ends
a transfer whose a-realign has not left (`give_way_to_replacement`): the referrer is told 487
unless he was told of the target's answer, the target is CANCELled or BYEd. One whose a-realign
is at her completes first. The reroute then releases the peer she has. A REFER meanwhile draws
491.

### §4 An unanswered offer holds its dialog for the peer's offers

An offer this stack sent on a dialog, relayed or its own, in an INVITE, an UPDATE or a PRACK,
holds that dialog until the peer answers it (RFC 3264 §4). The peer's UPDATE offer on it draws 491
(RFC 3311 §5.2) and its re-INVITE draws 491 as glare (`open_offer`, `invite_glare`); a bodiless
UPDATE is still relayed. An offer of this stack's own, sent or, the transfer's aside, waiting
(`own_reinvite_parked`), holds its dialog for the other party too, whose offer draws the same 491.
So does an UPDATE or PRACK offer relayed there for another party (`other_offer_unanswered`); an
unanswered UPDATE of the same party's draws its next UPDATE 500 (RFC 3311 §5.2), and holds nothing
else of its own. A description in any other method offers nothing.

A relayed UPDATE offer without its final holds this stack's own re-INVITE too, on the dialog it
was sent on and on the one it was relayed to (`call::helpers::relayed_update_offers`): §3's
producers wait for that final, and a service's re-INVITE owes the same wait in its own state.
The executor does not check it. No timer is added: Timer F of an UPDATE with no final ends the
call (ADR-0068), unless the treatment's bound comes first.

### §5 A refusal awaiting its ACK holds this side's own INVITE

A final of 300 or more this side sends to the peer's INVITE on a dialog a 2xx established
leaves its server transaction Completed until the peer's ACK confirms it (RFC 3261 §17.2.1),
and until then this side initiates no INVITE there (§14.1 rule 2). The turn that sends it notes
it on the dialog (`Dialog::refused_invite`, `call::helpers::refusal_unacknowledged`); the router
sends a final so noted through `send_refusal_awaiting_ack`, whose transaction hands that ACK up
once. The dialog gate marks the ACK naming the noted refusal (`Resolved::acked_refusal`), and
clears the note before any rule reads it, which makes that ACK's turn a write (ADR-0014); a turn
past Timer H drops the note. Only a rule matching with `taking_refusal_acks` sees that ACK:
`relay-ack`, which absorbs it, and the rules releasing what waits on it.

The peer's next INVITE meets no glare for it, and the executor does not refuse this side's
re-INVITE for it. A re-INVITE taking retries (ADR-0075) asked while the note stands waits
unsent as a retry that is due does: `ReinviteRetry` is armed once, at that refusal's Timer H,
and the re-INVITE leaves in the turn of the ACK, or at Timer H. The core's re-INVITE retry, the
promotion's resync and an a-realign that resync releases (§3) wait so. An a-realign due while
the note stands waits for that ACK in its treatment's state, a service's re-INVITE in its own.

A node lost with the note standing, the ACK unread or its turn not replicated, leaves it to the
node taking over, which sends the refusal again from the record and hands up the ACK it draws
(ADR-0055 §2). When no ACK comes, a re-INVITE waiting on `ReinviteRetry` leaves at Timer H; one
waiting in a rule's state is ended by what bounds that rule's treatment (§3).

## Consequences

- A refused re-INVITE leaves its treatment where it stood: the transfer and the release reroute
  end by their watchdogs.
