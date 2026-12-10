# Loss is explained in rfc-rules, beside the rules

**Status:** accepted.

**Owner:** `crates/rfc-rules/src/loss.rs` and `loss/` (the loss-fact view, the explanations),
the providers and the unless-lost rows; the full list is in the
[appendix](appendix/0071-loss-is-explained-in-rfc-rules-beside-the-rules.md#owner).

Amends ADR-0049 §4.1.

## Context

A lost copy is outside the message view by contract: no rule sees it, and many places decided
whether a loss explained a finding. The live adapter excused a missing ACK, an unacked reliable
provisional or a re-INVITE overlap on any drop between a lane and the emitter. The load
generator's finals, dialog table and cross-leg relay and the fuzz lane each kept a predicate
and disagreed: one lost number explained a CSeq gap at one site, every lost number at another.

## Decision

1. **One module.** Every explanation that reads loss is a function of `rfc_rules::loss`, one
   per question: a side's own request refused (500 behind a higher CSeq, 481 on an ended
   dialog); an owed final lost, or answered 481; a peer's message charged at its taker (a CSeq
   gap, a CSeq gone backwards, a request on an ended dialog, a re-INVITE over an accepted
   INVITE, a final's To tag, a reliable provisional after the final); an owed ACK or PRACK
   missing at the taker; a message taken behind a later one it was sent before; a relayed
   refusal; a relay's two session plans disagreeing over the other leg's lost BYE or answer.
   Whether a loss explains a finding is not observation policy. The adapter keeps its policy
   (closed views, vantages, relay skips) and the condition that hands a finding to an
   explanation: its emitter is no recorded bind, or the row is a taker's. A scenario's accepted
   endings explain no finding: they read `LossNotes`, the actor's projection of its lane's
   provider, where on load an unreliable provisional's copy delayed in the network, a hold,
   reads as lost to its sender, who rings again.
2. **The loss-fact view.** Beside the message view, a provider states, per message any copy of
   which its record shows lost or held, every copy that record shows: the message's identity
   (its ends, kind, Call-ID, CSeq, branch, tags, `RSeq`), the header marks the explanations
   read (`Allow`, `Unsupported`, `RAck`, via `sip-message`), the copy's fate (delivered,
   lost, held), its record (sender's or taker's) and its place in that record's total order.
   The recording also states apart the copies of a message re-sent with no loss: a missing ACK
   or owed final is explained only where the lost answers cover every trigger copy that owed
   one. `Msg` and its repeat mark are unchanged. No rule reads the view. The capture census
   supplies none: its output cannot move.
3. **Three answers.** Explained, not explained, or can't tell from this vantage. Can't tell is
   returned only where a recorded loss of the message the finding rests on stands and the
   vantage lacks the fact the narrow reading needs: an answer proves a copy taken that the
   record does not hold. It keeps that loss's excuse, the lane's outcome before the narrow
   reading. A hold explains nothing: a late copy is a copy taken.
4. **One provider per kind of lane.** The recording, on functional and fuzz runs and on a
   sampled load call's audit, projected from the recorded channel (ADR-0006): a send whose own
   call recorded its loss is one lost copy, a `SendLost` no send claims is a lost re-send, a
   `ReEmit` a delivered re-send, a `RecvItem` its taker's loss model dropped a copy lost on
   arrival. The cross pass carries `ReEmit` and the dropped arrivals as loss facts, never
   judged. A send's place, first or re-send, is where it was called, just before the datagram
   leaves; the record does not order two sends from different tasks closer than one scheduling
   step. Every load call takes a per-call store fed by the load generator's taps; a sampled
   call's recording feeds its rules and report, never its outcome record. The store keeps a
   held copy apart from a lost one, and chains a call's copies as the recording does, by
   record, ends and bytes; a delivered copy older than a transaction's lifetime (64·T1) is not
   in a later lost copy's chain. It keeps a UA's departures only while one of the UA's own
   early dialogs is open, plus the departure of any request with a lost copy sent under a tag
   that opened an early dialog. Where the two providers agree: the
   [appendix](appendix/0071-loss-is-explained-in-rfc-rules-beside-the-rules.md#providers-agree).
5. **Rules stay batch.** A rule judges a call's whole stream after its traffic, an explanation
   reads the whole call's facts; an in-run judge (§7) reads them as they stand when it judges.
   An unsampled load call runs no rules.
6. **ADR-0049 §4.1 amended.** A call-outcome record's `failures` are the caller's failures
   after loss explanation: the generator's reading, which drops only a failure a loss its
   call recorded explains. The classifier reads no `producer_verdict`.
7. **The in-run judges.** The load generator's finals, a UA's dialog table, the cross-leg
   relay and the fuzz lane's overtaken reading ask the module as they judge, each of its
   lane's provider. A message no loss touched is named by a place in the provider's order:
   an event's `seq` on the recording; on the store, `LossStore::place`, the place the next
   copy takes, read by a mux endpoint's wire tap before its copy tap tells the copy (a copy
   another task tells meanwhile takes it first). A delivered copy carries the place its
   arrival took to its UA (`UdpPacket::place`), where a dialog table on a lossy call stamps
   it. A relayed refusal stands where the UA's refusal left; another side's failure,
   where its request left and its final arrived.

## Consequences

- At a sampled load audit the unless-lost rows tighten. A drop of another message on the call
  excuses no missing ACK, unacked reliable provisional or re-INVITE overlap: the owed message,
  or every copy of what owed it, must be lost. A 500 to a PRACK, or a 481 to a request behind
  a lost copy, is excused only where the copy the peer took left after the higher CSeq or the
  BYE. A CSeq gap is excused only where every number in it was lost.
- On functional and fuzz runs one row loosens: a copy is keyed by its two ends, whichever
  record shows it, so a CSeq gap over requests a recorded emitter's loss model dropped on send
  is explained, as it is at a load generator's arrival.
- No random fault model holds a 2xx to an INVITE the SUT sends, only a simulated UA's
  (`sip_net_testkit::holdable`): the caller's ending reads its arrival as the SUT's send
  order, which no hold explains (§3).
- On a load call a verdict a loss explains is no finding to the table, so a scripted receive
  does not fail on it; one it can't tell of fails the receive, a failure the call's end
  excuses. The store keeps no record of the peer: the peer's BYE or non-2xx final ends the dialog
  at its first copy the UA met, lost or not, the UA's own at its first copy delivered, where it
  left when none is recorded. A request crossing a BYE is judged on the dialog before it, a
  rule it broke there a finding. A 481 that left before the peer's lost BYE copy is a failure,
  as on a lossless call.
- Failover windows, ADR-0055 §11 promises, waivers and `allowViolations` stay rule-id filters
  outside `rfc_rules::loss`.

## Considered and rejected

- **Loss in the message view.** A lost copy as a `Msg` with a fate mark would make every rule
  decide whether to skip it, and would change the repeat semantics the census shares.
- **An explanation per adapter.** Each consumer would answer the same question its own way:
  the defect this decision ends.
- **Endings that ask `rfc_rules::loss`.** No explanation answers lost early media or a 2xx lost
  before a CANCEL's final: both providers would grow an SDP mark and an untouched CANCEL final
  for a judge run after the call's behaviour.
- **Streaming rules.** They would bound memory at load, but correct, expressive rules come
  before load coverage: a lower sampling rate is acceptable.
