# Loss is explained in rfc-rules, beside the rules

**Status:** accepted.

**Owner:** `crates/rfc-rules/src/loss.rs` and `loss/` (the loss-fact view and the
explanations), `crates/sip-net-testkit/src/rfc_audit/loss_facts.rs` (the recording's provider),
the unless-lost rows of `crates/sip-net-testkit/src/rfc_audit/wire_adapter/`,
`crates/loadgen/src/loss_store.rs` and `loss_store/` (a load call's store),
`crates/scenario-harness/src/dialogs/loss_vantage.rs` (a dialog table's view of them).

Amends ADR-0049 §4.1.

## Context

A lost copy is outside the message view by contract: no rule sees it. Whether a loss explains
a finding was decided after the fact, in many places. The live adapter called it observation
policy: any datagram dropped between a lane and the emitter excused a missing ACK, an unacked
reliable provisional or a re-INVITE overlap, and each other unless-lost row read the drops its
own way. The load generator's finals, its dialog table, its cross-leg relay and the fuzz lane
each kept a predicate of their own. They answered overlapping questions differently: a CSeq
gap was explained by one lost number at one site and by every lost number at another.

## Decision

1. **One module.** Every explanation that reads loss is a function of `rfc_rules::loss`, one
   per question: a side's own request refused (500 behind a higher CSeq, 481 on an ended
   dialog); an owed final lost, or answered 481; a peer's message charged at its taker (a CSeq
   gap, a CSeq gone backwards, a request on an ended dialog, a re-INVITE over an accepted
   INVITE, a final's To tag); an owed ACK or PRACK missing at the taker; a relayed refusal.
   Whether a loss explains a finding is not observation policy. The adapter keeps its policy
   (closed views, vantages, relay skips) and the condition that hands a finding to an
   explanation: its emitter is no recorded bind, or the row is a taker's.
2. **The loss-fact view.** Beside the message view, a provider states, per message any copy of
   which its record shows lost or held, every copy that record shows: the message's identity
   (its ends, kind, Call-ID, CSeq, branch, tags), the header marks the explanations read
   (`Allow`, `Unsupported`, `RSeq`, `RAck`, read through `sip-message`), the copy's fate
   (delivered, lost, held), the record it stands in (its sender's or its taker's) and its
   place in that record's total order. `Msg` and its repeat mark are unchanged. No rule reads
   the view. The capture census supplies none, so the census output cannot move.
3. **Three answers.** Explained, not explained, or can't tell from this vantage. Can't tell is
   returned only where a recorded loss of the message the finding rests on stands and the
   vantage lacks the fact the narrow reading needs: an answer proves a copy taken that the
   record does not hold. It keeps that loss's excuse, the outcome the lane gave before the
   narrow reading. Wherever a lane has the facts, the narrow reading applies. A hold explains
   nothing: a late copy is a copy taken.
4. **One provider per kind of lane.** The recording, on functional and fuzz runs and on a
   sampled load call's audit, projected from the recorded channel (ADR-0006): a send whose own
   call recorded its loss is one lost copy, a `SendLost` no send claims is a lost re-send, a
   `ReEmit` a delivered re-send, a `RecvItem` its taker's loss model dropped a copy lost on
   arrival. The cross pass carries `ReEmit` and the dropped arrivals as loss facts, never
   judged. A send's place, first send or re-send, is where it was called, just before the
   datagram goes out; two sends from different tasks closer than one scheduling step are not
   ordered by the record. Every load call, sampled or not, takes a compact per-call store fed by the load
   generator's taps; a sampled call's recording feeds its rules and its report, never its
   outcome record. The store keeps a held copy apart from a lost one, and chains a call's
   copies as the recording does, by record, ends and bytes; a delivered copy older than a
   transaction's lifetime (64·T1) is not in a later lost copy's chain. It keeps a UA's
   departures only while one of the UA's own early dialogs is open, plus the departure of
   any request with a lost copy sent under a tag that opened an early dialog. To the actors, a held unreliable provisional reads as lost.
   On the same call, run on one thread with no copy held or duplicated and every copy of a
   message within 64·T1 of the one before, the two providers state the same copies in the
   same order, so each explanation gives the same answer (`loadgen` `tests/it/loss_views.rs`).
5. **Rules stay batch.** A rule judges a call's whole stream once its traffic is over, and an
   explanation reads the whole call's facts; an in-run judge (§7) reads them as they stand
   when it judges. A load call the generator does not sample runs no
   rules.
6. **ADR-0049 §4.1 amended.** A call-outcome record's `failures` are the caller's failures
   after loss explanation: the generator's own reading, which drops only a failure a loss its
   call recorded explains. The classifier still reads no `producer_verdict`.
7. **The in-run judges.** The load generator's finals, a UA's dialog table, the cross-leg
   relay and the fuzz lane's overtaken reading ask the module as they judge, each of its
   lane's provider. A message no loss touched is named by a place in the provider's order:
   an event's `seq` on the recording; on the store, `LossStore::place`, the place the next
   copy takes, read by a mux endpoint's wire tap before its copy tap tells the copy (a copy
   another task tells in between takes that place first). A delivered copy carries the place
   its arrival took to its UA (`UdpPacket::place`), where a dialog table on a lossy call
   stamps it. A relayed refusal stands where the UA's refusal left; another side's failure,
   where its request left and its final arrived.

## Consequences

- At a sampled load audit the unless-lost rows tighten. A drop of another message on the call
  no longer excuses a missing ACK, an unacked reliable provisional or a re-INVITE overlap: the
  owed message, or every copy of what owed it, must be lost. A 500 to a PRACK, or a 481 to a
  request behind a lost copy, is excused only where the copy the peer took left after the
  higher CSeq or the BYE. A CSeq gap is excused only where every number in it was lost.
- On functional and fuzz runs one row loosens: a copy is keyed by its two ends, whichever
  record shows it, so a CSeq gap over requests a recorded emitter's loss model dropped on send
  is explained, as the same gap read at a load generator's arrival is.
- On a load call a verdict a loss explains is no finding as the table judges it, so a
  scripted receive no longer fails on it; one it can't tell of still fails the receive, and
  the end of the call excuses it. The store keeps no record of the peer: a request on a
  dialog a final ended is never explained there; the peer's BYE ends the dialog at its first
  copy, lost or not, the UA's own at its first copy delivered. A request crossing a BYE is
  judged on the dialog before it, a rule it broke there a finding. A 481 that left before
  the peer's lost BYE copy is a failure, as on a lossless call: the order decides.
- Failover windows, ADR-0055 §11 promises, waivers and `allowViolations` stay rule-id filters
  outside `rfc_rules::loss`.

## Considered and rejected

- **Loss in the message view.** A lost copy as a `Msg` with a fate mark would make every rule
  decide whether to skip it, and would change the repeat semantics the census shares.
- **An explanation per adapter.** Each consumer would keep answering the same question its own
  way, which is the defect this decision ends.
- **Streaming rules.** Judging a call while it runs would bound memory at load, but rule
  correctness and expressiveness come before load-time coverage; a lower sampling rate is
  acceptable.
