# Rules read call facts

Every rule of the cut, of a refusal or of a comparison reads a call through one module of
`@sip/pipeline`, the call facts. It states RFC readings only. Who acted is the party or the system. A
deployment's names for a leg or a transfer stay in its pack.

- **Two sides.** The capture side reads a position: a leg at one hop of the system. The document side
  reads a case document. Its order and times are those of the replay, since the cut drops keepalives,
  folds retransmissions and reorders relayed provisionals. The two sides agree on a named subset alone:
  the opening INVITE, the first 18x, the outcome's status, the answer, and how and by whom the leg
  ended.
- **Two levels.** A timeline lists the messages. Leg facts and call facts are derived from it. A fact
  joins the fixed set when a second rule needs it. Until then the one rule reads the timeline.
- **Three states.** A fact is seen, absent or not captured.
- **One leg is one attempt at one position**, with every opening transaction it shows, such as the
  retry after a 401. Its outcome is the last one's final.
- **The caller of the module says which legs form the call.** The module infers neither the legs nor
  their order.
- **"The system released on its own" has one definition.** The pack passes in the clock skew it allows.

When each rule walks the messages its own way, two rules read one call differently, and each walk
repeats the defects of the one before.

## Rejected

- **A module for captures only.** The rules that read a document after the run would keep their own
  walks.
- **A closed record of facts with no timeline.** Each new question grows the record or sends a rule back
  to the messages.
- **One builder for the capture timeline and the document.** It writes the cut a second time.
- **Full parity of the two sides.** The cut changes order and drops messages by design.
- **A clock-skew window in the pairing of relayed messages.** Measured on 295,327 emissions, it changed
  300 and repaired about 5 of them.
