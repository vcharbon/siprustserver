# An adapter judges at its vantage

An RFC rule is written once and read by two adapters: the live audit of a recorded run, and the census
of a capture. They read one call differently in three places, and each difference is meant.

- **A relayed finding**, where the emitter forwarded a peer's violation. Live drops it. The live audit
  judges the system under test, and a replay cancels a finding against the system only by a statement
  that it relays the party's. The capture keeps it and marks it, because the census counts what the wire
  carries. A replay also needs it where a forwarding party's copy differs from the original.
- **A lane that only relays.** Live skips it for the rules that judge what a lane wrote: there it is a
  proxy or a party of the test, never a B2BUA under test, which gives each leg its own Call-ID. A
  capture skips none. The skip would also drop the findings of a B2BUA that keeps Call-ID and tags. The
  price is that these rules never judge what our own proxy sends.
- **A repeat.** To a rule it opens no obligation and may meet one. Live marks any datagram identical to one its
  bind noted in the same transaction, at any time, and no provisional. A capture marks the same bytes between the
  same ends within 64·T1, the 100 and a reliable provisional included. Each mark is the one the other readers of
  that record use.

## Rejected

- **A relay skip in the capture, as live has.** Most of what it drops are real findings.
- **A 64·T1 limit on the live mark.** The tables are shared with the harness, which would then hand a late
  copy to the transaction user.
- **One definition of a repeat.** The two marks answer different questions.
- **One policy for relayed findings.** Kept live, one fails runs that nothing can cancel. Dropped from the
  capture, the census no longer says what the wire carried.
