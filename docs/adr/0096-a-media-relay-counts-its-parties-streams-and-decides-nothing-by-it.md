# A media relay counts its parties' streams, and decides nothing by it

**Status:** accepted.

**Owner:** `crates/media-relay-core/src/statistics.rs`, `crates/media-relay-core/src/followed.rs`
(with `remembered.rs`, `behind.rs`),
`crates/b2bua/src/anchor/statistics.rs` (the record's).

## Decision

Of the RTP it took from a side's party, once opened and under the party's own numbers, the relay
counts by SSRC the numbers expected, lost, copied and late (RFC 3550 appendix A.1), the jitter
(appendix A.8), the instants and the payload types. It counts after the decision: a session in the
clear forwards what is no RTP as before.

- **The state is fixed in size.** 8 sources a side are followed (provisional), later ones counted in the
  side's sum alone, by their packets, instants and types. A packet allocates nothing.
- **A gap across a statement of the side is forgiven**: the relay refused what came meanwhile. It is
  counted as such, since loss may hide there.
- **A restart and a change of source lose nothing.** An outage of 3,000 packets cannot be told from a
  restart, and shows as one.
- **A packet behind the highest is an old one first**, where appendix A.1 has two in a row restart the
  source past 100: a burst held back would read as a restart, and the stream's return as loss. That holds
  for the last 512 numbers, which are remembered. One farther, to 3,000, stays lost and counts as a copy,
  and a burst of them reads as a restart. The source did start again once
  32 numbers it already went through came with none past its highest, the first of them 100 behind or
  more: the run is then counted as its own numbering. These figures are provisional.
- **A gap that leads back to the numbering left is another restart**, not loss: one from 100 numbers or more
  before that numbering's end to 4 at most after it (provisional). A burst held back just there reads as
  one too, and its late packets as another.
- **Jitter is timed for the payload types RFC 3551 gives a clock**: the relay is told of no other's. The
  step across a marker bit is none, nor is one past 1 s (provisional), and the estimate goes on from
  where it stood. A stream with no step counted has no figure, not 0.
- **A figure a relay does not know is left out of the record, never 0.**

## Consequences

- The statistics cost a session in the clear the reading of its RTP header.
- An endpoint that marks every packet has no jitter.
- What a relay's party says in RTCP of the media sent to it is not read here.
