# The media rules gate a run and screen a capture

**Status:** accepted.

**Owner:** the rules in `crates/rtp-rules`; the descriptions a run's SIP states in
`crates/sip-message/src/sdp_stream.rs`; the gate in
`crates/scenario-harness/src/agent/media_gate.rs`, `media_signalling.rs` and `media_rounds.rs`.
Each kind, its rule and its level: [appendix](appendix/0082-the-media-rules-gate-a-run-and-screen-a-capture.md).

## Context

A test that sends media asserted what its parties heard and what the relay counted. Nothing
checked the packets themselves: their numbering, their timing, the addresses and payload types
the signalling negotiated, what a hold closed, what came after the call. The same checks decide
whether a capture is fit to replay. The SIP rules (`rfc-rules`) read SIP alone.

## Decision

1. **One pure crate, two uses.** `rtp-rules` reads `rtp-trace` records, fed in stamp order to an
   incremental checker. Screening a capture gives each stream a fitness (fit, fit with notes,
   unfit) and fails nothing. Asserting a test fails it on a gating finding.
2. **A finding is one kind on one flow**, with its rule (a `media-` token), level, flow, first
   stamp and instant and a short fact; later packets of that kind on that flow are counted.
3. **Levels follow the reference.** An RFC MUST gates, a SHOULD is a note. A kind the network
   before a capture point causes (a gap, a reordering, a copy, jitter, an interleaved source) is
   a note when screening and gates a test, where every hop is recorded; a gap the trace explains
   (the numbers recorded lost or refused earlier, or that reached an element from the answer
   that closed the taker's direction to the one that opened it, a millisecond's rounding
   besides and no grace) is a note in both. The rules no RFC states are
   this project's and say so: one source per path at a time, media only between the addresses
   one session's two ends hold in force, none on a closed direction (RFC 3264 §8.4 states no MUST
   NOT; RTCP is exempt, §5.1), none before an exchange holds for its sender or after the session
   ended for it, past a grace.
4. **The signalling is an input: exchanges, each judged from its sender's view** (RFC 3264). The
   crate reads no SIP or SDP: a caller states each session's exchanges (an offer and its outcome:
   answered, refused, pending) and its end. An answer puts both descriptions in force, for the
   answerer at its send and for the offerer at its delivery (§6.1, §8.3.2); the addresses it
   replaces stay heard for the grace. An answer the offerer does not follow holds the answerer
   alone until its dialog ends; until the offerer knows the final answer, a closed direction is
   charged to her only where no live answer lets her send. A refused or pending offer changes
   nothing. The session ends for the BYE's sender at its send and for the other end at its
   delivery.
5. **The harness pairs offers with answers** (RFC 3261, 3262, 3264, 5009, 6228), so a scene
   states no exchange by hand: one session per Call-ID, the first audio stream of each body,
   every copy of one message folded into one, sent at its author's send and delivered at its
   taker's first receipt. Among early dialogs, the one in force is a claiming one first, then the
   one whose answer last changed address, direction or RTCP multiplexing; a dialog that loses its
   place answers for itself alone. The forking and early-dialog rules are
   `media_signalling.rs`'s.
6. **The gate is the RFC audit's.** At `finish`, and in the Drop backstop of a run that never
   reaches it, a run that recorded media is checked, exact on the paused clock
   (`Harness::media_tolerance` for another); each gating finding becomes an `RfcFinding` charged
   to the address it holds responsible (`Finding::charged`: the packet's source, or the element's
   port it reached for what the element kept or holds twice) and goes through the same waivers. A
   run with no media plane reads no SIP for it. The report keeps every media finding and the trace.
7. **An element that does not touch RTP passes packets through, between stated pairs.** A scene
   names each element's ports and, timed, which two forward to each other
   (`Harness::media_element(name)`, `MediaElement::pair`). A copy out of a port must equal, in
   every field a record keeps, a packet that reached its paired port, no later and within the
   delay bound. A copy back to its source is echoed, one out of the wrong port crossed, one equal
   to none in invented, one numbered as a waiting packet but unlike it altered: all gate. A
   party's breach is charged once, to the party; a fact the copy alone shows is charged to the
   element by name (`WaiverScope::on_party(name)`). Copies are judged by address and payload
   type, not by the direction and lifetime rules.
8. **What an element owes, judged on both legs.** A packet in is owed when it passed the source,
   direction and lifetime rules, its sender is the peer in force for the port it reached, and
   both paired ports are ends of sessions their offerers follow, not ended past the grace and with
   no exchange under way. Kept, an owed packet is not-forwarded, which gates a test; any other kept
   packet is dropped, a note: an element may drop by its own rules, hold at the offer, or stop at a
   BYE. Early media before the first answer is never owed.
9. **Events as far as a record reads them.** A record keeps no payload: an event is the packets
   of one timestamp, its first marked, its end the run of equal payload hashes (RFC 4733
   §2.5.1.4). Comfort noise (RFC 3389) is silence.
10. **Instants are whole milliseconds.** The timestamp step is compared with the send interval
    within the tolerance plus the millisecond a trace's instants are rounded to.
11. **What breaks a rule gates; what loses time is measured.** The harness checks with
    `Purpose::Measure`: a packet an element owed and kept, and a sender's media before its
    description, are measured, not gated; every other breach gates as it does in an assertion.
    A flow's measure is three judgements, each against its own thresholds in the run's measure
    quality (`Harness::measure_quality`), the worst the verdict: the cut at the start, the
    longest silence in the middle, the total lost in the middle by its ratio to what was owed.
    The figures, the findings and how they are charged: appendix.
12. **Every allowance states what justifies it and is bounded by exactly that**: one packet,
    or one frame, beyond the bound fails a test. A cut waiver covers the packets that reached the
    element by the instant, inclusive, the answer of the transaction the test names, which opens
    the way, reached the system (`WaiverScope::cut_until_answered`; the harness derives it). The
    suites whose relay is simulated hold a measure that allows nothing
    (`Harness::simulated_relay`). The rest of this rule and the allowance table: appendix.

## Consequences

- A simulated party that breaks a rule on purpose waives it on that party, as a SIP fixture does.
- A description's formats apply run-wide: a payload type bound by one session's `rtpmap` is read
  so in every flow. `a=ptime` is not read; the timestamp-against-time check covers a wrong one.
- What a checker cannot see ahead, what a record keeps, and pairs judged without their calls:
  the limits are in the appendix.
