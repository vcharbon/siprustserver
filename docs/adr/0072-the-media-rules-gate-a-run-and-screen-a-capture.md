# The media rules gate a run and screen a capture

**Status:** accepted.

**Owner:** the rules in `crates/rtp-rules`; the descriptions a run's SIP states in
`crates/sip-message/src/sdp_stream.rs`; the gate in
`crates/scenario-harness/src/agent/media_gate.rs`, `media_signalling.rs` and `media_rounds.rs`.
Each kind, its rule and its level: [appendix](appendix/0072-the-media-rules-gate-a-run-and-screen-a-capture.md).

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
   ended for it, past a grace. Where a test measures its quality, media before an exchange holds
   for its sender is measured, not gated (§11).
4. **The signalling is an input: exchanges, each judged from its sender's view** (RFC 3264). The
   crate reads no SIP or SDP: a caller states each session's exchanges (an offer and its outcome:
   answered, refused, pending) and its end (who ended it, sent and delivered). A description names
   its author (its dialog end), sent and delivered instants, RTP and RTCP addresses, direction and
   payload types. An exchange is atomic (§4): an answer puts both descriptions in force, for the
   answerer at its send and for the offerer at its delivery (§6.1, §8.3.2); the addresses it
   replaces stay heard for the grace. A dialog's answer the offerer does not follow holds the
   answerer alone, until that dialog ends: where it is the last exchange that held for its
   answerer, the answerer leaves the session then (`Exchange::dialog_ended`). Until the offerer
   knows its offer's final answer (`Exchange::offer_answered`), such an answer, its dialog live,
   lets her send where it lets her: she cannot tell which answer is followed, and a closed
   direction is charged to her only where none lets her. A refused or pending offer changes
   nothing; while it waits, its offerer may already receive at its new address and the answerer
   send there. The session ends for the BYE's sender at its send (RFC 3261 §15.1.1) and for the
   other end at its delivery.
5. **The harness pairs offers with answers.** One session per Call-ID; the first audio stream of
   each SDP body, on whatever port (an answer's streams are its offer's by position, RFC 3264
   §6), and the `P-Early-Media` direction of its media line (RFC 5009 §8: by the
   message's own description, else by the initial offer's); every copy of one message (a proxy's
   forward, a retransmission of its author's latest message in the dialog) folded into one, sent
   at its author's send and delivered at its taker's first receipt, so a proxy states nothing.
   An offer is answered by a 2xx, a reliable 1xx (RFC 3262) or the ACK or PRACK of an
   offerless INVITE; refused by a failure final, for its dialog only (§13.2.1: another fork's
   answer still answers it). Before the 2xx the early dialog in force answers it, the others each
   for itself alone; a later answer changing it, or the dialog that gives it, opens an exchange
   at its send. A dialog loses its place one way, whichever takes it: another dialog attached in
   its place; its end, by its 199 (RFC 6228) or by a failure final to the INVITE, the INVITE's
   one final on the leg, which ends every live early dialog (RFC 3261 §12.3, §13.2.2.3); another
   dialog's 2xx. From then it answers
   for itself alone: what an element owes or withholds on its port no longer follows it, and the
   caller sends under it only while it is displaced and live; once no dialog is left nothing is
   in force, its address out of force past the grace, toward either end: a packet sent to
   it or from it then is `media-address`, the address rule judging it before the direction. The dialog in
   force is a claiming one first, then the one ranked last: a dialog's rank rises on an answer
   that differs from its last in address, direction or RTCP multiplexing (not in payload types;
   an answer at the unspecified address states no new address and receives nothing; the
   B2BUA's anchor compares the same, written apart) and on a new claim. A provisional whose
   audio line is refused (port 0) states nothing to the order of the early dialogs, as one
   with no description, and stays its dialog's own answer, which that dialog's 2xx repeating
   no description puts in force; a final answer refusing it answers its offer. A failure final
   before any 2xx also ends the session until an initial INVITE retries the Call-ID (§8.1.3.5,
   §22.2); an answered call ends at its BYE. Once an offerless INVITE's exchange completed, a
   response's description in that dialog offers nothing (§13.3.1.4).
6. **The gate is the RFC audit's.** At `finish`, and in the Drop backstop of a run that never
   reaches it, a run that recorded media is checked, exact on the paused clock
   (`Harness::media_tolerance` for another); each gating finding becomes an `RfcFinding` charged
   to the address it holds responsible (`Finding::charged`: the packet's source, or the element's
   port it reached for what the element kept or holds twice) and goes through the same waivers. A
   run with no media plane reads no SIP for it. The report keeps every media finding and the trace.
7. **An element that does not touch RTP passes packets through, between stated pairs.** The
   caller names each element's ports and, timed, which two forward to each other: a scene states
   them as it allocates (`Harness::media_element(name)`, `MediaElement::pair`); pairing a port
   again ends its former partner's pair. A copy out of a port must equal, in every field a record
   keeps, a packet that reached the port paired with it, both ways, at that packet's arrival, no
   later and within the delay bound. A copy toward its packet's source is echoed, whatever port it
   leaves by; one out of a port not its packet's pair, or toward a party of another port, crossed;
   both gate. One out of a port no pair ever named is unpaired: a note when screening. One equal to
   none in is invented, one numbered as a packet still waiting but unlike it altered; both gate,
   as does a late one. A copy does not raise again a fact its packet raised on the hop in: a
   party's breach is charged once, to the party; a fact the copy alone shows is charged to the
   element by name, which `WaiverScope::on_party(name)` covers. An element's copies are judged by
   their addresses and payload type, not by the direction and lifetime rules. With the signalling
   known, a packet reaching a port two live sessions state at once is shared (appendix).
8. **What an element owes, judged on both legs.** A packet in is owed when the trace saw it reach
   the element, it passed rules 8 to 10 (a stated source, an open direction, inside the session),
   and, at its arrival, its sender is the peer in force for the port it reached, that port and the
   port paired with it are each the element's own end of a session that its offerer follows then
   (never an answer given aside or displaced: what is withheld follows the same end), that has
   not ended for it past the grace and has no exchange under way (from its offer's send, or the
   later answer's that opens it, until both ends know its outcome, plus the grace), the paired
   port's exchange in force sending to a peer that receives. Kept, an owed packet is
   not-forwarded, the element's, which gates a test that asserts and is measured in one that
   measures (§11), where the gap its copies show while the element holds it is a loss. Any other
   kept packet is dropped, a note: an
   element may drop by its own rules (a strict source, a fork not in force), apply a hold at its
   offer, or stop at a BYE before it ends the far leg. Early media before the first answer is
   known is never owed.
9. **Events as far as a record reads them.** A record keeps no payload, so an event's duration
   and end bit are not read: its packets are those of one timestamp, its first must carry the
   marker (a long event's next segment, at the previous timestamp plus 65535, must not), and its
   final packet is the run of equal payload hashes that ends it, with the packet before it, which
   may be that packet's first send without the end bit (RFC 4733 §2.5.1.4). An event seen first
   from an unmarked packet whose first may be unseen (the flow starts there, numbers missing just
   before) is a note. Comfort noise (RFC 3389) is silence: the next audio packet starts a
   talkspurt.
10. **Instants are whole milliseconds.** The timestamp step is compared with the send interval
    within the tolerance plus the millisecond a trace's instants are rounded to.
11. **What breaks a rule gates; what loses time is measured.** The harness checks with
    `Purpose::Measure`. A packet an element owed and kept and a sender's media before its
    description are notes there, each counted the packet time of its flow, the step most of its
    timestamp pairs state, a pair that opens a talkspurt (marker set) left out (20 ms, the
    player's, when none states one), in the measure of its flow: early, or kept before the first
    packet of its flow the element forwarded, in the cut at the start; kept after it, in the loss
    in the middle. Each figure is judged by its own thresholds in the run's measure quality
    (`Harness::measure_quality`), and the verdict is the worst: the cut against the start window
    (200 ms reported, a degradation to 500 ms, failing past); the longest silence in the middle,
    one hole, against 200 ms reported and 500 ms failing; the total lost in the middle by its
    ratio to what the flow owed (1 % reported, 5 % fails), only past the 200 ms floor. The total's
    milliseconds are shown and judged only where the frames cannot be placed in order (a path
    that renumbers them): there the total stands as the longest silence, the conservative
    reading. The cut and the loss in the middle of a flow are two findings of its rule,
    `cut-at-start` and `lost-in-middle`, so a waiver of one never covers the other, and a waiver
    naming no kind covers neither; a failing message names each figure past its threshold. No
    packet leaves the gate without entering the measure, whether or not a party listens on its
    flow (appendix). A finding the measure fails is charged and waived as its rule is, failing
    the run after the gating findings and before the listener judgement; one it passes is shown.
12. **Every allowance states what justifies it and is bounded by exactly that.** One packet, or
    one frame, beyond the bound fails a test; the appendix's allowance table names each with its
    justification, its bound and that test. A cut waiver is bounded in time: the test names the
    transaction whose final response opens the way (`WaiverScope::cut_until_answered`, a required
    argument), and the harness derives the bound as it registers the waiver, the instant that
    response first reached the system, read off the wire. It covers the packets that reached the
    element that kept them up to that instant, inclusive; one that reached it after is owed and
    judged as any other, though it was sent before. The
    listener judgement's longest silence is the longest span in the middle in which the listener
    was owed audio and got none, whatever the cause: frames sent and not taken, time its side was
    closed against the scenario's wish, windows heard silent or unclear; causes apart by less than
    a frame make one span, and a hold or a closing the scenario asked for is not silence. The
    suites whose relay is simulated hold `Harness::simulated_relay`: their measure allows nothing
    (`ListenerQuality::NOTHING_LOST`), and their listener judgement (`SIMULATED_RELAY`) allows one
    20 ms frame at the start, the callee's first packet, which reaches the relay before its side
    is stated and which the rules do not count owed. Such a packet, and one an element drops while
    an exchange is under way, is not owed, so the measure never counts it: the sequence-gap gate
    holds it where packets follow it on its stream, else the listener judgement alone. A test
    widens the listener judgement alone (`Harness::listener_quality`, or
    `Harness::listener_quality_of` for the one listener the widening is justified for) or the
    measure alone, each widening named with its reason and scope. A test
    whose subject is that nothing is lost sets `ListenerQuality::NOTHING_LOST` on both.

## Consequences

- A simulated party that breaks a rule on purpose waives it on that party, as a SIP fixture does.
- A description's formats apply run-wide: a payload type bound by one session's `rtpmap` is read
  so in every flow. `a=ptime` is not read; the timestamp-against-time check covers a wrong one.
- What a checker cannot see ahead, what a record keeps, and pairs judged without their calls:
  the limits are in the appendix.
