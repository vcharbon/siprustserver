# The media rules: each kind, its rule and its level

Appendix to [ADR-0082](../0082-the-media-rules-gate-a-run-and-screen-a-capture.md). A kind is
named `<rule token>` and its name (`media-sequence` / `gap`). "Screen" is a capture's screening,
"assert" a test's verdict, "measure" a test's verdict with its quality measured (the harness's,
§11); `crates/rtp-rules/src/rule.rs` (`Kind::level`, `Kind::measured`) holds the table.

| rule | kind | screen | assert | measure | reference |
| --- | --- | --- | --- | --- | --- |
| `media-sequence` | gap | note | gate | gate | RFC 3550 §5.1, appendix A.1 |
| | loss (a gap the trace explains) | note | note | note | |
| | reordered, duplicate | note | gate | gate | |
| | jump | gate | gate | gate | |
| `media-timestamp` | step | note | gate | gate | RFC 3550 §5.1; RFC 3551 §4.1, §6 |
| `media-marker` | missing, inside-talkspurt | note | note | note | RFC 3551 §4.1 (SHOULD) |
| `media-ssrc` | change, continues | note | note | note | RFC 3550 §5.1, §8 |
| | interleaved | note | gate | gate | this project's rule |
| `media-telephone-event` | marker-missing | note | gate | gate | RFC 4733 §2.5.1.2 |
| | start-unseen | note | note | note | |
| | marker-repeated | gate | gate | gate | §2.5.1.2, §2.5.1.3 |
| | final-not-repeated | note | note | note | §2.5.1.4 (SHOULD) |
| `media-rtcp` | sender-silent | gate | gate | gate | RFC 3550 §6.4.1 |
| | port | note | note | note | RFC 3550 §11; RFC 3605 §2.1; RFC 5761 §5.1 |
| `media-payload-type` | outside | gate | gate | gate | RFC 3264 §5.1, §6.1 |
| `media-address` | unstated, unpaired | gate | gate | gate | this project's rule |
| | not-in-force | gate | gate | gate | RFC 3264 §4, §8.3.1 |
| `media-direction` | closed | gate | gate | gate | this project's rule on RFC 3264 §5.1, §8.4 |
| `media-lifetime` | before | gate | gate | measured | this project's rule |
| | after-end | gate | gate | gate | RFC 3261 §15.1.1 |
| `media-pass-through` | invented, altered, late, echoed, crossed | gate | gate | gate | this project's rule |
| | not-forwarded | note | gate | measured | |
| | unpaired | note | gate | gate | |
| | shared | note | gate | gate | |
| | dropped | note | note | note | |

"Measured" is a note the measure counts (ADR §11), its flow's packet time each
(`Report::packet_time`, the timestamp step most of the flow's pairs of audio packets numbered
in a row state at their clock rate, a pair whose second packet opens a talkspurt left out; 20 ms
for a flow that states none), judged per flow against the run's measure quality. Early media is
a cut at the start of its sender's flow, a `cut-at-start` finding. A not-forwarded packet counts
on the flow into the element (`Report::kept`, the trace's instant each packet of the cut kept
reached the element): kept before the first packet of the flow the element forwarded, a cut at the start
(`cut-at-start`); kept after it, a loss in the middle (`lost-in-middle`), its longest run the
longest silence, what reached the element past the cut what the flow owed. The two are findings
of their own, each its shape for a waiver. A flow's cut is split at the bound of the latest cut
waiver on its stream: the packets that reached the element by the bound are one finding, which
the waiver covers, those that reached it after another, judged as owed. Where the test measures, a gap on an element's copies that the packets it owes and still
holds explain is a loss, a note: the kept packets count once, in the measure. A dropped packet
is the element's right and counts in neither.

**Invariant: no packet leaves the gate without entering the measure.** Each kind the measure
purpose turns from gate to note is `Kind::measured`, and the harness's measure
(`media_measure.rs`) counts each, whether or not a party listens on its flow: a flow with no
listener is judged by the measure alone, its finding charged as its rule charges it (the
element's port, or the sender) and covered by a waiver of that rule as a gating finding is.
Where a party listens, the listener judgement holds what reached it to the same thresholds.

Not-forwarded, dropped and shared are charged to the element's port the packet reached
(`Finding::charged`); the finding stays on the packet's flow. Every other kind is charged to the
packet's source.

## The measure (ADR §11)

**What breaks a rule gates; what loses time is measured.** The harness checks with
`Purpose::Measure`. A packet an element owed and kept and a sender's media before its
description are notes there, each counted the packet time of its flow, the step most of its
timestamp pairs state, a pair that opens a talkspurt (marker set) left out (20 ms, the player's,
when none states one), in the measure of its flow: early, or kept before the first packet of its
flow the element forwarded, in the cut at the start; kept after it, in the loss in the middle.
Each figure is judged by its own thresholds in the run's measure quality
(`Harness::measure_quality`), and the verdict is the worst: the cut against the start window
(200 ms reported, a degradation to 500 ms, failing past); the longest silence in the middle, one
hole, against 200 ms reported and 500 ms failing; the total lost in the middle by its ratio to
what the flow owed (1 % reported, 5 % fails), only past the 200 ms floor. The total's
milliseconds are shown and judged only where the frames cannot be placed in order (a path that
renumbers them): there the total stands as the longest silence, the conservative reading. The
cut and the loss in the middle of a flow are two findings of its rule, `cut-at-start` and
`lost-in-middle`, so a waiver of one never covers the other, and a waiver naming no kind covers
neither; a failing message names each figure past its threshold. No packet leaves the gate
without entering the measure, whether or not a party listens on its flow (above). A finding
the measure fails is charged and waived as its rule is, failing the run after the gating
findings and before the listener judgement; one it passes is shown. Where a test measures its
quality, media before an exchange holds for its sender is measured, not gated (ADR §3), and an
owed packet kept is measured, the gap its copies show while the element holds it a loss (ADR §8).

**A second model judges a hosted lane's replay by audio** where its lane says so
(`PCAP2TEST_PIVOT_V3.md` §12.1). The packet model above matches a packet heard to one sent by
its RTP numbering, so a system that re-originates RTP (its own SSRC, sequence and timestamps)
loses every stream there. The audio model plays each listener's tape out through the receiver
and holds what it played to the audio each stream sent, frame by frame
(`media_harness::audio::heard_frames`), into the same figures, bands and failures. Its values
are provisional: the playout depth, the receiver's 60 ms where the lane states none; a copy
heard where it leaves at most 24 dB of the frame's energy unexplained; a copy sought up to 1 s
after its frame was sent; 16 sources an endpoint reads, 30 000 packets a tape holds, 4.8 M
samples a playout writes. Where both models read an untouched path, they give the same cut,
loss and longest run. Its known limits:

- A frame whose copy plays more than 1 s after it was sent is lost, and a lost frame whose
  place the same samples fill (the reference clip one loop later) is heard.
- A gain that clips, or a noise floor within 24 dB of a frame's level, can leave a frame
  played unheard; a silent frame sent in A-law is told by likeness, not by its neighbour.
- What the receiver's playout does is what is heard: a talkspurt it re-anchors after late
  packets, or a frame that arrives past its buffer, is judged as it played.
- The audio sent is rebuilt from the stream's script: an endpoint whose sent payloads are no
  frame of its script, or a tape, a source count or a playout past its bound, leaves the
  stream unverified, never judged on missing audio.
- Telephone events are paired by their order on the leg, not by their RTP numbering.
- Opaque frames carry no audio: a G.729 stream is unverified, so its cell is not checkable.

## Allowances, the cut waiver and the strict suites (ADR §12)

**Every allowance states what justifies it and is bounded by exactly that.** One packet, or one
frame, beyond the bound fails a test; the allowance table below names each with its
justification, its bound and that test. A cut waiver is bounded in time: the test names the
transaction whose final response opens the way (`WaiverScope::cut_until_answered`, a required
argument), and the harness derives the bound as it registers the waiver, the instant that
response first reached the system, read off the wire. It covers the packets that reached the
element that kept them up to that instant, inclusive; one that reached it after is owed and
judged as any other, though it was sent before. The listener judgement's longest silence is the
longest span in the middle in which the listener was owed audio and got none, whatever the
cause: frames sent and not taken, time its side was closed against the scenario's wish, windows
heard silent or unclear; causes apart by less than a frame make one span, and a hold or a
closing the scenario asked for is not silence. The suites whose relay is simulated hold
`Harness::simulated_relay`: their measure allows nothing (`ListenerQuality::NOTHING_LOST`), and
their listener judgement (`SIMULATED_RELAY`) allows one 20 ms frame at the start, the callee's
first packet, which reaches the relay before its side is stated and which the rules do not count
owed. Such a packet, and one an element drops while an exchange is under way, is not owed, so
the measure never counts it: the sequence-gap gate holds it where packets follow it on its
stream, else the listener judgement alone. A test widens the listener judgement alone
(`Harness::listener_quality`, or `Harness::listener_quality_of` for the one listener the
widening is justified for) or the measure alone, each widening named with its reason and scope.
A test whose subject is that nothing is lost sets `ListenerQuality::NOTHING_LOST` on both.

## The allowance table

Every waiver, window, widening and fallback the measure and the listener judgement hold (ADR
§12), with what justifies it, what bounds it, and the test that fails at one packet or one frame
past the bound; a row with no such test is a stated limit, said so. *Added* marks an allowance
the measure and the strict suites brought; *older* one they found and keep as it is. A fallback
(rows 7 and 8) is held by a unit test at its bound: it is a rule of arithmetic, not a scenario.

| allowance | justified by | bounded by | fails at one more | origin |
| --- | --- | --- | --- | --- |
| 1. cut waiver (`WaiverScope::cut_until_answered`) | a route that withholds, or a side closed, until the answer that opens the way | the packets that reached the element up to the instant, inclusive, the first final response of the transaction the test names reached the system, derived by the harness from the wire | `before_answer::one_packet_kept_after_the_200_is_outside_the_waiver_of_the_withheld_start` (the caller talks across the 200, one packet of hers reaching the relay 1 ms past the bound); `before_answer::a_relay_reading_the_caller_one_transit_late_fails_past_her_withheld_start`; `waiver::tests::a_cut_waiver_covers_the_cut_arrived_by_its_bound_and_nothing_after`; `transaction::tests::the_first_final_response_of_the_transaction_reaching_the_sut_answers_it`; `waiver::tests::a_cut_waiver_whose_bound_is_not_derived_covers_no_cut`. The bounds of `foreign_family`, `forked_closed` and the re-route test are derived by the same code; no scenario of theirs talks across their opening | added |
| 2. start window, product quality (`DEFAULT`, 500 ms) | a late start a listener hears as degraded, not lost (provisional) | 500 ms, 25 packets | `before_answer::under_the_product_quality_a_cut_after_the_200_is_judged_by_its_window` (25 pass, 26 fail) | added |
| 3. the listener's start packet, simulated relay (`SIMULATED_RELAY`, 20 ms) | the callee's first packet reaches the relay before its side is stated; the rules do not count it owed, so the measure allows nothing | one 20 ms frame at the start, the listener judgement only | `media_variant::the_suites_listener_fails_one_frame_past_the_callees_first_packet`; `quality::tests::the_simulated_relays_listener_passes_one_frame_at_the_start_and_nothing_more`; in the middle: `anchored_relay_keeps_one::one_packet_the_relay_keeps_fails_the_listener_under_the_suites_quality` (failover) and the SBC suite's own; the measure: `media_variant::the_variant_fails_on_a_relay_keeping_the_callers_first_owed_packet`. The `media-relay` suite's sessions carry players and no listener: its listener half is a stated limit | added |
| 4. the hold test's packet (`media_variant::HOLD`) | the callee's first packet after its answer to the resume reaches the relay before the resume is stated on its side | one 20 ms frame of longest silence, the caller's listener judgement only (`Harness::listener_quality_of`) | `media_variant::the_hold_test_fails_its_listener_one_packet_past_the_resume`; the callee: `media_variant::the_hold_tests_listener_allowance_is_the_callers_alone`; the measure: `media_variant::the_hold_test_fails_on_a_relay_keeping_one_of_the_callers_packets` | added |
| 5. the hold test's gap waiver (`media-sequence` `gap`) | in the test whose relay keeps the callee's first packet after the resume, the gap it makes | the callee's stream alone; the caller's listener fails at that packet | `media_variant::the_hold_test_fails_its_listener_one_packet_past_the_resume` | added |
| 6. the ratio's floor (`reported_up_to`, 200 ms) | a total in the middle that passes unnoticed is not judged by its share of a short call | 200 ms in all, 10 packets | `kept_packet::a_relay_that_keeps_ten_owed_packets_in_a_row_passes_with_its_ratio_shown` against `…_eleven_…_fails_by_the_ratio`; `quality::tests::a_loss_within_the_floor_is_never_judged_by_its_ratio` | added |
| 7. the packet-time fallback (20 ms) | a flow whose pairs state no step is counted at the harness player's packet time | `PTIME`, and only where no pair states a step | unit tests at the bound: `media_measure::tests::a_flow_that_states_no_step_counts_the_players_packet_time`; `timestamp::a_talkspurt_after_a_silence_leaves_the_flows_packet_time_at_its_step` | added |
| 8. the renumbered-path rule | frames a path renumbers cannot be placed in order | the whole loss in the middle stands as the longest silence | unit test at the bound: `quality::tests::a_path_that_renumbers_its_frames_holds_its_whole_loss_for_its_longest_silence` (500 ms degraded, 520 ms fails) | added |
| 9. the product's quality in a strict suite (`before_answer::withheld_then`, `altered_path`, `kept_packet`, `media_rules`, the listener guards of row 3) | the test's own fault, whose figure the product's thresholds judge | `ListenerQuality::DEFAULT`, never wider; its scope is the whole run, every flow and listener of it, set where the test sets it (`Harness::listener_quality`, `Harness::measure_quality`) | `altered_path::a_window_heard_silent_and_the_loss_beside_it_are_one_silence` (520 ms); rows 2 and 6. A flow other than the fault's is held to `DEFAULT` too: a stated limit | added |
| 10. `lost-in-middle` waivers of a test's own fault (`kept_packet`, `altered_path`, `media_variant`) | the test relay keeps or alters a stated number of packets | the test asserts that number, or the figure the listener judges | `kept_packet::a_waiver_on_the_relay_covers_the_packet_it_kept` (one counted) | added |
| 11. the `listener-heard` waiver of `kept_packet::a_waiver_on_the_relay_covers_the_packet_it_kept` | the listener misses the one packet the test relay keeps | the test asserts one packet kept | that test (two kept fail its assertion) | added |
| 12. the relay's `media-sequence` waiver of the forked suite (`forked::waive_one_callee_dialog`) | the callee side is attached to one early dialog at a time, so the caller's stream resumes with a gap | every stream of the relay, for the run: a stated limit | none | older |
| 13. the returned dialog's waiver (`forked_property::streams::waive_returned`) | a dialog the cap dropped comes back new to the core, its earlier `P-Early-Media` kept by the rules | its party and stream, conditional: a stated limit | none | older |
| 14. the exchange under way | while an offer waits for its answer the rules owe nothing an element drops, so the measure does not count such a packet | the sequence-gap gate where packets follow on its stream, else the listener judgement alone: a stated limit | none of the measure's; the gate's own tests | older |
| 15. the listener's hang-up latency | frames still on their way at the listener's hang-up were never owed it | its path's latency, read off the trace: a stated limit | none | older |
| 16. the listener's partial last window | the classifier judges whole windows only | one window at the end: a stated limit | none | older |
| 17. the `media-relay` suite's measure | its sessions carry no description, so the rules owe nothing and the measure counts nothing | the sequence-gap gate: a relay keeping one packet in the middle fails by its gap | `audio::a_relay_keeping_one_packet_in_the_middle_fails_the_run_by_its_gap`; a relay keeping its last packet passes (`inactivity`): a stated limit | added |

## Limits

- **What a record keeps.** Neither CSRCs nor header extensions: no rule reads them. Losses are
  kept per source within a quarter of the sequence space of the latest one; a path's earlier
  sources per path, eight at most (a source past them is new again).
- **A source back on a path.** An earlier source sending again is interleaved while the one it
  displaced still sends: that one's latest packet is no further back than its own pace (the
  time between its two latest packets on the path), else the returning source's, plus the
  tolerance and a millisecond; with neither pace known, it still sends. Past that it stopped,
  and the return is a change, a note. The checker reads no packet ahead: a source that stops
  within one pace of the other's return reads as interleaved.
- **A port's parties.** An address is a party of an element's port once it sent to the port, or
  the port forwarded it a copy, since the port's latest pair was stated. A copy toward a party of
  another port, and not of its own, is crossed. When no party sends, the first copy toward an
  address makes it that port's party: of two ports copying toward one silent party, the later is
  charged.
- **Pairs and calls.** The signalling states sessions, not calls: which two sessions are one
  call's legs is the B2BUA's own correlation. Its two legs share no header, and the only mark
  their descriptions can share, the origin line (RFC 4566 §5.2), is one a B2BUA may copy or
  rewrite (topology hiding), so it proves nothing either way; the element's pairs come from its
  own grant. A pair whose two ports two calls' sessions state is therefore not judged against
  the signalling; its copies are judged by their destination (rule 8: a session's two ends) and
  by the parties each port shows. A port two live sessions state at once is shared: it gates a
  test, and is a note when screening, where a capture may miss a session's end. It is judged on
  the packets reaching the port; a session with an offer never answered nor refused, and no end,
  stays live and would make a later session on its port shared.
- **The dialog attached on a relay's caller side** is read from that leg's signalling alone. A
  relay that anchors a forked call states its own address to the caller in every early dialog it
  relays, so a fork that comes in force on the callee's leg by a new address (a provisional that
  moves it) changes nothing the caller's leg shows: read on its own, that leg may keep another
  dialog in force, a fork's `inactive` among them. What the relay owes and withholds toward the
  caller follows that leg's own reading (the two legs share no header, as below): a relay that
  keeps what such a fork sends toward the caller is then charged nothing, and one that forwards
  it is charged nothing either. Under an origin the relay owns, its copy of the moving
  provisional repeats the earlier one byte for byte, and the run folds it as a retransmission.
- **The early dialogs of an offerless forked INVITE** are not read through the attachment rule:
  each fork's reliable provisional makes an offer of its own, answered by the caller's PRACK, so
  each fork's exchange holds both its ends, while a relay attaches one of them only. What
  the relay keeps of a fork it did not attach may then be charged `not-forwarded`.
- **A sender not in force, forwarded alone.** A fork not in force speaks under its own answer,
  the fork in force is silent, and the relay forwards the first one's packets toward the caller:
  no rule charges anyone. The relay's copies are judged by their addresses, and its side toward
  the caller is in force. Only beside the fork in force does the forwarding show, as two sources
  interleaved on the caller's path (`media-ssrc`). A test that must see either this or the limit
  above reads what its own players heard.
- **A dialog attached in turn, faster than a hop.** Each change of the dialog attached opens an
  exchange under way from its message's send to its delivery plus the grace: a run of changes
  closer together than that owes nothing between them.
- **A fork that lost, after the 2xx.** Its end by the answer to the CANCEL or BYE the B2BUA
  sends it is not read: what it sends while the call lasts is charged nothing.
- **A branch's failure final a forking proxy absorbs.** A session that holds the hop behind a
  forking proxy (one session per Call-ID, §5) reads a branch's failure final the proxy keeps
  (RFC 3261 §16.7) as the INVITE's failure: every live early dialog ends there, and a caller
  who goes on with the branch that is left is charged `media-address`.
- **A provisional reordered after its INVITE's failure final** states its dialog again: read
  after the final, it puts that dialog's answer in force as before it, and a relay that goes on
  sending to that dialog is charged nothing.
- **An offer answered inside an early dialog that is not attached** (an UPDATE, RFC 3311) is
  read as an exchange both its ends follow: what an element owes and withholds on its port then
  follows that dialog's answer, where the B2BUA's anchor keeps the dialog it attached.
- **A message never delivered** is known to its taker from its send: in a lossy trace an
  element is held to a provisional it never received, a charge on a correct element.
- **An address that is no IP literal** (a domain name, RFC 4566 §5.7) states no address the
  rules read: the dialog keeps the one it stated before, where the B2BUA's anchor takes the
  answer as a new one.
- **An offer whose first audio line is on port 0.** The rules read each description's first
  audio line, an answer's streams being its offer's by position (RFC 3264 §6), where the
  B2BUA's anchor carries the first audio stream on a port: such a call's media is read as
  refused.
- **A sender's session.** A packet belongs to the session live for its sender at its send: of
  the sessions whose ends state its two addresses, one holding both in force then and not ended
  past the grace, before an ended one. A later call from the addresses an ended call stated is
  the later call's, never judged after the ended one's end (rule 8, rule 10).
- **The answer's millisecond.** A packet in the millisecond of the answer that closes its
  direction is judged by the exchange before it too, a grace of 0 or not: a trace stamps whole
  milliseconds (§10) and cannot order the two, as a packet in the BYE's millisecond is judged
  inside the session (rule 9, rule 10). The exchange before it must have opened the direction:
  with none in force before a first answer that closes it, the packet fails rule 9.
- **A copy's facts.** A copy inherits a fact, not a kind, from its packet in; the facts of a
  payload type and of a silent sender name no hop, so a faithful copy's equal its packet's.
  Where the relay withheld what came before, the copy steps from another packet and the facts
  differ: a step is still the sender's where the two copies left as far apart as their packets
  came, and a number it had not sent yet explains the gap over it.

## Scenarios the levels answer

- **A relay keeps a stated source's packet.** The packet reached the relay, its source is stated,
  its direction open, both legs settled and open toward the far party: not-forwarded, charged to
  the relay, gating a test. Screening, the capture point may have missed the copy: a note.
- **A relay grants a port again.** Side B, paired with side A, is paired with side A2 of another
  session: side A's pair ends there. What reaches side B leaves by side A2 only; a copy out of
  side A is crossed.
- **An anchor applies a hold at its offer.** Alice's sendonly offer reaches the relay, which stops
  forwarding to her before bob answers: alice's leg has an exchange under way, so what the relay
  keeps is dropped, a note; once the relay's recvonly answer is known, its leg toward alice no
  longer sends. What it kept before its answer explains no gap: when a later copy to alice on
  the same flow shows one, the gap gates (next scenario).
- **An anchor stops at a BYE before ending the far leg.** Alice's BYE reaches the relay, which
  stops forwarding to her before its own BYE to bob leaves: the relay's end of alice's leg has
  ended, so bob's packets meanwhile are dropped, a note.
- **A strict relay keeps an unstated source's packet.** The packet is not entitled: dropped, a
  note; the unstated source itself is `media-address` / unstated, charged to its sender.
- **A relay withholds toward a closed direction.** A packet reaches the relay while the
  exchange in force for the relay's end toward its taker, one its offerer follows, at its
  arrival or the millisecond before, does not send to a taker that receives (a hold, at the instant the relay is told of
  it or of the resume): the relay keeps it, and the gap its later copies show is a loss, a
  note. The tolerance's grace does not widen that window. A packet the relay keeps while an
  exchange is under way, or within the grace after it, is not owed: no `not-forwarded`; kept
  outside the window it explains no gap, and the gap gates where a later copy on the same flow
  shows it (a hold applied at the offer, a resume after the answer that opens the direction).
  A known limit of a real-clock run: its 200 ms grace keeps a late resume unowed, so one that
  no later copy on the flow shows (a new SSRC at the resume, a spurt ending inside the grace)
  ends with notes only.
- **Packets in flight at a BYE through a relay.** The relay's end of the far leg ends first; what
  reaches the relay after is dropped, a note. Its copies of what it forwards are not judged by
  `media-lifetime` or `media-direction`, which judged the packet in.
- **A party's breach through a relay.** A copy equal to its packet does not raise again a fact the
  packet raised: the breach is charged once, to the party; a fact only the copy shows (a gap the
  relay made beside the party's own) is charged to the element by name.
- **A forked call.** One branch fails with a 486 its proxy absorbs before any branch answered
  early, another answers: the failure refuses the offer for its own dialog, the 2xx answers it,
  and the call ends at its BYE. A failure final read once a branch answered early ends every
  live early dialog (§5): nothing is in force until a later answer, the absorbed final being a
  limit (above). A forked offer is known at its first delivery, to whichever branch.
- **Early dialogs through a relay.** Before the 2xx one early dialog at most is in force for the
  relay's side toward the forks: that side follows it, and the relay owes its party's packets
  alone. Another fork speaks under its own answer, narrowed by its own `P-Early-Media`: charged
  only what that answer closes, it holds no epoch of the offerer, and the relay that keeps its
  packets drops them, a note. A relay that forwards them beside the fork in force interleaves
  two sources on the caller's path: `media-ssrc` / interleaved, charged to the relay; forwarded
  alone, they are a limit (above). A dialog displaced stands aside from that instant, and one
  ended by its 199 or by a failure final to the INVITE leaves the session: what its fork sends
  after is `media-lifetime` / after-end.
- **The caller of a forked INVITE before the 2xx.** The relay states two early dialogs of its own
  to alice, relay-a1 at 210 and relay-a2 at 260, each at its side toward her; relay-a2's
  `P-Early-Media: inactive` puts it in force by its rank. Alice sends at 600: relay-a1, live,
  lets her, so she is charged nothing (§4); once relay-a1's 199 ended it, she is charged
  `media-direction`; from the 2xx's delivery the answering dialog alone lets her. Fork A's
  packets toward her that the relay keeps meanwhile follow relay-a2, the dialog attached on her
  leg, which withholds them: dropped, a note (§8). Were relay-a1 attached and relay-a2 aside, the
  gap the relay's copies toward her show would gate.
- **A 2xx that answers otherwise than the early answer** (a `P-Early-Media` other than
  `sendrecv`, another dialog winning, another description): the 2xx opens an exchange at its
  own send. Until then the early answer in force holds, settled from its delivery plus the
  grace, and what it lets cross is owed: a relay that keeps it is not-forwarded.
- **An event seen from its middle** (a capture started mid-event, or its first packet lost before
  a relay): start-unseen, a note; an event whose first packet the flow saw unmarked: marker-missing.
