# Agent media vocabulary

The media of a scripted agent in `scenario-harness` and the canonical call that uses it. Index:
[CONTEXT.md](../../CONTEXT.md). The commands: [harness-layers.md](../testing/harness-layers.md).

**Agent media**:
A scripted agent's media, reached as `Agent::media`: one player bound through the run's media
view at an even RTP port of the agent's address (RFC 3550 §11), watched by the run's ledger of
refused sends; the session descriptions the agent states, which name that address, and those it
takes from the far party; what it says and what it heard. It sends only while the descriptions in
force let it: its own states a sending direction and the far party's a receiving one (RFC 3264
§6.1), as answerer from its answer's send, as offerer from the answer's receipt (§8.3.2), never
after its call ends: the BYE of its own dialog, named by its Call-ID and both tags, or the
non-2xx final of its INVITE before a 2xx confirmed the call (RFC 3261 §13.2.2.3, §15). A later
call restarts its stream, a new RTP session (RFC 3550 §8). An agent that does not ask binds
nothing.
_Avoid_: "talker", which names a paced sender, not the agent's media.

**Own clip**:
The reference clip (`media_harness::reference_clip`) an agent's media says unless the test tells
it otherwise: the clip of the agent's name (alice's, bob's, charlie's) when no other agent of the
run says it, else the first clip no other agent says. What a listener of the agent is judged
against at the run's end, whatever the agent was told to say.

**Media variant**:
The canonical call with media, `callflow::Call::with_media` (`B2buaScene::call().with_media()`):
the canonical handshake, each party binding its agent media and stating its own description; the
callee says its own clip from its answer, the caller from the answer's receipt; `hangup` lets the
call go on until each listener heard one clip of the other, then each stops talking at the BYE,
its sender at the send and its taker at the receipt; and `finish` asserts, unasked, the listener
judgement of each, the ledger and the media rules. Refused on a clock that is not paused. A test of
a B2BUA anchored on a relay uses it by default.
_Avoid_: "media call", which says nothing of the judgement.

**Listener judgement**:
The check at a run's end (`finish`, `Harness::media_gate_failure`, the Drop backstop of a run never
finished, `finish_collecting`) of what a listener declared with `AgentMedia::hears` heard of its
speaker in the call it was declared in, in windows of 400 ms by the classifier
(`media_harness::classify`): a window of another clip, the listener's own included, fails at once;
else the milliseconds it lost of what the speaker owed it by its hang-up, less the media path's
latency, are measured against the run's listener quality. The speaker owes every span the test
let it speak: it says a clip, the test did not silence it, the listener did not hold the call
(from its hold, or the first offer of a call begun held, until the exchange that resumes is in
force for it), an exchange is in force and
the call is not hung up. What it lost is the audio frames the speaker sent in time and the
listener never took, each taken frame counted once per SSRC, sequence number and RTP timestamp, both read off
the media trace; the windows it heard silent or unclear; and the time the descriptions closed the
speaker against the test's wish, the finding naming what closed it. A speaker that owed under 2 s
is too short to judge, failing unless the test declared the call unjudged
(`AgentMedia::expect_no_judgement`); one that never sent is judged to be heard silent only when it
owed nothing. A listener whose player refused a source or dropped samples in the call, past
the 16 sources or the ten minutes of samples it keeps, cannot be judged: the run fails naming the
bound. Its figure is reported under rule `listener-heard` and waived by that rule, on the
listener's name. The windows a listener heard in a call run to the start of its next.

**Listener quality**:
What the listener judgement or the media measure accepts, `scenario_harness::ListenerQuality`.
What was lost splits into the cut at the start (lost before the first frame taken) and the loss in
the middle (the rest), and the figure shows both, the middle's ratio to what was owed past the
cut, and the longest silence: the longest span in the middle in which the listener was owed audio
and got none, whatever the cause (frames not taken, time closed against the scenario's wish,
windows heard silent or unclear), causes apart by less than a frame one span, a hold or a closing
the scenario asked for no silence. Three judgements, the worst the verdict: the cut, reported up
to 200 ms, degraded to its start window (500 ms), failing past; the longest silence, one hole,
reported up to 200 ms, degraded to 500 ms, failing past; the total lost in the middle by its ratio
alone, once past the 200 ms floor (reported to 1 %, degraded to 5 %, failing past). The total's
milliseconds are judged only on a path that renumbers the frames, where they stand as the
longest silence. A reported figure passes, printed and in the report; a degraded one passes
advisory, under rule `listener-degraded` (`finish_collecting` returns it, and
`collected_finding_gates` says it does not gate); a failure names each figure past its
threshold. A run sets the listener judgement's with `Harness::listener_quality` (one
listener's with `Harness::listener_quality_of`) and the media measure's with
`Harness::measure_quality`, each widening named with its reason and scope (ADR-0079 §12);
`ListenerQuality::NOTHING_LOST` is for a test whose subject is that nothing is lost. The suites
whose relay is simulated hold `Harness::simulated_relay`: the measure accepts nothing, the
listener judgement (`ListenerQuality::SIMULATED_RELAY`) one 20 ms frame at the start, the
callee's first packet, which reaches the relay before its side is stated.

**Media measure**:
What the media rules count rather than gate in a run (ADR-0079 §11): per flow, the packets an
element owed and kept and a sender's media before its description, the flow's own packet time
each, judged against the run's measure quality (`Harness::measure_quality`), whether or not a
party listens on that flow. A flow's cut at the start (`cut-at-start`) and its loss in the middle
(`lost-in-middle`, with its longest silence) are two findings, so a waiver of one never covers
the other, and one naming no kind covers neither. A cut is waived only up to the instant that
justifies it, the first final response of the transaction the test names reaching the system
(`WaiverScope::cut_until_answered`, the harness deriving the instant): a packet that reached
the element after it is judged as any owed. One it fails fails
the run after the media rules' gating findings and before the listener judgement, charged and
waived as its rule (`media-pass-through`, `media-lifetime`) is; one it passes is printed
(`media measure:`) and in the report.
