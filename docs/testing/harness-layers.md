# Test-infrastructure layers — the map

One page on what each test crate provides and which harness to reach for.
The detailed contracts live in each crate's module docs; this is the map, not
the manual. The vocabulary is in [CONTEXT.md](../../CONTEXT.md). How to *drive time* in these harnesses is a separate,
critical guide: [test-clock.md](test-clock.md).

## The stack (bottom-up)

Each layer builds strictly on the ones below it. All of it runs in-process —
no real sockets, no real wall-clock dependence.

| # | Crate | Provides |
|---|-------|----------|
| 1 | `sip-clock` | The one clock seam. `Clock::system()` / `Clock::test_at(0)`; `testkit::{advance_settled, settle, pump}` — the primitives behind every harness `advance()` (`advance_settled` behind the scenario harness's, `pump` behind the replication and failover harnesses'). |
| 2 | `layer-harness` | SIP-agnostic recording substrate: `Recorder`, `RunContext`, `EventSequencer`, `RecordedAnomaly`. Tests record first, assert on the recording (ADR-0004/0006). |
| 3 | `sip-net-testkit` | `SimulatedSignalingNetwork`: the in-process datagram fabric, per-hop transit delay (0 is coerced to 1 ms, see the clock guide), drop and synthetic-reply hooks. `rfc_audit`: every rule of the `rfc-rules` registry, run after the call behind `evaluate_rfc_findings`. |
| 4 | `scenario-harness` | The fluent dialog DSL. `Harness` owns the recording sim net, the paused clock and the RFC gate; `Agent` is a fake UA that fills Via, tags, CSeq and Contact per RFC 3261; `callflow` is the INVITE/180/200/ACK choreography. Default transit is **100 ms**, so traces show `received = sent + 100`. |
| 5 | `b2bua-harness` | A **real `B2buaCore`** as the SUT: `B2buaSut`, `B2buaScene` (alice :5060 / bob :5070 / b2bua :5080), `settle_until`, and the **`assert_fully_reaped` leak oracle** (creations == removals; no call, lock, reaper entry, setup-CANCEL mark or limiter hold left). |
| 6 | `failover-harness` | The full HA stack under one paused clock: a **real `ProxyCore`** and N replicating workers over a simulated replication fabric. Fault, membership and drain primitives, the views ledger, the cluster invariants, the ADR-0055 §13 turn points and `Cluster`, and the [failover sweep](#the-failover-sweep). Transit is 1 ms. |
| 7 | `ha-harness` | The replication engine alone — **no SIP, no router, no rules**. `HaCluster`/`HaNode` with put/delete/crash/reboot/partition, convergence assertions, `ReplReport`. |

Note the crate boundary people trip on: `callflow`/`Harness`/`Agent` live in
`scenario-harness`; **`B2buaScene`, `B2buaSut`, `settle_until`,
`assert_fully_reaped` live in `b2bua-harness`**.

## Which harness do I use?

| You are testing… | Use |
|---|---|
| B2BUA behaviour of one SUT (rules, dialog relay, timers, keepalive, reaping) | `b2bua-harness` — `B2buaScene` for the happy-path frame, hand-rolled `Harness` + `B2buaSut` when the handshake itself is the subject |
| Pure message/dialog choreography with no SUT (harness self-tests, agent idioms) | `scenario-harness` |
| LB proxy behaviour (routing, compliance, stateless contract) | `crates/sip-proxy/tests/` (e.g. `rfc_proxy_compliance.rs`, `stateless_final_response_contract.rs`) — `Harness` + real proxy |
| HA failover with SIP: kill/reboot/partition mid-call, takeover transparency, limiter parity | `failover-harness` |
| Replication-plane correctness in isolation (convergence, split-brain) | `ha-harness` |
| A SUT's HTTP exchanges stated as a program: any request the program does not state fails the run | `http-net-testkit::scripted` — `ScriptedHttpService` bound on the scene's `SimulatedHttpNetwork` (or `RealHttpNetwork`), one `add` per expected conversation, `verdict()` at the end; served through a `RecordingHttpNetwork` built on `Harness::recorder()`, its exchanges join the ladder and `report::http::verdict_anomalies` puts the verdict in the report |
| A call whose parties talk | the canonical call's media variant, `callflow::Call::new(..).with_media()` ([below](#writing-a-new-b2bua-or-failover-test)): each scripted agent's media (`Agent::media`) is bound through the run's media view and judged at `finish` |
| RTP and RTCP a test sends on the harness's recorded fabric | bind each media endpoint as a media bind: a player with `Harness::media_player` (or `media_player_with_rtcp`), watched by the run's ledger of refused sends, a raw endpoint with `Harness::bind_media_peer`, a relay on `Harness::media_element(name).network()` (ADR-0081 §1). The recording keeps one `rtp_trace::MediaRecord` per datagram between two media binds on its media plane (never in the SIP trace or the RFC audit); any other bind's datagrams are SIP. `RunReport::media` queries them by flow, `RunReport::streams` gives one stream view per RTP flow, the ladder draws each stream as one bar, and `Harness::read_streams_with` names the run's telephone-event payload type for its ladder and dump |
| An outside element, from the wire alone, with drawn calls | `callfuzz-loadgen`: [callfuzz.md](callfuzz.md) |
| Real cluster / load / endurance | `crates/loadgen` + `e2e/` (see their READMEs) — out of scope for this doc |

## What is checked automatically vs. what you must assert

Automatic (you cannot opt out, only waive per-rule):

- **RFC hard gate** — `Harness::finish()` runs the audit over the recorded
  trace and panics on any non-waived finding that gates: a non-advisory one,
  or an advisory one of a rule marked `gating_the_sut` charged to the SUT,
  unless the rule is informative on a hop between two SUT parties. A harness
  dropped without `finish()` still gets the gate via the `CseqGate` Drop backstop;
  `FailoverHarness` gates in its own Drop. To take a **peer-side** deviation out
  of the gate, waive it (see the [cookbook](#cookbook)); a waiver without a
  party covers simulated parties only, so a finding charged to the SUT stays
  gated unless a waiver names the SUT's lane, and `finish()` counts and prints
  every such waived SUT finding. See the default test requirements in
  [CLAUDE.md](../../CLAUDE.md), which forbid waiving a finding the SUT caused
  unless it is an accepted deviation.
  `failover-harness` also explains `response-destination` on a response the
  proxy sends to an owner of its call past the Via (ADR-0055 §8) in two cases:
  the proxy did not hold the owner the Via names when it sent the response, or
  the response is a dialling INVITE's, bound for the primary. The same response
  explains an `rport-echo` finding at its taker. At its Drop the
  worker binds, a dual-face proxy's faces and a proxy pair's instances are
  judged by `response-destination`, `rport-echo` and `update-491-without-a-body`,
  each decided at one node, and by `ack-preserves-invite-route` and
  `rung-byte-identical`, which compare two messages of one transaction and read
  the workers as one sender. Two of their findings are explained: a worker's answers to
  two copies of a health probe differ in its health (ADR-0050 §2), and the ACK of a
  refused INVITE this worker never sent and holds nothing of (ADR-0055 §12). No other rule
  judges them there, the other `gating_the_sut` ones included, for a takeover
  or a second face leaves each with part of a dialog. It adds one narrower scope for the **window table** of
  [ADR-0055](../adr/0055-services-are-ha-blind.md) §11, the only SUT-side
  deviations an incident may cause: a test strikes the incident it causes
  (`FailoverHarness::strike(incident)`), and the rows of that incident open
  their RFC windows and dialog-verdict waivers on the messages captured from
  then on. The run's measured tier decides, when the harness drops, which of
  the rows that fired it accepts: none in the Guaranteed tier. What they
  accepted is listed in `accepted_rfc_deviations()` and `fired_rows()`, each
  with its row, and in the unified report as advisory; the rule keeps gating
  on establishment and on every fault-free run. A test never picks a window:
  a SUT-side deviation no row declares is a bug to fix, never a window. A
  party that plays a broken peer by construction opts out with
  `allow_rfc_violation(rule, justification)`, the justification recorded.
- **Dialog table** — every simulated UA keeps an RFC 3261 §12 dialog table
  (`scenario_harness::dialogs`, whose module doc lists the verdicts). An
  in-dialog request on no dialog it holds, on an ended dialog, or with a
  CSeq that goes backwards or skips is a verdict: a scripted `receive` fails
  at once with a `StepError::Dialog`, the actor answers it 481 (500, 491) on
  its own, and `finish()` fails on it. A request that crosses an end of its
  dialog is answered 481 and fails only on a rule it breaks on the dialog
  before that end (the module doc says when it crosses): on any run, the
  UA's own non-2xx final before the peer showed it saw it; on a fabric that
  runs a loss model, also a non-2xx final or a BYE of either side, the
  request a retransmission whose first copy the run's recording shows lost
  and sent before its sender sent that end itself, or at an instant no
  later than its sender read the UA's end from its socket. On such a
  fabric, a CSeq gone backwards that the recorded loss of a first copy of
  that same transaction explains, or skipping over numbers all recorded
  lost on their way to the UA, is answered as ever (500, taken) and is no
  finding. A test that sends such a message on
  purpose waives the `dialog-…` rule on the receiving UA
  (`h.waive(WaiverScope::rule(DIALOG_UNKNOWN, why).on_party("alice"))`); a
  dialog waiver naming no UA covers nothing.
- **Media rules** — a run that recorded media (its endpoints bound through
  a `Harness::media_element` or `bind_media_peer`) is checked at `finish()`,
  and in the Drop backstop of a run that never reaches it, by
  `rtp-rules`: inside each flow, and against the descriptions its SIP carried
  ([ADR-0082](../adr/0082-the-media-rules-gate-a-run-and-screen-a-capture.md)).
  A gating finding fails the run, charged to the packet's source; a party that
  breaks a media rule on purpose waives it like a SIP rule
  (`h.waive(WaiverScope::rule("media-sequence", why).on_party("mallory"))`).
  The checks are exact on the paused clock; a real-clock run sets
  `Harness::media_tolerance(Tolerance::CAPTURE)`. `RunReport::media_findings`
  lists every finding, notes included. Each bind made through a
  `media_element(name)`'s network is a port of that element, which does not
  touch RTP: the scene states its pairs (`MediaElement::pair`), every copy
  out of a port must equal a packet that reached its pair, a finding the
  copy alone shows is charged to the element's name, and
  `RunReport::media_forwarding` counts each hop in.
- **Model invariants** — every harness B2BUA (`B2buaConfig::model_invariants`,
  on by default in debug builds) checks the call record at the end of each
  turn against the list in `b2bua::rules::model_invariants` and panics with
  the invariant's name, the turn and the call's dump on a violation.
- **Rule coverage** — `finish()` writes one TSV row per RFC rule the run
  exercised (`test, rule, occasions, decided, hits, waived`) under
  `<target>/rule-coverage/`, one file per test, from
  `sip_net_testkit::evaluate_rfc_audit`'s per-rule population, after a
  `# run=<nextest run id>\texe=<test binary>` header. `waived` names whose
  findings of the rule a waiver covered in that run (`-`, `sut`, `simulated`,
  `sut+simulated`).
- **Failure dump** — on any panic before `finish()` returns, gate failures
  included, the harness prints the failure dump to stderr
  ([Reading a failure](#reading-a-failure)). Read it before adding
  instrumentation.
- **Failure artifacts** (env-gated) — with `SCENARIO_ARTIFACT_DIR=<dir>` set, a
  harness dropped without `finish()` (panic unwind, a finish-time gate failure,
  or a forgotten `finish`) writes the full SVG/HTML/text ladders under
  `<dir>/<name>/`, FAIL-bannered and carrying the panic message. Unset ⇒ off,
  so CI stays artifact-free. `Harness::snapshot_report(&self)` renders the same
  report from a live harness without consuming it.
- **Passing-run traces** (env-gated) — with `SCENARIO_TRACE_DIR=<dir>` set,
  `finish()` writes the run's global text ladder (every message whole, in time
  order) to `<dir>/<name>.global.txt`. Unset ⇒ off. For a manual audit of what
  the gates passed.

NOT automatic (deliberately — timeout/reap/stall fixtures would false-fail):

- **Leak / termination checks.** The structural close anomalies
  (`inFlightImbalance`, `queueLeak`) do not gate. A call left un-terminated is
  invisible to `Harness::finish()` unless it also violated an RFC rule.
  `B2buaScene::finish()` runs `B2buaSut::assert_fully_reaped()` for you; a test on a bare `Harness`
  asserts it explicitly (single-SUT), or `assert_call_fully_over` /
  `assert_call_fully_released` in failover tests. Drain async teardown first
  with `settle_until`. `B2buaScene::finish()` waits through
  `Harness::serve_parties_until`: every UA the harness bound keeps serving
  its transactions (answers a request copy, re-ACKs a repeated final) until
  the SUT is reaped, within 1 s, or, on a fabric with a loss model
  (`with_transit_delay_and_send_fate`), also sends what its own timers owe,
  until the parties' side is quiet for T2 + T1, within 66·T1.

## The actor parties

The reactive actor (`scenario_harness::actor`) plays each party as an RFC 3261
UA over UDP, with its transactions' retransmissions: every request but ACK
goes again until it is answered (an INVITE on Timer A until any response, any
other request on Timer E until its final), and every final to an INVITE goes
again until its ACK, each given up at 64·T1 (`actor/client_retransmit.rs`, the
ladders in `absorption`). A party that plays a peer that never retransmits
opts out by name: `Agent::silence_retransmissions()`.

**Clean end.** A test whose fault may make the SUT end the call arms
`CallCtx::accept_clean_ends()` when the fault strikes. From then on, a party
the SUT ends cleanly (a non-2xx final to her establishing INVITE, a BYE she
answers 200) drops her remaining goals; once the caller is ended so, the call
is, and the verdict records it (`Observation::EndedCleanly`). A request left
without its final or a dialog left open still fails the call.

**Lost datagrams.** The goals and endings read the datagrams the call's loss
model dropped (`CallCtx::loss_notes`): a 2xx lost on its way to the caller,
sent before any final to her CANCEL (arrived or itself lost), crossed the
CANCEL; a lost provisional sent unreliably stands for her ringing, a
reliable one being recovered by its retransmission. On a load call they are
read from the call's loss-fact store, where a held unreliable provisional
reads as lost; on a
harness fabric with a loss model, `Harness::note_losses` notes each
`SendLost` the recording shows to or from a party of the call, ordered
against the responses delivered to that party before it and, for a datagram
lost on its way to the party, those sent to it before it and not lost.

## The failover sweep

`failover-harness::sweep` is the in-process proof of
[ADR-0055](../adr/0055-services-are-ha-blind.md) §11, in a lane of its own:
`just sweep` (nextest profile `sweep`), on the paused clock, one test per
shape, incident and sync level (`failover_sweep::<shape>::<level>::<incident>`).
A test past 30 s or a lane adding minutes to `just test` keeps it out of the
default lane: the upstream sweep alone is about an hour of CPU.

- **Shapes.** A catalogue of call shapes (`sweep::catalogue`), each a
  `SweepShape`: how the cluster decides the call and what the actor parties
  play. A consumer adds its own shapes with `failover_sweep!` and a ratchet
  of its own, nothing else.
- **Turn points.** Every turn the call takes at its primary, numbered from 1,
  split into three sub-points (`TurnPoint`): `Logged` (the write handed to
  replication), `Left` (the turn's effects sent) and `Applied` (the write
  applied at the backup; only for a turn that wrote). The harness holds the
  turn at the armed sub-point until the incident struck (`turn_points`).
- **Silences.** The quiet sweep (`quiet_sweep!`, in the same lane) cuts each
  shape in its silences instead, and also judges how late a message comes
  ([ADR-0089](../adr/0089-a-quiet-call-over-a-connection-survives-a-loss.md)).
  Its cells are named `<shape>/quiet/<incident>/q<k>-<n>ms`, or `t<k>-<point>`
  at the turn that ends a silence.
- **Incidents.** `failover_harness::Incident`: primary killed, primary
  killed unannounced (the proxy's probe reads it dead 2 s later, its endpoint
  reads not ready 40 s later and leaves the slice 5 min later), primary rebooted (restarted at a new address
  1 s later, readmitted once ready, it reclaims its calls), backup killed,
  split, split healed, stalled then killed, unbacked then killed. A cell is
  named `<shape>/<level>/<incident>/t<k>-<point>`.
- **Verdict.** Every cell requires no leak on any node or in the limiter, an
  RFC-clean call the parties judge as their play declares, and one CDR, or
  two when the primary dies. The cell strikes its incident on the harness and
  is given the incident's rows of the window table (`failover_harness::windows`:
  RFC windows, dialog-verdict waivers, party outcomes, the clean-end goal
  drop, CDR counts); its measured tier (`windows::tier`) decides which of the
  rows that fired it accepts. A Guaranteed cell fires none, and the evidence
  rule ends none of its calls (no shape sends what can still end one, a
  re-INVITE a proxy refuses after the kill: ADR-0055 §11). Each row names an upstream witness cell that
  must fire it.
- **Ratchet.** `failover-sweep.ratchet` beside the crate's manifest (and a
  consumer's own) lists the cells that fail today, each with the ADR-0055
  section that owns its correction and its cause, and each test's count of
  Guaranteed cells (`sweep::Ratchet`). A test fails on a failing cell the
  ratchet does not list, on a listed cell that passes and on a Guaranteed
  count other than the listed one, so the list only shrinks. An empty list of
  cells is the steady state.
- **Report.** Each test writes what its cells measured to
  `target/sweep-report/<test>.json`; `just sweep-report` adds them into counts
  per row and per tier, and lists the failing Guaranteed cells. It gates
  nothing.

## Writing a new b2bua or failover test

Do NOT hand-roll the INVITE/180/200/ACK dance, it lives once in
`scenario_harness::callflow`. Single-SUT b2bua test: use `B2buaScene::new(name)`
(alice :5060 / bob :5070 / b2bua :5080, routes to bob) then `scene.establish()`
→ interesting part → `scene.hangup(&mut dialog)` → `scene.finish()` (the
reaped check runs there); for a non-default decision use
`B2buaScene::with_b2bua(name, |bob_port| …builder…)`.
HA failover test: `scenario_harness::callflow::establish(&alice,&bob,proxy.addr())`
(or `Call::new(..).no_ring()` for the 200-only variant) and `hangup` for teardown.
ONLY for the uninterrupted happy-path setup, any dance that asserts on the 18x,
reads the relayed cookie/SDP, or injects a crash/partition mid-handshake stays
hand-rolled (those are the subject of the test). When unsure, hand-roll it.

The canonical call sends no media: a test that does not ask binds no media
endpoint, opens no media channel and leaves the same report. A test that wants
media asks with one word, `Call::new(..).with_media()` (`B2buaScene::call()`
is that builder on the scene's parties; a test of a B2BUA anchored on a relay
uses it by default):

```rust
let s = B2buaScene::new("my-media-test").await;
let mut dialog = s.call().with_media().establish().await;
// ... the interesting part, between the answer and the BYE ...
s.hangup(&mut dialog).await;
s.finish().await;
```

Each party binds its media through the run's media view (an even RTP port of
its address from 16384 up), states it in its description (PCMU and telephone
events, its direction always stated), and says its own clip (alice's, bob's,
charlie's reference clip, by its name, else the first free one: three agents
with media at most in a run) to the address the description it received
states: the callee from its answer's send, the caller from the answer's
receipt (RFC 3264 §8.3.2). An answer that closes its direction stops its
sender at `answer()`, before the 200 leaves. Media runs on the paused clock
only: a bind on a clock that is not paused is refused with a message that says
so, unless the run's media goes outside the recording. A run whose relay is
another process on real sockets calls `Harness::media_outside()` before its
first media bind: each agent's media and each player then binds on the
recording's outside view, every datagram it sends or takes is a media record
(its sends in flight for good, the relay's copies arrivals of their own), and
an agent's media binds on the wall clock, with `media_tolerance(Tolerance::CAPTURE)`.
The media rules judge each party's sends and arrivals against the recorded
signalling there; the relay is no element of the run, so what it forwards is
not judged (ADR-0082 §7, §8). `hangup` first lets the call go on until each listener heard one clip of
its speaker, then sends the BYE: each party stops talking where the BYE is
sighted, whatever verb takes it, its sender at the send and its taker at the
receipt. A BYE ends a party's media only when it names the party's own
dialog (Call-ID and both tags): a dropped fork's leaves it talking. The
non-2xx final of an INVITE no 2xx confirmed ends it too, so an early dialog
with media ends at its 487. Datagrams still in flight toward a media bind that a party or an
element released, sent while that bind lived or within the grace after its
release (one hop of the fabric plus 20 ms,
`sip_net_testkit::media::release_grace_ms`), are recorded as released, not as
undeliverable (ADR-0081 §3), so a BYE sent by hand with media running passes
too.

`finish` then asserts, unasked: the listener judgement of each party, no
player met a refused send it did not declare (`AgentMedia::declare_refused`
for an agent, `Harness::declare_refused(name, n)` for a player bound with
`media_player`, whose name is refused when the run already gives it), and the
media rules over every hop, a relay being an element with its pairs. The
judgement reads what a listener heard in windows of 400 ms against the
reference clips: a window of another clip, the listener's own included, fails
the run at once. It then measures in milliseconds what the listener lost of
what its speaker owed it by the listener's hang-up, less the media path's
latency (read off the trace). The speaker owes every span the test let it
speak (it says a clip, the test did not silence it, the listener did not hold
the call, an exchange is in force); a hold owes nothing from `hold()` until
the exchange that resumes is in force for the holder, and a call begun held
owes nothing from its first offer. Lost is the audio
frames the speaker sent and the listener never took, both read off the media
trace (a telephone event's packets are no audio frame, a frame taken twice
counts once), the windows heard silent or unclear, and the time the
descriptions closed the speaker against the test's wish, the figure naming
what closed it. The figure splits it into the cut at the start and the loss
in the middle, with the middle's ratio to what was owed and the longest
silence. Each is judged on its own, the worst the verdict: the cut up to
500 ms (the start window), the longest silence up to 500 ms, and the total in
the middle by its ratio alone, up to 5 %, once past 200 ms, pass; up to 200 ms
(and 1 %) `finish` prints the figure, beyond it prints it marked `degraded`; a
failure names each figure past its threshold. The longest silence is the
longest span of the middle in which the listener got nothing it was owed,
whatever the cause, causes apart by less than a frame one span.
`h.listener_quality(..)` sets other thresholds
(`ListenerQuality { reported_up_to, fails_past, start_window, .. }`,
`ListenerQuality::NOTHING_LOST`), and `h.measure_quality(..)` those of the media
measure: per flow, what a relay owed and kept and a party's media before its
description, whether or not anybody listens there (ADR-0082 §11); a flow it
fails fails the run after the media rules' gating findings and before the
listener judgement, one it passes is printed (`media measure:`). A
speaker that owed under 2 s in its call is too short to judge, which fails
unless the test declared it (`AgentMedia::expect_no_judgement`); one the
descriptions in force never let send fails with what they state, unless it
owed nothing. A listener whose player refused a source or dropped samples in
the call (past the 16 sources or the ten minutes of samples a player keeps)
cannot be judged: the run fails naming the bound. A test whose subject is a
lossy element waives the judgement like a rule:
`h.waive(WaiverScope::rule("listener-heard", why).on_party("alice"))`. A
later call of the same parties restarts each stream and is judged on its own.
A wrapper that closes through `Harness::media_gate_failure` meets the same
judgement, and so does a run dropped without `finish` (its Drop backstop).
The report lists each listener's figure under rule `listener-heard`, a
degradation under `listener-degraded`; `finish_collecting` returns each
undeclared refused send (rule `refused-send`) and each failing judgement as a
gating finding, and each degradation as an advisory one that
`scenario_harness::collected_finding_gates` says does not gate. `offer()` and
`answer()` are refused with `with_media()`. A hand-rolled handshake drives
the same verbs one by one (`take_offer`, `answer`, `answered`, `take_answer`,
`hears`), as `Call::establish` does.

## Cookbook

The agent verbs a test reaches for most, each in a few lines.

**Receive a request, or fail with a step error** (`receive` panics on the
same error):

```rust
let mut uas = bob.try_receive("INVITE").await?; // Err(StepError::…) names what came instead
uas.respond(180, "Ringing").await;
```

**Expect nothing for a window**: advance the paused clock, then nothing is
queued. (`try_receive` on silence is `Err(StepError::Timeout { .. })` after
the receive bound.)

```rust
h.advance(Duration::from_secs(2)).await;
assert!(bob.take_queued().await.is_none(), "bob hears nothing");
```

**PRACK a reliable provisional** on the early dialog, with an explicit `RAck`
(`<RSeq> <CSeq> INVITE`, RFC 3262 §7.2):

```rust
call.expect(180).await;                                  // reliable, RSeq 1
let mut prack = call.send_request(InDialogMethod::Prack).with_rack("1 1 INVITE").send().await;
bob.receive("PRACK").await.respond(200, "OK").await;
prack.expect(200).await;
```

**Waive a deliberate deviation** on the party that commits it. A waiver
without `.on_party(..)` (`allow_violation`, `WaiverScope::rule` alone)
covers simulated parties only; a finding charged to the SUT needs a waiver
naming the SUT's lane, with the reason it is accepted:

```rust
h.waive(WaiverScope::rule("cseq-in-dialog-order", "alice reuses a CSeq on purpose").on_party("alice"));
h.waive(WaiverScope::rule(rule, why).on_party("alice").at_position(12)); // one message only
```

**Send a request a UA's dialog table refuses** (an unknown tag, an ended
dialog, a CSeq going backwards or skipping): opt in on the receiving UA with
the `dialog-…` rule.

```rust
use scenario_harness::dialogs::DIALOG_UNKNOWN; // also DIALOG_ENDED, DIALOG_CSEQ_BACKWARDS, DIALOG_CSEQ_SKIP
h.waive(WaiverScope::rule(DIALOG_UNKNOWN, "bob's BYE names a foreign tag").on_party("alice"));
```

**Answer from a fork that sent no provisional** (RFC 3261 §13.2.2.4): mint
the winner's tag, then send the 2xx.

```rust
let mut uas = bob.receive("INVITE").await;
let tag = uas.answer_unrung();
uas.respond(200, "OK").with_sdp(ANSWER).send().await;
```

**Drive a party's media** in a call with media (`agent.media()`): each verb
acts from now, each expectation judges what the party heard since its last
expectation or the last exchange it took part in. A party the test silenced
from before its call never spoke, and its listener is judged to hear no audio.
An event is heard a transit after it is sent: advance the clock between.

```rust
s.h.advance(Duration::from_secs(2)).await;       // a clip's worth
s.alice.media().expect_heard(ClipName::Bob);
callflow::hold(&mut dialog, &s.bob).await;       // a=sendonly, bob answers a=recvonly and stops
s.h.advance(Duration::from_secs(2)).await;
s.alice.media().expect_silence();
callflow::resume(&mut dialog, &s.bob).await;     // a=sendrecv both ways
s.alice.media().event(5, Duration::from_millis(100)); // RFC 4733, then the clip goes on
s.h.advance(Duration::from_secs(1)).await;       // the event, its end and a transit
s.bob.media().expect_event(5);
s.bob.media().silence();                         // also: say(), say_clip(clip), restart(), stop()
```

**Take addresses from the harness** instead of picking ports:

```rust
let carol = h.agent_auto("carol").await;   // bound on h.next_addr()
let lb = h.next_addr();                    // a fresh address for a SUT bind
```

**Read a failure**: see [Reading a failure](#reading-a-failure); the first
line says why.

## Reading a failure

A failing harness test says why in the first line of its panic message, and
the failure dump on stderr opens with the same line:

- **A step** names the party, what it expected and what it got, then the
  step's ordinal among the run's waits and the test line that awaited it:
  `alice expected 481, got 200 OK at step 7 (expect at tests/it/foo.rs:42)`.
- **A timeout** names the awaited message and its dialog: a response by its
  status and request (`alice timed out after 5s waiting for a 200 to BYE
  CSeq 3 (Call-ID c, From-tag a1, To-tag b1)`), a request by its method and
  the dialogs the UA holds, the ones it should name.
- **The RFC audit gate** says so apart from an assertion: `red because RFC
  audit rule <id> fired (charged to <party>) at message #<n> (<sender> →
  <receiver>  <first line>)`, then one line per finding. The `#n` is the
  message's position in the audit's view, the index a
  `WaiverScope::at_position` takes. Do not flip an `expect` to see what the SUT
  did: the dump's ladder and trace already show it.
- **A dialog-table verdict** reads `red because dialog rule <rule> fired on
  <ua>: <request> …`.
- **A model invariant** a B2BUA turn broke reads `model invariant <name>
  violated after <turn>: <detail>`, the call's record following. The
  dispatcher isolates that turn's panic, so the scenario may fail later on
  something else (a timeout): the dump then leads with `red because model
  invariant …` and puts the scenario's own failure on a `then:` line.
  `finish()` fails on it too.

The dump follows, in this order:

1. `══ FAILED '<name>': <digest> ══` — the line above.
2. **wire ladder** — every recorded message, sender → receiver, relative time.
   When the run recorded media, a **media** section follows: each RTP
   stream with its count of each fate and its events, then every media packet
   sent within 100 ms of the instant the run failed (header fields, payload
   hash, fate).
3. **SUT trace per call** — each sampled call's trace-plane facts (ADR-0026),
   grouped per call, one line each: `sip.in`/`sip.out` with the message's
   first line, `rule.fired`, `rule.lifecycle`, `rule.transition`,
   `call.transition`, `limiter`, `http.*`. Any trace kind a SUT adds (timer
   arm/cancel/fire facts) appears here with no harness change. Bounded: the
   last 8 calls, the last 80 facts of each.
4. **What each SUT adds** (`FailureView`): for a B2BUA, the timer ledger of
   every live call — id, deadline relative to now, leg.
5. **UA dialog tables** — each simulated UA's dialogs (Call-ID, local and
   remote tag, state, last remote CSeq) and the verdicts it recorded.
6. **SUT log** — the tail of the lifecycle log lines (the last 200).

`scenario_harness::expect_failure` runs a scenario expected to fail and
returns its panic message and dump: the seam a test of the failure output
uses.
