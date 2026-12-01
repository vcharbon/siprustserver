# E2E test-management vocabulary

Full definitions of the terms [CONTEXT.md](../../CONTEXT.md) indexes under "E2E test-management vocabulary".

The language of the authored end-to-end documents (Test cases, Check sets,
Endpoint configs) and the cell result record a campaign cell writes. See
[ADR-0018](../../docs/adr/0018-e2e-test-management-architecture.md)
(architecture) and [ADR-0019](../../docs/adr/0019-e2e-check-model-and-anchors.md)
(checks/anchors). It keeps apart *what the call does* (Callflow shape), *where
the endpoints live* (Endpoint config) and *what data fills the call* (Test
case), and labels each run with the topology it ran under (Infra shape).

**Callflow shape**:
A compiled-Rust, registered message-sequence template (basic call, re-routing,
re-routing + PRACK) parameterised over a declared **input-data schema** and the
**checks** it supports. Built on the fluent `Harness`/`Agent` DSL. Selected, not
authored; a new shape is Rust + redeploy. Per ADR-0021 a shape is declared
exactly once, as a **Shape descriptor** in the unified open `ShapeRegistry`
(`e2e-model`), and may carry a **load body** (see
[Loadgen fusion vocabulary](loadgen-fusion.md)).
_Avoid_: "scenario" (overloaded: the Rust `Scenario` struct, the JSON
**Test case**, and loadgen's `--scenario` selector all collide; a registered shape
is a **shape**); "framework".

**Infra shape**:
The label naming the topology and clock a run was under: **fake** (Alice/Bob*,
LB and b2bua all in-process on `SimulatedSignalingNetwork`, paused clock) or
**real** (Alice/Bob* are real-socket **Test Agents**, the **SUT** is an external
kind cluster, wall clock). An **Endpoint config** carries it as `infraShape`, a
cell result as `cell.infra`.
_Avoid_: "topology"/"network" unqualified (the latter is the `SignalingNetwork`
trait).

**Test Agent**:
A scenario-driven UA the framework controls (Alice, Bob1, Bob2), a simulated
endpoint under a fake **Infra shape**, a real UDP socket under a real one.
_Avoid_: "client"/"UA"/"endpoint" unqualified.

**SUT** (system under test):
What the **Test Agents** exercise (the LSBC LB + b2bua), spawned in-process on
the sim fabric under a fake **Infra shape**, an external kind ip:port under a real
one. Never scenario-driven. The **LB is the sole boundary in BOTH directions**:
Test Agents reach the SUT only via the LB VIP (a-leg in), and the SUT reaches Test
Agents only *back through the LB* (b-leg out, `B2BUA_OUTBOUND_PROXY` = LB VIP),
**never pod-direct**. So in the real shape Alice/Bob must be reachable *from the LB
alone*; a b2bua contacting Bob directly is the known NAT-failure mode this
invariant exists to forbid (see the `force-b-leg-through-lb-proxy` finding).
"Fully fake" / "fully real" name the two ends of this.

**Test case** (a.k.a. **test data**):
A committed JSON file = input data (From/To/R-URI, timers, specific header
content) + **checks** + the **list of compatible Callflow shapes** it can drive
(validated against each shape's declared input schema at load). Per ADR-0021 the same document also feeds the load
fleet (attached to a mix entry via `--case` / `case=`), optionally carrying a
**binding pool** and `allowViolations`.
_Avoid_: "scenario" (the overloaded word; loadgen's `--scenario`
flag selects a registered **shape** by id, never a Test case).

**Endpoint config**:
A JSON file binding logical roles (alice, bob, charlie, lb…) to concrete
addresses, plus the agent recv-timeout and an optional egress policy, labelled
with the **Infra shape** it addresses. The load generator reads it
(`--endpoint-config`).

**Check**:
A declared assertion in a **Test case** / **Check set**, evaluated **post-call
over the recorded trace by the same engine as the 77 RFC rules**. A check is a
*parameterised audit rule contributed by the JSON*, surfaced as a verdict/anomaly
in the report exactly like an RFC finding, and identical across fake & real Infra
shapes. Checks are declarative and cannot influence the flow (no live Bob-side
branching). A check keys off a `<agent>.<anchor>` (**Message anchor**) and asserts
over a field: **URI-bearing headers** (From/To/PAI/PPI/R-URI/Diversion[]/Contact[])
expose typed helpers `.userInfo/.host/.port/.displayName/.tag/.param(x)`; **any
other header** gets `.present/.absent/.regex`; the **payload** gets `.body.regex`;
and the **transport source/dest** (`source.ip/.port`,
`dest.ip/.port`, read from the recorded `from`/`to` `SocketAddr`) is assertable too,
so a Test case *may optionally* verify which IP a message came from (e.g. b-leg
source == LB VIP), a capability, never a forced/default check. Values may bind a
Test-case input (`${input.from}`) or an Infra value (`${infra.lbVip}`).
_Avoid_: a separate live-assertion path in the Callflow shape (rejected; one path keeps
fake/real uniform and reuses the audit engine).

**Message anchor**:
A name from a **canonical, project-wide vocabulary** (`initialInvite`, `reInvite`,
`firstProvisional`, `answer`, `ack`, `bye`, `refer`, …) that a **Callflow shape**
*publishes* for each message it produces. Checks bind to `<agent>.<anchor>` rather
than a step index, so a **Check set** is portable across every shape that publishes
the anchors it references (validated at load; a referenced-but-unpublished anchor
is a compatibility error).
_Avoid_: per-shape free-string anchors (drift), raw `{method, nth}` selectors
(fragile).

**Check set**:
A committed, reusable JSON bundle of **checks** keyed by **Message anchor** (e.g.
`loadgen-invite-identity` = From-tag and Max-Forwards assertions on `initialInvite`).
Referenced by name from any **Test case** whose shape publishes the needed anchors,
so "verify the identity headers" is authored once and shared everywhere.
_Avoid_: re-authoring the same identity checks inline per Test case.

**Explanation** (`rfc_rules::loss`):
The answer to one question of whether a recorded loss explains a finding: a side's
own request refused, an owed final lost or answered 481, a peer's message charged at
its taker, an owed ACK or PRACK missing, a relayed refusal. It answers explained, not
explained, or can't tell from this vantage; can't tell keeps the excuse the recorded
loss alone gives. A rule never reads loss; a consumer asks the explanation. ADR-0071.
_Avoid_: excuse (a judge's own predicate), waiver (a test's declared tolerance).

**Loss-fact view** (`rfc_rules::loss::LossFacts`):
What a lane's provider records beside the message view: per message any copy of which
was lost or held, every copy its record shows, with the copy's fate, record and order.
The recording provides it on functional and fuzz runs and on sampled load audits; the
capture census provides none. Only the **Explanations** read it.
_Avoid_: drops, loss notes.

**Loss-fact store** (`loadgen::loss_store`):
A load call's one provider of loss facts, sampled or not: fed by the load generator's
mux taps, it keeps per message any copy of which was lost or held every copy its
endpoints sent or took, a held copy apart from a lost one, and the departures that say
whether a request reached the peer ahead of its UA's own final. Its size follows the
call's dialogs, losses and holds, never its datagrams; the settlement frees it last.
The actors' lost datagrams and the dialog judges' departure fact are read from it; it
tells the outcome record's loss facts each copy as the copy is lost. ADR-0071 §4.
_Avoid_: loss notes, departure log.

**Loss vantage** (`scenario_harness::dialogs::LossVantage`):
One UA's view of its lane's loss facts, which its dialog table asks the **Explanations**
through as it judges: the recording on a lossy functional or fuzz run, the
**Loss-fact store** on a load call. A message no loss touched is named by its **place**
in the provider's order: an event's sequence number in the recording; on the store, the
place a copy's arrival took, which the delivered copy carries (`UdpPacket::place`), or
the place the UA's own send takes (`LossStore::place`). ADR-0071 §7.
_Avoid_: lost-on-the-way, sent-before-end.

**Relayed finding** (`rfc_rules::Finding::relayed`):
A finding whose emitter forwarded the behaviour rather than originating it, which a rule
states only on the wire evidence its view carries. The live
audit drops it; the capture census keeps it, flagged, and counts it apart from the
originated hits. ADR-0072 §1.
_Avoid_: forwarded violation (a **Relayed onward** pair).

**Relayed onward** (`sip_pcap::rfc::relay`):
A capture hit of a relayable rule paired with the same rule's hit on another leg of the call
group, inside the copy's transaction: the platform carried a party's violation on. A replay
document states the pair as a `sut` entry that `relays` the party's, which cancels the system
under test's finding where the run holds the party's finding of the rule, cancelled. Capture
only. The census line "relayed onward M" counts every relayed hit, a rule's own **Relayed
finding** included. ADR-0072 §3.

**Repeat mark** (`rfc_rules::Msg::repeat`):
The adapter's statement that a message repeats an earlier one, which opens no obligation and
may meet one. Live, it is the absorption seam's byte test: the same bytes as any the bind noted
under the transaction key, with no time bound and never on a 1xx. In a capture, it is the
same datagram between the same ends within 32 s of the earliest copy, a 100 Trying and a
reliable 1xx included. ADR-0072 §4.
_Avoid_: retransmission (a rung of a ladder), duplicate (a capture-stack copy).
