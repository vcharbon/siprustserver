# The rig

Full definitions of the terms [CONTEXT.md](../../CONTEXT.md) indexes under "The rig".

The language of siprig, the pluggable base of the capture replay, the campaign runner, their
store and their site ([ADR-0060](../../docs/adr/0060-the-rig-is-a-pluggable-base.md), contracts
in its [appendix](../../docs/adr/appendix/0060-the-rig-is-a-pluggable-base.md)): the three
levels, the three scopes, the plug-ins found on the rig path, how a cell is decided, and how a
rule reads a call.

## Levels

**Rig** (siprig):
The capture replay, the campaign runner, their store and their site, as one tool. A product
extends it with a pack, a lab with a workspace, through one contract.
_Avoid_: "testkit" (the `*-testkit` crates are test doubles of one layer), "flow viewer",
"tools".

**Base**:
What this repository holds of the rig: the cut engine, the replay library and its plain binary,
the campaign runner, the store, the site, the lane model, the lifecycle, the minimal case form,
the image kit and the reference pack.

**Pack**:
One product's content for the rig, shipped in its image built from the base image: its
comparison and cut rules, its backend double, its part schemas, collectors, judges and
operations, its provisioning, its case sources and its binaries. `pack.toml` is its manifest.

**Test bed**:
One workspace of the rig and the lab it drives, owned by whoever runs the lab. It builds
nothing. What a test bed can define (lanes, part files, tags, named campaigns, collection levels,
its own plug-ins and cases), a pack can define the same way. `rig.toml` is its file.

**Reference pack**:
The pack this repository ships to exercise every seam: one sample per plug-in kind, a call from
alice to bob, one capture recorded here. It has no provisioning and no test value.

**Rig path**:
The pack, then the workspace, where manifests are found. Each entry holds `collectors/`,
`judges/`, `operations/` and `parts/`. A name defined twice is refused, naming both files.
_Avoid_: the HA tooling's **search path**, which is that runner's.

**Workspace**:
The one directory (`SIPRIG_WORKSPACE`) holding every root and the database the rig uses, by
fixed subdirectory names, configured by its one `rig.toml` at its root
(`ts/workspace/src/layout.ts`).

**Prebuilt install**:
An install that takes its Rust binaries from `SIPRIG_BIN_DIR` and never runs cargo, such as
the base image.

**Not available in this install**:
What a feature says, naming the tool, where an optional host tool it execs is missing from
`PATH`. It never fails on a spawn error.

## Scopes

**Scope**:
A job, a batch or a cell. A collector, a judge and a verification each belong to one.
_Avoid_: "lane scope" (a job-scope collector runs once per part instance of the job's lanes),
"run scope".

**Job**:
One launched replay or campaign, the widest scope. A replay and a campaign go through one
lifecycle. The run rows of a capture replay are not a scope; its job is.

**Batch**:
The cells a lane runs between a stand and a drain. On a simulated lane it is the cells the
lane's driver runs in one pass: nothing is stood, and batch collectors still bracket it.

## Plug-ins

**Collector**:
A plug-in that reads the lab around a scope: `collect`, and optionally `open` before the scope
and `close` after it, sharing one state directory. `close` always runs, is idempotent and
restores what the collector changed. It may return records, answer verifications, attach files,
add keys to a cell, hold named locks and run `after` other collectors. A cell-scope collector
may state a delay and then runs that long after the cell ended, the lane not held.
_Avoid_: "gatherer", "hook", "probe" (an operation's recovery proof).

**Required collector**:
A collector no collection level and no lane switches off. A case claiming on a lane where it
cannot run refuses the batch before any call.

**Collection level**:
A named set of collector defaults (`always`, `on-failure`, `on-demand`, `never`) the workspace
file defines and a job is launched with.

**Judge**:
A plug-in that answers for the cells of a scope from their claims and their records: called once
per scope with every cell and the unclaimed and ambiguous records, it answers verification and
attachment lines. A TypeScript module or an executable.

**Operation**:
A plug-in that changes the lab: `inject`, `heal` and optionally `probe`, under the rules of the
HA tooling's incidents (ADR-0049 §2) in its own format. A named campaign lists operations as its
`setup`, a case names one as a step of its call, a lane file binds the name a case asks for.
_Avoid_: a case's own heal time (the wait a lane holds after a disruptive case).

**Part**:
A named property of a lane beyond its SIP target, the clock, the backend mode, the pacing and the
tags: a file `targets/<kind>/<name>.toml` several lanes may name, validated against a schema a
pack or a workspace declares. A lane's capabilities derive from its parts.

**Target** (lane), **element**:
What a lane's cells run through, as its file's `[target]` states it: an ordered chain of
elements, the caller's side first, each with an address per side, whether media crosses it and
how a call's legs are joined across it (its Call-ID kept or replaced), and the hosts or fixed
addresses the rig's endpoints bind at its two ends. It carries media where one element does.
The runner runs a chain of one.

**Planes**:
What a case injects around a lane's target: its signalling, its media, or both; its signalling
alone where it states none, and its signalling beside its media where it states its media alone,
the signalling setting up the call the media rides. A cut case asks for its media where its
document holds a stream. A case asking for media on a lane whose target carries none runs its
signalling alone, and its cell's informative `planes` line says media was not exercised there;
on a lane whose target carries media, it is replayed in **shape mode** and the line says the
mode, the streams judged and those of them never played, those not played and those due after
their leg's media ended.

**Shape mode**:
How a lane carrying media injects a case's media: each leg's endpoint plays its actor's streams
in their captured shape and timing (talkspurts, silences, events, packet time) in a synthetic
voice, a G.729 stream as **opaque frames** of its size and timing, and listens for the system's.
Each endpoint plays only a payload type its leg negotiated and withholds while its leg's
direction is closed. The base asks it of a hosted lane whose target carries media for each cell
asking for media, and rewrites every description there. What a stream's listener missed at its
start is the wait for an address and the cut together, all the stream owed where it never
played; the cell's `media` line fails where that, or the loss after it, passes 500 ms; 200 ms
to 500 ms is shown as degraded, and a stream heard not at all is `unheard`, never normal. Every
stream an endpoint was to play has one outcome: judged, not played for a stated reason, or due
after its leg's media ended. Its figures sit in the bundle's `media.json`, its `planes` line
says what was played
([PCAP2TEST_PIVOT_V3 §12.1](../PCAP2TEST_PIVOT_V3.md#121-shape-mode-on-the-hosted-lane)).
_Avoid_: "media replay" alone: **exact mode** sends the captured packets themselves.

**Packet model**, **audio model**:
The two ways a lane's shape-mode media is judged, its `[media] judged_by`. The packet model,
the default, matches each packet a listener heard to one sent by its SSRC, sequence number and
timestamp. The audio model plays each listener's tape out through a playout buffer
(**playout**) and finds each frame sent in it (**frame comparison**), so it follows a system
that re-originates or transcodes RTP; a stream whose audio is not whole is `unverified`, never
judged. Both give the same figures, bands and failures
([PCAP2TEST_PIVOT_V3 §12.1](../PCAP2TEST_PIVOT_V3.md#121-shape-mode-on-the-hosted-lane)).
_Avoid_: "audio mode": the replay's mode is shape either way.

**Opaque frames**:
What shape mode sends for a payload type it does not encode but whose frame shape an RFC
fixes, G.729 (RFC 3551 §4.5.6): frames of the right size at the right timing whose octets
encode no speech. A system that does not transcode forwards them as it would speech, so the
figures by SSRC, sequence and timestamp hold; the audio is not judged, and under the
**audio model** such a stream is `unverified`.
_Avoid_: "G.729 encoding": no speech is encoded.

**Registration seam**:
What a product registers into the replay library, in process: its backend double, its simulated
system under test, its in-process verifications, its exports and keys. The product builds its own
binary; the base ships one with nothing registered.

**Case source**:
A module that yields compiled cells. The base ships the minimal case form and two shapes,
`basic_call` and `invite_reject`; a product's case vocabulary is its pack's.

## Deciding a cell

**Claim**:
What a case expects of one collector, opaque to the base. The interpreter never waits for it: the
cell ends when its call ends, the claim a pending verification named after the collector.

**Export**:
Records a cell's or a batch's own process leaves under a collector's name, as
`exports/<collector>.jsonl`, through the registration seam. A simulated system under test exports
the records it would have published.

**Record**:
One object a collector returned or a cell exported, joined to a cell by equality on the one key
its manifest names, or assigned to a cell by its collector.

**Unclaimed record**, **ambiguous record**:
A record whose key matches no cell, or several. Both are kept as an attachment of the scope and
handed to the judge, joined to no cell.

**Key**:
A named value a cell carries that a record is joined on. Every cell has `call_id` (every Call-ID
the test side sent or received), `caller`, `callee` and `request_uri_user`, plus the keys its
case declares and those the registration seam and earlier collectors added.

**Cell description**:
`cell.v1`, what a collector or a judge reads of each cell of its scope: identity, clock, keys,
legs, timeline, claims, records, verifications so far, directory, tags and needs.

**Verification**:
One named line of a cell, a batch or a job, with a source (the interpreter, the RFC audit, the
backend double, the in-process seam, a collector or a judge), an answer, a message and an optional
detail. It may be marked `informative` (it never decides the cell), `waived` (a known bug the
lane file lists) or `stated` (a **stated difference**).
_Avoid_: **Check** (a declared assertion of the RFC audit), "finding".

**Stated difference**:
A failed header check that the lane file's `[differences]` states as a difference of its system
from the reference: a header the lane does not judge, or a named design difference on one it
judges. It is a `stated` line of the cell, and decides nothing.
_Avoid_: "accepted delta" (a delta rule's class, ADR-0062), "waiver".

**Answer**:
`pass`, `fail`, `not checkable`, `pending` or `not checked`. A collector or a judge that fails or
times out answers `not checkable`; a verification its manifest names and nobody answered is `not
checkable`. A verification the lane file states it does not make (`[not_checked]`) is `not
checked`, with the lane's reason, and never decides the cell.
_Avoid_: "missing": whoever looked states `fail` or `not checkable`; "skipped" for `not checked`.

**Not requested**:
A verification the job's collection level or the lane did not ask for. It is no line and does not
affect the final status; the job says why.

**Final status**:
What the verifications of a cell that ran come to, informative, waived, stated and not checked
ones aside: `pass` (all pass), `pass, with stated differences` (all pass, a stated difference beside them),
`fail` (one fails, none pending), `fail, still verifying`, `ok so far` (none fails,
some pending) or `unverified` (none fails or is pending, one is not checkable, or no line decides
the cell).

**Cell status**:
A cell's final status, or why it did not run: `excluded`, `not runnable`, `not ported` or `error`
(it could not be driven). In JUnit `fail` is a failure typed by `side`, `unverified` and `error`
are errors, a cell that did not run is skipped, and a status a pending line leaves is open.

**Attachment**:
A file a collector or a judge attached to a job, a batch or a cell, with a kind: `log`,
`records`, `diff`, `table`, `json`, `file` or `link`. The site renders each kind with one
component; a pack ships no frontend code.
_Avoid_: **Evidence** (ADR-0055's message proving a call's step).

**Lab left changed**:
The mark of a job where a `close` or a `heal` failed twice.

## Reading a call

How a cut, refusal or comparison rule reads a call
([ADR-0061](../../docs/adr/0061-rules-read-call-facts.md)).

**Call facts**:
The `@sip/pipeline` module every rule reads a call through. Its capture side takes a position (a
flows document, a leg, the hop's message indices, the system's address set); its document side
takes a case document, whose facts mean what the replay will do. It states RFC readings only:
who acted is the party or the system. It holds a timeline and a fixed set of leg facts and call
facts derived from it. A fact is seen, absent or not captured. Call facts need the caller to
name the call's legs and its chain; the module infers neither.
_Avoid_: walking flows or steps in a rule.

**Timeline**:
Call facts' list of a call's messages, in order: each with its leg, direction, hop,
transaction, dialog state, time, body media types, retransmission count, whether the system sent
it, and a pointer to its source message or step. A rule reads a message's content through that
pointer.

**Leg** (rig):
One attempt at one position of a capture or a document. It may hold several opening
transactions (a retry after a 401 or 407 challenge); its outcome is the last one's final. Any
method may open one; derived facts exist for INVITE-opened legs only.
_Avoid_: the call model's leg (**Leg kind**, **Leg state**), one side of a call inside the
B2BUA.

## Classifying a replay

How a deployment names what differs between a replayed cell and its reference capture
([ADR-0062](../../docs/adr/0062-delta-rules-run-on-a-generic-engine.md)).

**Delta rule**:
A named difference between a replay and its reference capture, and why it is not evidence about
the system under test: an id, a match key, a predicate over one probe and the case's facts, a
`why`. The first rule by section and position names a probe; the lane's lists class it, and a
cell's rule hits count it under the family `delta`. A delta rule classifies after the run and
never changes what the stack accepts. An **Exemption**
accepts a non-RFC shape at the ingress gate; it is not a delta rule.
_Avoid_: "tolerance", "waiver".
