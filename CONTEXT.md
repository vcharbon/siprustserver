# siprustserver

This SIP B2BUA stack's vocabulary: one line per term, grouped by area. Grep a term here.
Each line's full definition, _Avoid_ list, examples and relationships are on the area page its section links.

## Language

Definitions: [language.md](docs/glossary/language.md).

- **Layer**: a cohesive subsystem. ADR-0002.
- **Layer interface** (a.k.a. **DI seam**): the trait a layer exposes, so consumers depend on it, not an impl.
- **Parity oracle**: a second parser kept only for tests, diffed seed by seed against the production one.
- **Compliance matrix**: the production parser run over the shared fixtures, asserting accept or reject.
- **Frozen corpus**: grammar-valid inputs generated once by `abnfgen`, replayed by the ABNF fuzz test.
- **Callflow choreography** (`scenario_harness::callflow`): a test's inline INVITE/180/200/ACK helper; not a Callflow shape.
- **Refined view**: a borrowed newtype over a message encoding a guarantee proven once at a boundary.
- **TypedHeader**: the trait an integrator implements to add a typed, parsed custom header.
- **Strict reading** / **Lenient reading**: the two modes of one reader. ADR-0053.
- **Reading role**: what a parser is built to read, named by its constructor. ADR-0053.
- **Exemption**: a non-RFC shape a deployment accepts. ADR-0001.
- **Single-valued header**: a header carried on one line at most, read as `msg.header::<H>()`. ADR-0053.
- **Policy rejection** / **Buggy rejection**: a parser refusal of a grammar-valid input.

## Retransmission vocabulary

Definitions: [retransmission.md](docs/glossary/retransmission.md).

- **Ladder**: one message's scheduled re-sends, owned by a transaction or a dialog obligation. ADR-0032.
- **Rung**: one step of a ladder.
- **Retained emission**: the exact serialized datagram, replicated, of a message owing repeats. ADR-0032.
- **Obligation**: the key that discharges a dialog-level ladder when its ACK or PRACK arrives.
- **Provisional record**: one reliable provisional the call received.
- **Request record**: one request a dialog of the call holds open, by origin: relayed, own, held or received. ADR-0055.
- **INVITE exchange**: what an INVITE's request record carries past its final.
- **Subscription record**: a subscription this stack notifies on a dialog. ADR-0055.
- **Method table**: what differs by method for a request record when its dialog ends or its relay meets an ended leg.
- **PRACK disposition**: what a received PRACK draws from the face its provisional was shown.
- **Dialog owed answer**: the RFC 3264 answer this side still owes a dialog's responder.
- **Message ring**: a leg's capped, replicated history of the distinct SIP messages it received or sent.
- **Decision log**: every decision the decision layer returned and this stack applied, one mark each.
- **Termination record**: who ended the call and why, written once by the first termination.
- **Message budget**: a Call-ID's datagram cap, then a mute. ADR-0063.
- **Home**: one local address a transaction layer serves. ADR-0079.
- **Leg's home**: the home a call's leg lives on and every send of the leg leaves from. ADR-0080.
- **Snooze**: a timer fire a rule puts off by one short step, counted per key.
- **Admission ladder**: the ordered rungs that may refuse a new INVITE, ending at the CPS bucket. ADR-0037.
- **Copy** (of a new INVITE): an initial INVITE matching a live call's Call-ID.
- **Capacity gate**: the worker's normal and emergency ceilings on calls. ADR-0037.
- **CPS bucket**: the worker's token bucket on new-dialog INVITEs, the admission ladder's last rung.
- **Load-shedding primitives**: the token bucket, EWMA and `LoadSampler` seam every shedding process shares.
- **Proxy refusal**: the front proxy's own 503 at its self-gate or for a failed worker selection.
- **First worker view**: a starting proxy's first worker listing plus one completed OPTIONS round. ADR-0050.
- **Metric catalogue**: a process's Prometheus families declared as data.
- **Dispatch class**: what an event is to its call's dispatch queue.
- **Owed answer**: what the router owes the sender of a request its call's queue discarded unrun.
- **Per-call FIFO**: one call's events run in arrival order and never overlap. ADR-0010.
- **Per-call queue** (`dispatch::CallQueue`): one call's event queue, bounded by depth, overflow ceiling and lifetime cap.
- **Overload signal** (`X-Overload`): the `elu`, `gc` and `adm` a worker puts on every OPTIONS 200.
- **ELU band**: the proxy's hysteretic class of a worker's `elu`.
- **Per-worker cap**: one proxy's AIMD-tuned rate of non-emergency new-dialog INVITEs toward one worker.
- **Route rank**: the AS-path prepends of a front proxy's node; the lowest carries the traffic. ADR-0084.
- **Proxy self-gate**: the proxy's binary gate on external new-dialog non-emergency INVITEs.

## HA replication glossary

Definitions: [ha-replication.md](docs/glossary/ha-replication.md).

- **Worker**: one b2bua process behind the proxy, known by its ordinal.
- **Ordinal** (`topology::Ordinal`): a worker's stable name across restarts; one boot of it is a worker identity.
- **Primary partition** / **Backup partition** (`Partition::{Pri, Bak}`): a replica of a call this node is primary of, or backs up.
- **Element**: one replicated call replica, a `(partition, callRef)` entry in a backup's store.
- **Unbacked call**: a call with no backup for its life. ADR-0055.
- **Backlog** (toward a backup): change-log entries above the position a backup reported. ADR-0055.
- **Replication sync level** (`B2BUA_REPL_SYNC`): `off` or `applied`, when a turn's outbox entries leave relative to their write. ADR-0055.
- **Turn commit**: the one tail of a call's turn: persist, queue sends on the outbox, end the call. ADR-0055.
- **Rider**: what the router sends behind a call's latest write outside a turn's commit.
- **Silent stream**: a replication stream silent for the 15 s idle bound. ADR-0045.
- **Settled membership**: the membership view readiness reads. ADR-0045.
- **Failure domain** (informally **zone**): the blast radius a primary and its backup would be split across. ADR-0015.
- **Distinct-zone backup**: a call's backup in another failure domain. ADR-0015.
- **Unwired node**: a b2bua with no replication store, building no replication part.
- **Reclaim stream** vs **Backup stream**: the two pull flows. ADR-0014.
- **Bootstrap phase**: the bulk store-scan prefix either stream runs on a cold connect.
- **Re-hydration**: the Reclaim stream's bootstrap phase.
- **Backup re-subscription**: the Backup stream a node opens to each peer once its Reclaim streams are ready. ADR-0014.
- **Takeover copy**: the live call a backup materialises for a rerouted request or a departed primary's INVITE. ADR-0014.
- **Departure sweep**: a backup taking over a departed peer's calls with an INVITE in flight and discharging ended ones. ADR-0047.
- **Undecided call**: a live call still waiting on its first routing decision. ADR-0047.
- **Evidence**: a message proving the call took a step its record never saw. ADR-0055.
- **Possibly confirmed**: a caller dialog held after evidence shows a callee answered while the caller is unanswered. ADR-0055.
- **Via-extension**: the signed `vx` parameter on the worker's own Via. ADR-0055.
- **Unheld response**: a response for a call this node holds neither live nor as a replica it may serve. ADR-0055.
- **Reclaim** (active): a returning primary re-serving its calls: re-hydration plus serving. ADR-0014.
- **Materialisation**: turning a stored Element into a live copy, re-arming timers and seeds.
- **Seed**: a transaction materialisation rebuilds from a request record, one path for every method.
- **Self-release**: a backup dropping its takeover copy, locally, once the call's last transaction ends. ADR-0014.
- **Stand-down**: a takeover copy released locally on a primary write that contains it. ADR-0047.
- **Version vector `(p, b)`**: a call's `(primary_counter. ADR-0014.
- **State stamp**: the vector of a copy's last write that changed a compared field. ADR-0055.
- **Containment**: R contains L when L's state stamp is at or below R's vector. ADR-0055.
- **Leg-id space**: `b-{n}` on the creating node. ADR-0055.
- **Call incarnation**: which of the successive calls on one `call_ref` a record is, the limiter key. ADR-0014.
- **Informal aliases**: "switch to backup" = takeover, "switchback" = reclaim, "nominal" = primary.
- **Transparent failover** vs **Disruptive failover**: a failover at a safe-point.
- **Safe-point**: a scenario point its author declares where replicated state is quiescent.
- **Incarnation-gen** vs **callGen**: the per-boot epoch in the watermark vs a call's primary counter `p`. ADR-0014.
- **Watermark** `(gen, counter)`: a puller's changelog cursor, one per, never a call's version vector.
- **Position frame**: the puller's "applied up to `at`" frame, read only by a draining worker's exit. ADR-0031.
- **Current flag** (`PullerStatus::current`): set on a stream's first `Noop`, sticky, per flow; gates readiness. ADR-0014.
- **Readiness states** (`NotReady → Ready ⇄ Cordoned → Draining`): serving dialogs vs accepting calls. ADR-0050.

## HTTP call-decision adaptation

Definitions: [http-call-decision.md](docs/glossary/http-call-decision.md).

- **Call treatment**: the one outcome the decision layer returns at any hop: route, redirect, reject or relay.
- **Header ownership**: which party authors each header: the decision layer or the core.
- **Reroute plan**: the ordered failover destinations and on-exhausted treatment. ADR-0008.
- **Sequential attempt reading**: why each attempt of a captured sequential chain handed over to the next.
- **Message kind**: the messages a decision's statement or advertisement names.
- **Rewrite point**: the embedder's pure function each message a call sends passes as it leaves. ADR-0078.
- **Carried line**: a line of the rewrite point's copy paired with the same line of the message as built; it alone may pass the line bound. ADR-0078.

## Outbound backend vocabulary

Definitions: [outbound-backend.md](docs/glossary/outbound-backend.md).

- **Backend client**: one backend's rotated pooled client.
- **Resolved target**: a backend's address, or its name looked up on the request path.
- **Backend breaker**: opens on a window of requests sent with no HTTP response.
- **Decision backend failure**: no usable answer from the decision backend.
- **Backend gate** (OPTIONS): an open backend breaker refusing new calls on a Ready node.

## Call state-machine services (Rust shape)

Definitions: [call-state-machine-services.md](docs/glossary/call-state-machine-services.md).

- **Callflow service**: a bundle of state-gated rules implementing one callflow, declared by `define_service!`. ADR-0016.
- **Rule SDK** (`b2bua-sdk`): the public surface a callflow service is authored against.
- **Integrator**: a party adding callflow services in its own crate against the Rule SDK, without forking.
- **Machine**: a named single-cursor per-call state selector guarding which rules are live.
- **Global call machine**: the always-on `Active → Terminating → Terminated` machine.
- **Service machine**: the one machine a callflow service owns, its graph exactly the service's rules.
- **Machine cursor** (`sm_cursors`): a machine's current-state label.
- **Tracked side effect**: an outward effect a service rule declares and the framework verifies.
- **Leg message**: the tracked side effect of a SIP message the service rule authors toward a leg.
- **Call-lifecycle command**: the tracked side effect of the service → global hop. ADR-0016.
- **Guard timer**: the tracked side effect of a service safety timer the rule arms or cancels.
- **Machine deactivation**: a machine leaving the active set by its cursor removed.
- **Lifecycle event**: what the engine tells every active service at a turn's end. ADR-0042.
- **K8sMembership**: the EndpointSlice informer behind `topology::Membership`. ADR-0012.
- **Withdrawal**: a worker's endpoint leaving the routable set. ADR-0031.
- **Worker identity**: one boot of one worker ordinal, compared for equality only. ADR-0055.
- **Superseded**: a worker seeing its ordinal bound to another identity. ADR-0055.
- **Terminating member**: a worker being removed that still runs: still a replication peer, no routing target. ADR-0031.
- **Departed-address tombstone**: the proxy's memory of a departed address. ADR-0031.

## Call admission set vocabulary

Definitions: [call-admission-set.md](docs/glossary/call-admission-set.md).

- **Call limiter**: the cluster-shared HTTP process counting concurrent calls per limiter id by each call's leased set.
- **Admission set**: the limiter entries a call holds under its key.
- **Held**: the set the limiter last stated it holds for the call, under that statement's change number.
- **Target**: the set the call's latest admit asked for.
- **Change number**: the rising number every admit of a call carries.
- **Runs uncounted**: the call runs on an id the held set lacks.

## Call model vocabulary

Definitions: [call-model.md](docs/glossary/call-model.md).

- **Attempt**: one routing answer that dials and the legs it dials. ADR-0042.
- **Ring deadline** (`no_answer_ms`): how long a dialled leg may ring unanswered, run from its first 180–189.
- **Timer scope**: what a timer guards. ADR-0042.
- **Terminating timeout**: a terminating call's 32 s backstop, later to outlast a held caller dialog.
- **A-leg** / **B-leg**: the leg facing the caller and a leg toward a called party.
- **Leg kind** (`LegKind`): `a`, `destination`, `media` or `transfer-target`, defaulted from the leg id.
- **Media leg**: a leg dialled toward a media server to broker SDP and control bodies.
- **Adopted leg** / **Unadopted leg**: owned by the generic relay rules.
- **Active peer**: the one pair of legs the call bridges, or none.
- **Config generation**: one whole, immutable configuration a node holds beside others, named by an opaque `ConfigGenerationId` its embedder gives. ADR-0076.
- **Pin** (of a config generation): the generation current when a call was created. ADR-0076.
- **Generation values** / **Node values**: the fields of `B2buaConfig` a call reads under its pin. ADR-0076.
- **Missing generation**: a call's pinned generation its node cannot get; the call ends cleanly. ADR-0076. Avoid: unheld.

## Dialog model vocabulary

Definitions: [dialog-model.md](docs/glossary/dialog-model.md).

- **Dialog identity**: the leg's Call-ID plus the dialog's our tag and peer tag.
- **Dialog state**: `Early`, `Confirmed`, `Ending`, `Ended` or retired.
- **Retired dialog**: an early dialog the call let go of without a BYE, such as a losing callee fork.
- **Fronting**: a caller-facing dialog fronts the callee dialogs it relays.
- **Outbound INVITE**: the dialog-creating INVITE a leg sent.
- **Leg state**: read off the leg's dialogs and its INVITE's facts, never stored.
- **Dialog gate**: the engine step resolving a message to its dialog before any rule.
- **Not now**: a request on a live dialog, not relayable yet or held off by a service: 500 with `Retry-After`.
- **Owned origin**: the `o=` identity the stack states on a dialog under `LegOrigin::Owned` (RFC 3264 §8). Avoid: SBC origin.

## Call reaper vocabulary

Definitions: [call-reaper.md](docs/glossary/call-reaper.md).

- **Call reaper**: the module releasing every admitted call exactly once.
- **Release obligation**: a consequence of admitting a call.
- **Release queue**: the worker's unreplicated queue of limiter releases. ADR-0040.
- **Last-touched stamp**: the node-local per-call activity timestamp, the reaper's only liveness input.
- **Acting-backup terminal contract**: an acting backup ends a call only when serving an explicit BYE or CANCEL.

## E2E test-management vocabulary

Definitions: [e2e-test-management.md](docs/glossary/e2e-test-management.md).

- **Callflow shape**: a registered compiled-Rust message-sequence template over an input schema and checks. ADR-0021.
- **Infra shape**: the label of a run's topology and clock: fake or real.
- **Test Agent**: a scenario-driven UA the framework controls.
- **SUT** (system under test): the LB and b2bua the Test Agents exercise.
- **Test case** (a.k.a. **test data**): a committed JSON of input data, checks and compatible shapes. ADR-0021.
- **Endpoint config**: a JSON binding logical roles to addresses.
- **Check**: a declared assertion over the recorded trace.
- **Message anchor**: a project-wide message name a shape publishes and checks bind to.
- **Check set**: a committed reusable JSON bundle of checks keyed by message anchor, referenced by name.
- **Explanation** (`rfc_rules::loss`): whether a recorded loss explains a finding: yes, no, or can't tell here. ADR-0071.
- **Loss-fact view**: every copy of a message any copy of which was lost or held, beside the message view. ADR-0071.
- **Loss-fact store**: a load call's provider of its loss-fact view. ADR-0071.

## Loadgen fusion vocabulary

Definitions: [loadgen-fusion.md](docs/glossary/loadgen-fusion.md).

- **Shape descriptor**: the one declaration of a Callflow shape in the open `ShapeRegistry`.
- **Load body**: a shape's fallible `Send` body the load fleet drives. ADR-0021.
- **Binding pool**: a Test case's wrap-allowed pool of per-call input overlays.
- **Correlation strategy** (`sip_mux::Correlation`): how a call's key crosses the SUT.
- **Load profile**: the authored JSON run spec of the load fleet.
- **Accepted ending**: one named way a scenario's call may end and still be a success.
- **Failed step**: where a call failed, keyed `<who>[:<kind>#<index>]@<barrier>`.
- **check_fail** (result class): the class a sampled call takes when an attached check fails.
- **Fuzz wrapper** (`callfuzz::FuzzWrap`): a load body fuzzed legally from each call's seed (`fz_<id>`).
- **Settlement** (`loadgen::settlement`): a placed call's steps, in one order, from its Load body's return to its facts freed. Avoid: teardown.

## HA tooling vocabulary

Definitions: [ha-tooling.md](docs/glossary/ha-tooling.md).

- **Search path**: `tooling/hakit/content/` then the directories of `HAKIT_PATH`.
- **Incident**: a named thing that happens to the lab.
- **Window** (incident window): the span an event's impact is charged to.
- **Impact class**: what went wrong with a call or a run, from outcome records and the catalog.
- **Impact budget**: the impact one window allows per class.
- **Run profile**: one run in `profiles/<name>.yaml`: load streams, incident schedule, window budgets.
- **Load stream**: one named flow of calls of one shape at one rate from one generator.
- **Call-outcome record**: the one record a caller-side generator writes per call, what the caller observed.
- **Treatment catalog**: the shapes a SUT offers, how to request each and its success endings.
- **Verdict**: a run's `verdict.json`: per-window impact against budget, unattributed impact, integrity.

## The HA-blind boundary

Definitions: [ha-blind-boundary.md](docs/glossary/ha-blind-boundary.md).

- **Blind crate**: a crate of single-node logic only, its files passing the word net.
- **Aware crate**: a crate that may know HA: the shell, replication, proxy, runners, harnesses, test crates.
- **Word net**: the words a blind crate never holds.
- **Store envelope**: what the store keeps beside a call record: worker pair, version vector, state stamp.
- **Off-turn request**: an HTTP request a call sends off its turn and awaits. ADR-0039.

## Failover sweep vocabulary

Definitions: [failover-sweep.md](docs/glossary/failover-sweep.md).

- **Turn point**: a sub-point of a turn at the primary, where a sweep incident arms.
- **Failover sweep**: every shape cut at every turn point by each sweep incident at each sync level.
- **Sweep ratchet**: `failover-sweep.ratchet`, the cells that fail today with their owning ADR section.
- **Clean end**: the SUT ending a call as RFC 3261 allows after an incident: a non-2xx final, a BYE, a NOTIFY. ADR-0055.
- **Window table**: every deviation an incident may cause. ADR-0055.
- **Tier** (Guaranteed / Degraded / Off): how much a cell may deviate, measured from its run. ADR-0055.
- **Declared window**: an RFC-rule window or dialog-verdict waiver of the window table.

## The rig

Definitions: [rig.md](docs/glossary/rig.md).

- **Rig** (siprig): the capture replay, the campaign runner, their store and site, as one tool. ADR-0060.
- **Base**: what this repository holds of the rig. ADR-0060.
- **Pack**: one product's content for the rig, shipped in its image.
- **Test bed**: one workspace of the rig and the lab it drives.
- **Image kit**: `tooling/siprig/kit`, which builds the base image `siprig` and a pack's image from it and its `pack.toml`. Avoid: tools image.
- **Rig path**: the pack then the workspace, where manifests are found.
- **Workspace**: the directory of the rig's roots and `rig.toml`.
- **Prebuilt install**: Rust binaries from `SIPRIG_BIN_DIR`, never cargo.
- **Not available in this install**: a feature's words when its host tool is missing.
- **Scope**: a job, a batch or a cell.
- **Job**: one launched replay or campaign.
- **Batch**: the cells a lane runs between a stand and a drain.
- **Claim**: what a case expects of one collector.
- **Export**: records a cell's or a batch's own process leaves under a collector's name.
- **Collector**: a plug-in that reads the lab around a scope: records, verifications, attachments, keys.
- **Judge**: a plug-in that answers for the cells of a scope from their claims and their records.
- **Operation**: a plug-in that changes the lab under the HA tooling incidents' rules, in its own format.
- **Setup**: the operations a named campaign injects after provisioning and heals in reverse when its job ends.
- **Job event**: an operation's phase on a job (`inject`, `heal`, `recovered`, …), on the runner's and wall clock; a `job_events` row.
- **Verification**: one named line of a cell, a batch or a job, with a source and an answer. Avoid: check (the RFC audit's), finding.
- **Answer**: `pass`, `fail`, `not checkable`, `pending`, `not checked`.
- **Not requested**: a verification the collection level or the lane did not ask for.
- **Final status**: what a cell's verifications come to.
- **Stated difference**: a failed header check the lane's `[differences]` states as its system's difference from the reference.
- **Attachment**: a kinded file on a job, a batch or a cell, in its holder's `attachments.jsonl`; an `attachments` row. Avoid: evidence (ADR-0055's).
- **Collection level**: a named set of collector defaults a job is launched with.
- **Required collector**: one no collection level and no lane switches off.
- **Pre-check**: a job- or batch-scope collector `at = "before"`; its `fail` refuses its scope before any call.
- **On-demand run**: a collector the site or CLI asks over named cells after their job ended; its attachments land, its lines never merge.
- **Record**: one object a collector returned or a cell exported, joined to a cell by a key or assigned to it.
- **Unclaimed record**, **ambiguous record**: one whose key matches no cell, or several.
- **Join**: the base matching a name's records to a scope's cells on one key, in one pass over the records. Avoid: correlation.
- **Key**: a named value a cell carries, that a record is joined on.
- **Cell description**: `cell.v1`, what a collector or a judge reads of each cell.
- **Part**: a named lane property beyond its SIP target.
- **Target** (lane): what a lane's cells run through.
- **Element**: one system of a target's chain.
- **Two-sided element**: an element taking SIP from each side at an address of its own.
- **Planes**: what a case injects around a lane's target: its signalling, its media, or both.
- **Packet model**, **audio model**: how a lane's shape-mode media is judged.
- **Registration seam**: what a product registers into the replay library.
- **Case source**: a module that yields compiled cells.
- **Reference pack**: the pack this repository ships to exercise every seam.
- **Lab left changed**: a job's mark when a `close` or a `heal` failed twice.
- **Call facts**: the `@sip/pipeline` module a rule reads a call through. ADR-0061.
- **Timeline**: call facts' list of a call's messages. ADR-0061.
- **Leg** (rig): one attempt at one position of a capture or document. ADR-0061.
- **Delta rule**: a named replay-vs-capture difference, classed after the run by lane lists. ADR-0062.

## Media relay vocabulary

Definitions: [media-relay.md](docs/glossary/media-relay.md).

- **Media relay**: what forwards a call's media datagrams between its two far parties, unread.
- **Relay session**: one call's media path through a media relay, named by its controller.
- **Relay side**: one end of a relay session: a port pair facing one far party.
- **Relay interface**: the network interface a relay side opens on, named in the opening of its session.
- **Port pair**: a relay side's local ports, RTP on the even one and RTCP on the odd one above.
- **Far address**: the address a relay side's controller states for its far party.
- **Strict source**: a relay port dropping, and counting, every datagram not from exactly its side's stated address of the port's component.
- **Learning window**: the time after a relay side's addresses change in which its ports learn the source.
- **Inactivity notice**: what a relay session raises once when the relay forwarded none of its datagrams.
- **Session gone notice**: what a relay raises when it lets a session go with no release from its controller.
- **Relay session gone**: what the engine learns from a far address the relay answers not held.
- **Media record** (relay): what one relay session carried and how its release ended, keyed by the call's incarnation. Avoid: media CDR.
- **Simulated relay**: the media relay on the simulated fabric under the paused clock, as tests run it.
- **Anchored call**: a call the B2BUA holds a relay session for.
- **Attached early dialog**: the early dialog of a forked callee whose description the callee side states before the answer.
- **Media port**: what a worker asks of a media relay, a session known by its name from any node.
- **rtpengine media port**: the media port over an rtpengine daemon's NG control protocol.
- **Media feature**: the cargo feature `media` the anchored call compiles under, off by default.

## RTP wire vocabulary

Definitions: [rtp-wire.md](docs/glossary/rtp-wire.md).

- **Serial number**: an RTP sequence number or timestamp, which wraps.
- **Extended sequence number** (`ExtendedSeq`): a sequence number with its stream's wraps counted above it.
- **Arrival**: what a sequence number is to its stream so far.
- **Reception**: the RFC 3550 A.3 figures of one source a report block carries.
- **Shared port**: a port carrying RTP and RTCP, told apart by the second octet.

## RTP player vocabulary

Definitions: [rtp-player.md](docs/glossary/rtp-player.md).

- **Player**: the RTP endpoint of the tests.
- **Script**: the verbs one play sends in order.
- **Play**: one script being sent.
- **Numbering**: a stream's SSRC with its first sequence number and timestamp.
- **Talkspurt**: audio packets each following the previous with no gap.
- **Seed**: the value a stream draws its numberings from, by its own generator.
- **Listener**: what reads an endpoint's two flows into what it heard.
- **Playout**: the audio a strict receiver plays of a listener's tape.
- **Frame comparison**: the audio played set against the audio sent.

## Agent media vocabulary

Definitions: [agent-media.md](docs/glossary/agent-media.md).

- **Agent media** (`Agent::media`): a scripted agent's player. Avoid: talker.
- **Own clip**: the reference clip an agent's media says unless told otherwise.
- **Media variant**: the canonical call with media.
- **Listener judgement**: the run's end check of what a listener heard of its speaker.
- **Listener quality**: what the listener judgement or the media measure accepts. ADR-0082.
- **Media measure**: what the media rules count rather than gate. ADR-0082.

## Media trace vocabulary

Definitions: [rtp-trace.md](docs/glossary/rtp-trace.md).

- **Media bind**: an endpoint a scene binds through the recording's media view.
- **Media record**: one datagram between two media binds.
- **Payload hash**: the 64-bit FNV-1a hash of an RTP payload without its padding.
- **Fate**: what became of a recorded datagram: in flight, delivered, lost by the loss model, or refused.
- **Flow**: one direction of media for one source: source, destination, SSRC.
- **Stream**: the RTP packets of one flow, viewed as one span with its counts, payload types and events.
- **Stream event**: what happened in a stream at one packet.
- **Media statement**: one description's first audio stream as one message of a capture's leg carried it. ADR-0077.
- **Attachment**: the statement a capture's flow belongs to. ADR-0077.
- **Start unseen**: a captured hop with no initial INVITE in the capture. ADR-0077.
- **Capture copy**: one packet a capture wrote twice. ADR-0077.

## Media rules vocabulary

Definitions: [rtp-rules.md](docs/glossary/rtp-rules.md).

- **Media rule**: a rule over a media trace.
- **Media finding**: one kind of fact on one flow, at its first packet, with a short fact and a count of the later ones. Avoid: violation.
- **Purpose**: screening or asserting.
- **Level**: gating or advisory.
- **Fitness**: a screened stream's result: fit, fit with notes, unfit.
- **Explained gap**: sequence numbers a flow skips that the trace records lost or refused on an earlier hop.
- **Signalling (of the media rules)**: each session's exchanges and its end, who ended it and when.
- **Exchange (of the media rules)**: an offer and its outcome, answered, refused or pending.
- **Element (of the media rules)**: a named set of ports that forwards media untouched, with timed pairs.
- **Owed packet**: a packet in an element must forward.
- **Tolerance**: the slack of the rules that compare instants.
