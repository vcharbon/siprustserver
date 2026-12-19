# siprustserver

This SIP B2BUA stack's vocabulary: one line per term, grouped by area. Grep a term here.
Each line's full definition, _Avoid_ list, examples and relationships are on the area page its section links.

## Language

Definitions: [language.md](docs/glossary/language.md).

- **Layer**: a cohesive subsystem (message, network, call model, rule engine, limiter); one layer is one crate. ADR-0002. Avoid: module.
- **Layer interface** (a.k.a. **DI seam**): the trait a layer exposes, so consumers depend on it, not an impl. Avoid: service.
- **Parity oracle**: a second parser kept only for tests (`rvoip-sip-core`), diffed seed by seed against the production one.
- **Compliance matrix**: the production parser run over the shared fixtures, asserting accept or reject. Avoid: parity test.
- **Frozen corpus**: grammar-valid inputs generated once by `abnfgen`, replayed by the ABNF fuzz test. Avoid: fuzz corpus.
- **Callflow choreography** (`scenario_harness::callflow`): a test's inline INVITE/180/200/ACK helper; not a Callflow shape.
- **Refined view**: a borrowed newtype over a message encoding a guarantee proven once at a boundary. Avoid: subtype, cast.
- **TypedHeader**: the trait an integrator implements to add a typed, parsed custom header (`msg.typed::<H>()`).
- **Strict reading** / **Lenient reading**: the two modes of one reader; strict refuses non-RFC wire bytes, lenient keeps what reads. ADR-0053.
- **Reading role**: what a parser is built to read (`ingress`, `built`, `tool`, `read_stored`), named by its constructor. ADR-0053.
- **Exemption**: a non-RFC shape a deployment accepts, named in `SIP_EXEMPTIONS`, consulted only by the ingress gate. ADR-0001.
- **Single-valued header**: a header carried on one line at most, read as `msg.header::<H>()`; a second line is refused. ADR-0053.
- **Policy rejection** / **Buggy rejection**: a parser refusal of a grammar-valid input, by a documented rule or by a bug.

## Retransmission vocabulary

Definitions: [retransmission.md](docs/glossary/retransmission.md).

- **Ladder**: one message's scheduled re-sends, owned by a transaction or a dialog obligation. ADR-0032. Avoid: retry.
- **Rung**: one step of a ladder; rung 0 is the original send, and the index is the ladder's whole state.
- **Retained emission**: the exact serialized datagram, replicated, of a message owing repeats; a rung re-sends these bytes. ADR-0032.
- **Obligation**: the key that discharges a dialog-level ladder (`AckOf2xx`, `AwaitPrack`) when its ACK or PRACK arrives. Avoid: watchdog.
- **Provisional record**: one reliable provisional the call received, where the PRACK owed for it stands and how it was shown.
- **Request record**: one request a dialog of the call holds open, by origin: relayed, own, held or received. ADR-0055.
- **INVITE exchange**: what an INVITE's request record carries past its final: its ACK, a 2xx awaiting its ACK, a queued BYE.
- **Subscription record**: a subscription this stack notifies on a dialog, its state and its NOTIFY awaiting a final. ADR-0055.
- **Method table**: what differs by method for a request record when its dialog ends or its relay meets an ended leg.
- **PRACK disposition**: what a received PRACK draws from the face its provisional was shown: relayed, answered 200, or refused 481.
- **Dialog owed answer**: the RFC 3264 answer this side still owes a dialog's responder, with the message carrying it; one per dialog.
- **Message ring**: a leg's capped, replicated history of the distinct SIP messages it received or sent. Avoid: history, log.
- **Decision log**: every decision the decision layer returned and this stack applied, one mark each; the ordinal stamps messages.
- **Termination record**: who ended the call and why (cause, by leg, cut), written once by the first termination. Avoid: reason.
- **Message budget**: a Call-ID's datagram cap, then a mute. ADR-0063.
- **Home**: one local address a transaction layer serves; a transaction sends from its home and takes responses on it alone. ADR-0079.
- **Leg's home**: the home a call's leg lives on, the caller's arrival home, the one its route or transfer decision names, else its caller's or its REFER's leg's; every Via, Contact and send of the leg states and leaves from it, for the whole life of the leg's record. ADR-0080.
- **Snooze**: a timer fire a rule puts off by one short step (`RuleAction::SnoozeTimer`), counted per key. Avoid: defer, hold.
- **Admission ladder**: the ordered rungs that may refuse a new INVITE, ending at the CPS bucket; a refusal draws one 503. ADR-0037.
- **Copy** (of a new INVITE): an initial INVITE matching a live call's Call-ID, From-tag and CSeq on another branch; answered 482.
- **Capacity gate**: the worker's normal and emergency ceilings on calls, transactions and RSS, and the backup ceilings. ADR-0037.
- **CPS bucket**: the worker's token bucket on new-dialog INVITEs, the admission ladder's last rung. Avoid: overdraft, debt.
- **Load-shedding primitives**: the token bucket, EWMA, `LoadSampler` seam and `Retry-After` policy every shedding process shares.
- **Proxy refusal**: the front proxy's own 503 at its self-gate or for a failed worker selection, remembered for 64·T1.
- **First worker view**: a starting proxy's first worker listing plus one completed OPTIONS round; `/readyz` waits for it. ADR-0050.
- **Metric catalogue**: a process's Prometheus families declared as data, one entry per family, checked by `metric-contract`.
- **Dispatch class**: what an event is to its call's dispatch queue; its table row states room, caps, permit pool and owed answer.
- **Owed answer**: what the router owes the sender of a request its call's queue discarded unrun, one per discard. Avoid: discard hook.
- **Per-call FIFO**: one call's events run in arrival order and never overlap, on its own queue and queue worker. ADR-0010.
- **Per-call queue** (`dispatch::CallQueue`): one call's event queue, bounded by depth, overflow ceiling and lifetime cap.
- **Overload signal** (`X-Overload`): the `elu`, `gc` and `adm` a worker puts on every OPTIONS 200. Avoid: CPU, load level.
- **ELU band**: the proxy's hysteretic class of a worker's `elu`; `AboveCritical` leaves the non-emergency candidates.
- **Per-worker cap**: one proxy's AIMD-tuned rate of non-emergency new-dialog INVITEs toward one worker. Avoid: throttle.
- **Proxy self-gate**: the proxy's binary gate on external new-dialog non-emergency INVITEs: intake age and a CPS bucket.

## HA replication glossary

Definitions: [ha-replication.md](docs/glossary/ha-replication.md).

- **Worker**: one b2bua process behind the proxy, known by its ordinal; primary of its calls, backup of others'. Avoid: pod.
- **Ordinal** (`topology::Ordinal`): a worker's stable name across restarts; one boot of it is a worker identity.
- **Primary partition** / **Backup partition** (`Partition::{Pri, Bak}`): a replica of a call this node is primary of, or backs up.
- **Element**: one replicated call replica, a `(partition, callRef)` entry in a backup's store. Avoid: shard, partition key.
- **Unbacked call**: a call with no backup for its life, admitted over the backlog's high water or shed by its backup. ADR-0055.
- **Backlog** (toward a backup): change-log entries above the position a backup reported; over high water, new calls run unbacked. ADR-0055.
- **Replication sync level** (`B2BUA_REPL_SYNC`): `off` or `applied`, when a turn's outbox entries leave relative to their write. ADR-0055.
- **Turn commit**: the one tail of a call's turn (`router/commit.rs`): persist, queue sends on the outbox, end the call. ADR-0055.
- **Rider**: what the router sends behind a call's latest write outside a turn's commit (the 100, a refusal); it reports no mark.
- **Silent stream**: a replication stream silent for the 15 s idle bound; the puller re-pulls from its watermark. ADR-0045.
- **Settled membership**: the membership view readiness reads, informer synced or the bootstrap hard timer passed. ADR-0045.
- **Failure domain** (informally **zone**): the blast radius a primary and its backup would be split across. ADR-0015, not implemented.
- **Distinct-zone backup**: a call's backup in another failure domain. ADR-0015, not implemented.
- **Unwired node**: a b2bua with no replication store (`B2buaDeps.replication = None`), building no replication part.
- **Reclaim stream** vs **Backup stream**: the two pull flows; N pulls its own partition back, or a partition it backs up. ADR-0014.
- **Bootstrap phase**: the bulk store-scan prefix either stream runs on a cold connect, before the changelog tail.
- **Re-hydration**: the Reclaim stream's bootstrap phase, a booting primary pre-seeding its own calls from peers (storage only).
- **Backup re-subscription**: the Backup stream a node opens to each peer once its Reclaim streams are ready. ADR-0014.
- **Takeover copy**: the live call a backup materialises for a rerouted request or a departed primary's INVITE. ADR-0014, ADR-0047.
- **Departure sweep**: a backup taking over a departed peer's calls with an INVITE in flight and discharging ended ones. ADR-0047.
- **Undecided call**: a live call still waiting on its first routing decision; materialised without a message, refused 503. ADR-0047.
- **Evidence**: a message proving the call took a step its record never saw; the call ends over every dialog named. ADR-0055.
- **Possibly confirmed**: a caller dialog held after evidence shows a callee answered while the caller is unanswered. ADR-0055.
- **Via-extension**: the signed `vx` parameter on the worker's own Via, read back off a response by a node with no record. ADR-0055.
- **Unheld response**: a response for a call this node holds neither live nor as a replica it may serve. ADR-0055.
- **Reclaim** (active): a returning primary re-serving its calls (live map, timers, new incarnation-gen): re-hydration plus serving. ADR-0014.
- **Materialisation**: turning a stored Element into a live copy, re-arming timers and seeds; same on takeover and reclaim. Avoid: hydration.
- **Seed**: a transaction materialisation rebuilds from a request record, one path for every method.
- **Self-release**: a backup dropping its takeover copy, locally, once the call's last transaction ends. ADR-0014. Avoid: handback.
- **Stand-down**: a takeover copy released locally on a primary write that contains it, or on the primary's delete. ADR-0047.
- **Version vector `(p, b)`**: a call's `(primary_counter, backup_counter)`, each node bumping only its own per write. ADR-0014.
- **State stamp**: the vector of a copy's last write that changed a compared field (all but the exempt list). ADR-0055.
- **Containment**: R contains L when L's state stamp is at or below R's vector; at a meeting the container is taken. ADR-0055.
- **Leg-id space**: `b-{n}` on the creating node, `c-{n}` elsewhere, so two copies never mint one id for two legs. ADR-0055.
- **Call incarnation**: which of the successive calls on one `call_ref` a record is, the limiter key. ADR-0014. Not incarnation-gen.
- **Informal aliases**: "switch to backup" = takeover, "switchback" = reclaim, "nominal" = primary; never in code or test names.
- **Transparent failover** vs **Disruptive failover**: a failover at a safe-point, invisible to the UAs and the CDR; else disruptive.
- **Safe-point**: a scenario point its author declares where replicated state is quiescent; the failover matrix injects there.
- **Incarnation-gen** vs **callGen**: the per-boot epoch in the watermark vs a call's primary counter `p`; never conflate. ADR-0014.
- **Watermark** `(gen, counter)`: a puller's changelog cursor, one per (peer, flow), never a call's version vector.
- **Position frame**: the puller's "applied up to `at`" frame, read only by a draining worker's exit. ADR-0031. Avoid: Ack.
- **Current flag** (`PullerStatus::current`): set on a stream's first `Noop`, sticky, per flow; gates readiness. ADR-0014.
- **Readiness states** (`NotReady → Ready ⇄ Cordoned → Draining`): serving dialogs vs accepting calls; Release-all is an operator act. ADR-0050.

## HTTP call-decision adaptation

Definitions: [http-call-decision.md](docs/glossary/http-call-decision.md).

- **Call treatment**: the one outcome the decision layer returns at any hop: route, redirect, reject or relay. Avoid: terminate.
- **Header ownership**: which party authors each header: the decision layer (From/To URIs, 302 Contact, added headers) or the core.
- **Reroute plan**: the ordered failover destinations and on-exhausted treatment, carried in the opaque callback context. ADR-0008.
- **Sequential attempt reading**: why each attempt of a captured sequential chain handed over to the next; no unstated cause is minted.
- **Message kind**: the messages a decision's statement or advertisement names: a request of a method (dialog-creating INVITE apart from re-INVITE), or its responses by class, code or every final. Avoid: message class.
- **Rewrite point**: the embedder's pure function each message a call sends passes as it leaves; its header edits apply all or none. ADR-0078. Avoid: hook.
- **Carried line**: a line of the rewrite point's copy paired one to one with a line of the message as built of the same header, by its key, with the same value; only a carried line may pass the line bound. ADR-0078.

## Outbound backend vocabulary

Definitions: [outbound-backend.md](docs/glossary/outbound-backend.md).

- **Backend client**: one backend's rotated pooled client, resolved target, in-flight cap, breaker, retry, ejection (`http_net`).
- **Resolved target**: a backend's address, or its name looked up on the request path; forget, refresh, serve stale.
- **Backend breaker**: opens on a window of requests sent with no HTTP response; any health-probe answer closes it.
- **Decision backend failure**: no usable answer from the decision backend; the stack answers a bare 503. A reject is not one.
- **Backend gate** (OPTIONS): an open backend breaker refusing new calls on a Ready node, `X-Readiness: new=refuse; cause=backend`.

## Call state-machine services (Rust shape)

Definitions: [call-state-machine-services.md](docs/glossary/call-state-machine-services.md).

- **Callflow service**: a bundle of state-gated rules implementing one callflow, declared by `define_service!`. ADR-0016.
- **Rule SDK** (`b2bua-sdk`): the public surface a callflow service is authored against; `b2bua` depends on it, never back.
- **Integrator**: a party adding callflow services in its own crate against the Rule SDK, without forking. Avoid: tenant.
- **Machine**: a named single-cursor per-call state selector guarding which rules are live; not a dispatcher. Avoid: phase machine, FSM.
- **Global call machine**: the always-on `Active → Terminating → Terminated` machine; services drive it by lifecycle commands.
- **Service machine**: the one machine a callflow service owns, its graph exactly the service's rules; legs are data, not machines.
- **Machine cursor** (`sm_cursors`): a machine's current-state label, one entry per machine per call, the one home of state.
- **Tracked side effect**: an outward effect a service rule declares and the framework verifies: leg message, lifecycle command, guard timer.
- **Leg message**: the tracked side effect of a SIP message the service rule authors toward a leg, with method and free label.
- **Call-lifecycle command**: the tracked side effect of the service → global hop (`BeginTermination`, `TerminateCall`, `Merge`, `Split`). ADR-0016.
- **Guard timer**: the tracked side effect of a service safety timer the rule arms or cancels, declared by `TimerType` and scope.
- **Machine deactivation**: a machine leaving the active set by its cursor removed (`ClearState`); not a side effect.
- **Lifecycle event**: what the engine tells every active service at a turn's end: attempt started or ended, leg ended. ADR-0042.
- **K8sMembership**: the EndpointSlice informer behind `topology::Membership`; the proxy routes to ready peers, the b2bua pulls all. ADR-0012.
- **Withdrawal**: a worker's endpoint leaving the routable set; a worker observing its own latches `Draining`. ADR-0031.
- **Worker identity**: one boot of one worker ordinal (pod UID or per-boot token), compared for equality only. ADR-0055.
- **Superseded**: a worker seeing its ordinal bound to another identity; it stops authoring and exits without a drain. ADR-0055.
- **Terminating member**: a worker being removed that still runs: still a replication peer, no routing target. ADR-0031.
- **Departed-address tombstone**: the proxy's memory of a departed address, `Dead` for Timer H, so late responses fail over. ADR-0031.

## Call admission set vocabulary

Definitions: [call-admission-set.md](docs/glossary/call-admission-set.md).

- **Call limiter**: the cluster-shared HTTP process counting concurrent calls per limiter id by each call's leased set.
- **Admission set**: the limiter entries (id and cap) a call holds under its key; every change replaces it whole. Avoid: reservation, permit.
- **Held**: the set the limiter last stated it holds for the call, under that statement's change number.
- **Target**: the set the call's latest admit asked for; the held set after a refused or superseded change.
- **Counted**: the held set is not empty; the call refreshes its lease while Active.
- **Change number**: the rising number every admit of a call carries; the limiter refuses one not above what it knows.
- **Runs uncounted**: the call runs on an id the held set lacks (fail open, or a set a service or route moved it onto).

## Call model vocabulary

Definitions: [call-model.md](docs/glossary/call-model.md).

- **Attempt**: one routing answer that dials and the legs it dials, with a cause, a ring deadline and an outcome. ADR-0042. Avoid: try.
- **Ring deadline** (`no_answer_ms`): how long a dialled leg may ring unanswered, run from its first 180–189. Avoid: no-answer timeout.
- **Timer scope**: what a timer guards (call, attempt, leg, obligation, setup); leaving the scope retires its timers. ADR-0042, ADR-0055.
- **Terminating timeout**: a terminating call's 32 s backstop, later to outlast a held caller dialog; its fire makes every unresolved leg terminal.
- **A-leg** / **B-leg**: the leg facing the caller (answered as UAS) and a leg toward a called party (dialled as UAC).
- **Leg kind** (`LegKind`): `a`, `destination`, `media` or `transfer-target`, defaulted from the leg id.
- **Media leg**: a leg dialled toward a media server to broker SDP and control bodies; unadopted. Avoid: MRF leg.
- **Adopted leg** / **Unadopted leg**: owned by the generic relay rules, or reached only by the service that made it.
- **Active peer**: the one pair of legs the call bridges, or none; merge and split re-point it, never a set.
- **Config generation**: one whole, immutable configuration a node holds beside others, named by an opaque `ConfigGenerationId` its embedder gives (`ConfigGenerationSource`). ADR-0076. Avoid: version, gen (a boot's epoch).
- **Pin** (of a config generation): the generation current when a call was created, held in the core slot `@generation` of its record to its end, on any node; none without a source. ADR-0076.
- **Generation values** / **Node values**: the fields of `B2buaConfig` a call reads under its pin (`GenerationValues`), and every other one, the node's own and never pinned. ADR-0076 §5.
- **Missing generation**: a call's pinned generation the node serving it cannot get from its source; the node ends the call cleanly and counts it. ADR-0076 §6. Avoid: unheld (an unheld response is another thing).

## Dialog model vocabulary

Definitions: [dialog-model.md](docs/glossary/dialog-model.md).

- **Dialog identity**: the leg's Call-ID plus the dialog's our tag and peer tag (RFC 3261 §12). Avoid: identity tag, local/remote tag.
- **Dialog state**: `Early`, `Confirmed`, `Ending`, `Ended` or retired; a dialog record stays until its call is released.
- **Retired dialog**: an early dialog the call let go of without a BYE, such as a losing callee fork. Avoid: pruned, dropped.
- **Fronting**: a caller-facing dialog fronts the callee dialogs it relays. Avoid: tag map.
- **Outbound INVITE**: the dialog-creating INVITE a leg sent; every dialog a response to it creates is minted from it.
- **Leg state**: read off the leg's dialogs and its INVITE's facts, never stored (`Leg::state`).
- **Dialog gate**: the engine step resolving a message to its dialog before any rule, refusing what the dialog does not take.
- **Not now**: a relayed request no dialog can carry yet while its own dialog lives: 500 with `Retry-After`.
- **Owned origin**: the `o=` identity the stack states on a dialog under `LegOrigin::Owned`, fixed by its first description there, its version one up per changed description (RFC 3264 §8). Avoid: SBC origin, own SDP.

## Call reaper vocabulary

Definitions: [call-reaper.md](docs/glossary/call-reaper.md).

- **Call reaper**: the module releasing every admitted call exactly once, with one CDR, through panic handling and a liveness sweep.
- **Release obligation**: a consequence of admitting a call, discharged once at release from the `Call` alone: the owed CDR, a limiter release.
- **Release queue**: the worker's unreplicated queue of limiter releases, sent batched and given up after one lease. ADR-0040.
- **Last-touched stamp**: the node-local per-call activity timestamp, the reaper's only liveness input.
- **Acting-backup terminal contract**: an acting backup ends a call only when serving an explicit BYE or CANCEL.

## E2E test-management vocabulary

Definitions: [e2e-test-management.md](docs/glossary/e2e-test-management.md).

- **Callflow shape**: a registered compiled-Rust message-sequence template over an input schema and checks. ADR-0021. Avoid: scenario.
- **Infra shape**: the label of a run's topology and clock: fake (in-process, paused clock) or real (kind cluster).
- **Test Agent**: a scenario-driven UA the framework controls (Alice, Bob1, Bob2). Avoid: client, UA, endpoint.
- **SUT** (system under test): the LB and b2bua the Test Agents exercise; the LB is the sole boundary in both directions.
- **Test case** (a.k.a. **test data**): a committed JSON of input data, checks and compatible shapes; it also feeds the load fleet. ADR-0021.
- **Endpoint config**: a JSON binding logical roles to addresses, recv-timeout and egress policy, labelled by Infra shape; loadgen reads it.
- **Check**: a declared assertion over the recorded trace, run post-call by the RFC audit engine, keyed by a message anchor.
- **Message anchor**: a project-wide message name (`initialInvite`, `answer`, `bye`, …) a shape publishes and checks bind to.
- **Check set**: a committed reusable JSON bundle of checks keyed by message anchor, referenced by name.
- **Explanation** (`rfc_rules::loss`): whether a recorded loss explains a finding: yes, no, or can't tell here. ADR-0071.
- **Loss-fact view**: every copy of a message any copy of which was lost or held, beside the message view. ADR-0071.
- **Loss-fact store**: a load call's provider of its loss-fact view, fed by the mux taps, sized by dialogs, losses and holds. ADR-0071 §4.

## Loadgen fusion vocabulary

Definitions: [loadgen-fusion.md](docs/glossary/loadgen-fusion.md).

- **Shape descriptor**: the one declaration of a Callflow shape in the open `ShapeRegistry`, one id for Test cases and the load fleet.
- **Load body**: a shape's fallible `Send` body the load fleet drives. ADR-0021.
- **Binding pool**: a Test case's wrap-allowed pool of per-call input overlays, so one case dials a subscriber population.
- **Correlation strategy** (`sip_mux::Correlation`): how a call's key crosses the SUT: `header`, `header_templated`, `to_user`, `from_user`, `call_id` or `ruri_user`; a call may hold several keys (`CallRouting::key`).
- **Load profile**: the authored JSON run spec of the load fleet: rate, duration, robustness, overload refusal, shape mix.
- **Accepted ending**: one named way a scenario's call may end and still be a success; nothing else is accepted by default.
- **Failed step**: where a call failed, keyed `<who>[:<kind>#<index>]@<barrier>` (`scenario_harness::actor::FailedAt`).
- **check_fail** (result class): the class a sampled call takes when an attached check fails; a per-sample oracle, not a gate.
- **Fuzz wrapper** (`callfuzz::FuzzWrap`): a load body fuzzed legally from each call's seed (`fz_<id>`).
- **Settlement** (`loadgen::settlement`): a placed call's steps, in one order, from its Load body's return to its facts freed. Avoid: teardown.

## HA tooling vocabulary

Definitions: [ha-tooling.md](docs/glossary/ha-tooling.md).

- **Search path**: `tooling/hakit/content/` then the directories of `HAKIT_PATH`; a name defined twice is refused. Avoid: plug-in.
- **Incident**: a named thing that happens to the lab (`inject`, `heal`, optional `probe`); it never states a tolerance.
- **Window** (incident window): the span an event's impact is charged to, from its inject to `settle_s` after its recovery.
- **Impact class**: what went wrong with a call or a run (`setup_failed`, `call_cut`, …), from outcome records and the catalog.
- **Impact budget**: the impact one window allows per class; an unnamed class allows 0, impact outside every window is a finding.
- **Run profile**: one run in `profiles/<name>.yaml`: load streams, incident schedule, window budgets. Avoid: Load profile.
- **Load stream**: one named flow of calls of one shape at one rate from one generator. Avoid: role.
- **Call-outcome record**: the one record a caller-side generator writes per call, what the caller observed (`call-outcome.v1`).
- **Treatment catalog**: the shapes a SUT offers, how to request each and its success endings (`treatment-catalog.v1`).
- **Verdict**: a run's `verdict.json`: per-window impact against budget, unattributed impact, integrity; pass, fail or invalid.

## The HA-blind boundary

Definitions: [ha-blind-boundary.md](docs/glossary/ha-blind-boundary.md).

- **Blind crate**: a crate of single-node logic only (`side = "blind"`), its files passing the word net. Avoid: HA-free.
- **Aware crate**: a crate that may know HA (`side = "aware"`): the shell, replication, proxy, runners, harnesses, test crates.
- **Word net**: the words a blind crate never holds (`takeover`, `reclaim`, `tombstone`, `materialise`, …); no allowlist.
- **Store envelope**: what the store keeps beside a call record: worker pair, version vector, state stamp; the core reads none.
- **Off-turn request**: an HTTP request a call sends off its turn and awaits; a node serving the call from its record resends it. ADR-0039.

## Failover sweep vocabulary

Definitions: [failover-sweep.md](docs/glossary/failover-sweep.md).

- **Turn point**: a sub-point (`logged`, `applied`, `left`) of a turn at the primary, where a sweep incident arms. Avoid: safe-point.
- **Failover sweep**: every shape cut at every turn point by each sweep incident at each sync level (`just sweep`). Avoid: matrix.
- **Sweep ratchet**: `failover-sweep.ratchet`, the cells that fail today with their owning ADR section; it only shrinks. Avoid: waiver.
- **Clean end**: the SUT ending a call as RFC 3261 allows after an incident: a non-2xx final, a BYE, a NOTIFY. ADR-0055.
- **Window table**: every deviation an incident may cause, one named `W-…` row each with its tier, incidents and witness. ADR-0055.
- **Tier** (Guaranteed / Degraded / Off): how much a cell may deviate, measured from its run. ADR-0055.
- **Declared window**: an RFC-rule window or dialog-verdict waiver of the window table, open from its incident's strike. Avoid: waiver.

## The rig

Definitions: [rig.md](docs/glossary/rig.md).

- **Rig** (siprig): the capture replay, the campaign runner, their store and site, as one tool. ADR-0060. Avoid: testkit, flow viewer, tools.
- **Base**: what this repository holds of the rig. ADR-0060.
- **Pack**: one product's content for the rig, shipped in its image.
- **Test bed**: one workspace of the rig and the lab it drives. It builds nothing.
- **Image kit**: `tooling/siprig/kit`, which builds the base image `siprig` and a pack's image from it and its `pack.toml`. Avoid: tools image.
- **Rig path**: the pack then the workspace, where manifests are found. Not the HA tooling's search path.
- **Workspace**: the directory (`SIPRIG_WORKSPACE`) of the rig's roots and `rig.toml`.
- **Prebuilt install**: Rust binaries from `SIPRIG_BIN_DIR`, never cargo.
- **Not available in this install**: a feature's words when its host tool is missing.
- **Scope**: a job, a batch or a cell. Avoid: lane scope, run scope.
- **Job**: one launched replay or campaign. Its scope is the widest.
- **Batch**: the cells a lane runs between a stand and a drain; a `batches` row under its job, or its sweep where the replay is no job.
- **Claim**: what a case expects of one collector. The cell ends without waiting for it.
- **Export**: records a cell's or a batch's own process leaves under a collector's name.
- **Collector**: a plug-in that reads the lab around a scope: records, verifications, attachments, keys. Avoid: gatherer, hook, probe.
- **Judge**: a plug-in that answers for the cells of a scope from their claims and their records.
- **Operation**: a plug-in that changes the lab (`inject`, `heal`, optional `probe`) under the HA tooling incidents' rules, in its own format.
- **Setup**: the operations a named campaign injects after provisioning and heals in reverse when its job ends, however it ends.
- **Job event**: an operation's phase on a job (`inject`, `heal`, `recovered`, …), on the runner's and wall clock; a `job_events` row.
- **Verification**: one named line of a cell, a batch or a job, with a source and an answer. Avoid: check (the RFC audit's), finding.
- **Answer**: `pass`, `fail`, `not checkable`, `pending`, `not checked` (the lane does not make it).
- **Not requested**: a verification the collection level or the lane did not ask for. It is no line.
- **Final status**: what a cell's verifications come to: `pass`, `pass, with stated differences`, `fail`, `fail, still verifying`, `ok so far`, `unverified`.
- **Stated difference**: a failed header check the lane's `[differences]` states as its system's difference from the reference; a `stated` line, deciding nothing. Avoid: accepted delta, waiver.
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
- **Part**: a named lane property beyond its SIP target: a file several lanes may name, its schema declared by a pack or workspace.
- **Target** (lane): what a lane's cells run through, its file's `[target]`: an ordered chain of elements and where the rig's endpoints bind at its two ends.
- **Element**: one system of a target's chain, with an address per side, whether media crosses it and its Call-ID rule (`kept` or `replaced`).
- **Two-sided element**: an element whose called side differs from its caller side: it takes SIP from each side at an address of its own, and each party's requests and the system's to it use that party's side, its address and port: every request of the system's the run records is checked against it.
- **Planes**: what a case injects around a lane's target: its signalling, its media (which implies its signalling), or both; its signalling where it states none.
- **Packet model**, **audio model**: how a lane's shape-mode media is judged, by RTP numbering (the default) or by the audio each listener played out. Avoid: audio mode.
- **Registration seam**: what a product registers into the replay library: backend double, simulated SUT, in-process verifications, exports.
- **Case source**: a module that yields compiled cells.
- **Reference pack**: the pack this repository ships to exercise every seam. It has no test value.
- **Lab left changed**: a job's mark when a `close` or a `heal` failed twice.
- **Call facts**: the `@sip/pipeline` module a rule reads a call through, off a position in a capture or a case document. ADR-0061.
- **Timeline**: call facts' list of a call's messages, each with its leg, hop, transaction and source message or step. ADR-0061.
- **Leg** (rig): one attempt at one position of a capture or document; its outcome its last opening transaction's final; not the call model's leg. ADR-0061.
- **Delta rule**: a named replay-vs-capture difference, classed after the run by lane lists; not an Exemption. ADR-0062.

## Media relay vocabulary

Definitions: [media-relay.md](docs/glossary/media-relay.md).

- **Media relay**: what forwards a call's media datagrams between its two far parties, unread (`media-relay-core`, `media-relay`). Avoid: media leg, RTP proxy.
- **Relay session**: one call's media path through a media relay, named by its controller; two relay sides. Avoid: media session.
- **Relay side**: one end of a relay session: a port pair facing one far party. Avoid: leg, peer.
- **Relay interface**: the network interface a relay side opens on, named in the opening of its session; a route states it for each side (`call::features::MediaInterfaces`), a side it leaves unnamed on the relay's choice, fixed for the session's life; a re-ask of an undecided call opens on its own route's, whatever an earlier owner's opening named.
- **Port pair**: a relay side's local ports, RTP on the even one and RTCP on the odd one above; never-used pairs lowest first, then released ones in the order freed.
- **Far address**: the address a relay side's controller states for its far party (its SDP's, RTCP explicit or on the port above): the one source the side hears and where it sends, RTP only while the party's stated direction receives, RTCP whatever the direction; never on the relay's own IPs or port 0.
- **Strict source**: a relay port dropping, and counting, every datagram not from exactly its side's stated address of the port's component; before an address is stated the side hears no one.
- **Learning window**: the time from a statement that changes a learned relay side's addresses or its source (`media_relay_core::LEARNING_WINDOW`) in which each port forwards a source ranked at least as near the stated address as any before it and holds the last one; at its end the source held is final.
- **Inactivity notice**: what a relay session raises once when the relay forwarded none of its datagrams, RTP or RTCP, for the inactivity time; it stays until released.
- **Session gone notice**: what a relay raises when it lets a session go with no release from its controller; each notice carries the session's name and the notice address last stated for it (`media_relay::RelayNotice`).
- **Relay session gone**: what the engine learns from a far address the relay answers not held, or from a session gone notice the host delivers; one internal event reaches the live call of the session's incarnation on its node alone, never bringing a call in, and the call ends (BYE, CANCEL, the caller's 503), counted by source and outcome (`b2bua::anchor::session_gone`).
- **Notice inbox**: the bounded inbox a host gives a worker with its relay (`MediaRelay::with_notices`); the host delivers each session gone notice it has confirmed through its sender, never waiting, and a full inbox drops the notice, counted (`b2bua::anchor::notice_channel`).
- **Media record**: what one relay session carried and how its release ended (released, unreported, not held, refused, given up), keyed by the call's incarnation as its CDR carries it; one per release the worker's command queue settles, handed to a bounded buffer and written off the call's path to the sink the host gives, a full buffer or a refusing sink dropping it, counted (`b2bua::anchor::MediaRecord`, `MediaRelay::with_records`). Avoid: media CDR.
- **Simulated relay**: the media relay on the simulated fabric under the paused clock, as tests run it; where it and the rtpengine media port's relay differ: [docs/glossary/media-relays-compared.md](docs/glossary/media-relays-compared.md).
- **Anchored call**: a call the B2BUA holds a relay session for, from its initial consult to its end, the session named from the call's incarnation and its release owed from the call's creation write; every description it puts on a leg names the relay side facing that leg (`b2bua::anchor`). Not a message anchor, nor a max-duration anchor.
- **Attached early dialog**: the early dialog of a forked callee whose description the callee side states before the answer: among the live dialogs that stated one, a dialog claiming early media (RFC 5009) first, then the highest rank; with none left, or at an answer whose address the stack does not hold, the side is closed (the unspecified address, `inactive`), counted.
- **Media port**: what a worker asks of a media relay (`Open`, `Far`, `Unaddressed`, `Release`, `List`, `Probe`), a session known by its name from any node; the opening passes the queue's admission, its own bound and the breaker, every other command leaves through the worker's command queue, keyed by name, sent by a pool one command per name, and flushed at a drain (`b2bua::anchor::AnchorPort`, `RelayBounds`).
- **rtpengine media port**: the media port over an rtpengine daemon's NG control protocol (`media-relay-rtpengine`, `rtpengine-ng`): one relay call a session, an opening a placeholder `offer` then `answer`, a far address an `answer` toward the side's tag, a release a `delete`; each static audio payload type listed; a cookie sent again only for a retry.
- **Media feature**: the cargo feature `media` the anchored call compiles under, off by default; the `@` core slots of a call's ext are the core's in both builds (`just media-off`).

## RTP wire vocabulary

Definitions: [rtp-wire.md](docs/glossary/rtp-wire.md).

- **Serial number**: an RTP sequence number (`Seq`) or timestamp (`Timestamp`), which wraps; compared and subtracted only by RFC 1982 arithmetic, never as a plain integer. Avoid: counter.
- **Extended sequence number** (`ExtendedSeq`): a sequence number with its stream's wraps counted above it (RFC 3550 A.1); plain integer order is the stream's order within one numbering, and the tracker's restarts order the numberings.
- **Arrival**: what a sequence number is to its stream so far: in order, a duplicate, reordered, a jump, or the restart a jump confirms (`SeqTracker`); all but a jump count as received.
- **Reception**: the RFC 3550 A.3 figures of one source a report block carries: expected, received, cumulative loss, and the interval's fraction lost (`SeqTracker::snapshot`).
- **Padding-only packet**: an RTP packet whose padding takes every byte after its header; read with an empty payload, a departure from RFC 3550 A.1, as is an extension that ends the datagram.
- **Compound packet**: the RTCP packets of one datagram, walked in order; the walk checks each packet's version and lengths, the caller the rules of the whole. Avoid: RTCP bundle.
- **Shared port**: a port carrying RTP and RTCP, told apart by the second octet (RFC 5761 §4). Avoid: muxed port.

## RTP player vocabulary

Definitions: [rtp-player.md](docs/glossary/rtp-player.md).

- **Player**: the RTP endpoint of the tests, the rig, the load generator and replay: a stream and a listener on an RTP endpoint, RTCP on the port above when bound as a pair (`rtp-player-core`, `rtp-player`). Avoid: talker.
- **Script**: the verbs one play sends in order: say PCM, stay silent, send a telephone event, hold until resumed, restart the stream.
- **Play**: one script being sent; it starts at its instant or after the previous frame, ends at its last packet or trailing silence or hold, and a later play replaces it. Avoid: playback.
- **Event packet**: one packet of a telephone event, due once the event lasted the duration it states (RFC 4733 §2.3.5); the final three times at its end.
- **Numbering**: a stream's SSRC with its first sequence number and timestamp, drawn from the seed at the start and at each restart; within it the timestamp follows elapsed time.
- **Talkspurt**: audio packets each following the previous with no gap; its first carries the marker (RFC 3551 §4.1).
- **Seed**: the value a stream draws its numberings from, by its own generator; one seed, one script, the same bytes.
- **Listener**: what reads an endpoint's two flows into what it heard: decoded PCM in arrival order, events, per-SSRC reception and RTCP; bounded per SSRC.
- **Playout**: the audio a strict receiver plays of a listener's tape: by timestamp through a playout buffer of a fixed depth, late packets not played until a few in a row resync it, copies once, each source on its own once two of its packets follow in sequence and two at once added, truncation said.
- **Frame comparison**: the audio played set against the audio sent, frame by frame, the alignment following a path that delays, renumbers, re-stamps or closes a gap; it yields which sent packets were heard.

## Agent media vocabulary

Definitions: [agent-media.md](docs/glossary/agent-media.md).

- **Agent media** (`Agent::media`): a scripted agent's player, bound through the run's media view on its first ask, the descriptions it states and takes, what it says and what it heard. Avoid: talker.
- **Own clip**: the reference clip an agent's media says unless told otherwise: the clip of its name, else the first no other agent of the run says.
- **Media variant**: the canonical call with media (`callflow::Call::with_media`): both parties say their own clips from the answer to the BYE, and `finish` judges what each heard. Avoid: media call.
- **Listener judgement**: the run's end check of what a listener heard of its speaker (`AgentMedia::hears`): no window of another clip, and the milliseconds lost measured against the listener quality.
- **Listener quality**: what the listener judgement or the media measure accepts (`ListenerQuality`), three judgements, the worst the verdict: the cut at the start within its 500 ms window, the longest silence in the middle (one span whatever its causes) within 500 ms, the total in the middle by its ratio alone, within 5 % of what was owed once past 200 ms; past 200 ms or 1 % degraded; `Harness::listener_quality` and `Harness::measure_quality` set another, `Harness::simulated_relay` the strict pair (ADR-0082 §12).
- **Media measure**: what the media rules count rather than gate, per flow (an element's kept owed packets, a sender's early media), at the flow's own packet time, judged against the listener quality whether or not a party listens; a flow's `cut-at-start` and `lost-in-middle` are two findings (ADR-0082 §11).

## Media trace vocabulary

Definitions: [rtp-trace.md](docs/glossary/rtp-trace.md).

- **Media bind**: an endpoint a scene binds through the recording's media view (`media_view`, `Harness::bind_media_peer`); a datagram between two media binds is media, whatever it reads as. Every other bind is a SIP bind.
- **Media record**: one datagram between two media binds: stamp and instant of its send, source, destination, its RTP or RTCP header fields or, unreadable, its length, payload length and payload hash, fate; fixed size, never the payload (`MediaRecord`).
- **Payload hash**: the 64-bit FNV-1a hash of an RTP payload without its padding, or of any other whole datagram; packets of two hops compare by it (`PayloadHash`).
- **Fate**: what became of a recorded datagram: in flight (no fate seen, as a capture sees every packet), delivered, lost by the loss model, or refused.
- **Flow**: one direction of media for one source: source, destination, SSRC; what a trace is queried by.
- **Stream**: the RTP packets of one flow, viewed as one span with its counts, payload types and events (`StreamView`); a ladder draws it as one bar. Avoid: call leg.
- **Stream event**: what happened in a stream at one packet: start, an SSRC change (the stream takes over a path every earlier stream left), a marker, an RFC 4733 event, a gap (a silence of the sender), stop.
- **Media statement**: one description's first audio stream as one message of a capture's leg carried it, at its hop, by its author; the addresses it states make a capture's datagrams media (`sip_pcap::media::Statement`). ADR-0077.
- **Attachment**: the statement a capture's flow belongs to, the one of its destination in force at its first packet, else of its source, and which ends were stated (`Attachment`, `AnnouncedBy`). ADR-0077.
- **Start unseen**: a hop of a captured call with no initial INVITE in the capture; its session's media is judged against the signalling only from its first answered exchange the capture shows (`Session::opening_unseen`, `Signalled::StartUnseen`). ADR-0077.
- **Capture copy**: one packet a capture wrote twice, identical and within the dedup window by any probe once aligned; counted on its flow, not kept. ADR-0077.

## Media rules vocabulary

Definitions: [rtp-rules.md](docs/glossary/rtp-rules.md).

- **Media rule**: a rule over a media trace, with a `media-` token and an RFC reference or "this project's rule" (`rtp-rules`).
- **Media finding**: one kind of fact on one flow, at its first packet, with a short fact and a count of the later ones. Avoid: violation.
- **Purpose**: screening (a capture's quality, never failing) or asserting (a gating finding fails the test).
- **Level**: gating (an RFC MUST) or advisory (a SHOULD, a note).
- **Fitness**: a screened stream's result: fit, fit with notes, unfit.
- **Explained gap**: sequence numbers a flow skips that the trace records lost or refused on an earlier hop; a note.
- **Signalling (of the media rules)**: each session's exchanges (an offer and its outcome) and its end, who ended it and when; the caller fills it (`Signalling`).
- **Exchange (of the media rules)**: an offer and its outcome, answered, refused or pending; an answer puts both descriptions in force, for the answerer at its send, for the offerer at its delivery (`Exchange`).
- **Element (of the media rules)**: a named set of ports that forwards media untouched (a relay), with timed pairs; each copy out of a port must equal a packet that reached its pair at that packet's arrival, and its hops in are counted (`Elements`, `Forwarding`).
- **Party of a port**: an address that sent to an element's port, or that the port forwarded a copy to, since the port's latest pair was stated; a copy toward another port's party is crossed.
- **Owed packet**: a packet in an element must forward: seen to reach it, passing the rules against the signalling, from the peer in force for the port it reached, both of the element's legs settled on the end each leg's offerer follows, not ended and open toward the far party at its arrival; kept, it is not-forwarded, charged to the element, gated by a test that asserts and measured by one that measures.
- **Tolerance**: the slack of the rules that compare instants; exact on the paused clock, a few milliseconds on a capture.
