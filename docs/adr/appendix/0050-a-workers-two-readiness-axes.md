# Appendix: A worker's two readiness axes: serving dialogs, accepting new calls

The decision part is [ADR-0050](../0050-a-workers-two-readiness-axes.md).

## Owner

`crates/sip-message` (the `X-Readiness` and `X-Incarnation` headers),
`crates/b2bua/src/repl/readiness.rs` and `router/responses.rs` (the worker's
state and its OPTIONS answer), `crates/b2bua-runner-kit/src/probe.rs` (the
admin routes), `crates/sip-proxy/src/registry/` and `health/probe.rs` (the
proxy's view of a worker), `strategies/load_balancer.rs` (target selection,
the cookie's `w_bak`), `load_observer/observer.rs` (the stale-payload sweep),
`crates/sip-proxy/src/health/dead_notice.rs`, `crates/sip-message`'s
`dead_notice.rs` and `crates/b2bua/src/router/dead_verdict.rs` (the dead
notice),
`crates/sip-proxy-runner/src/readiness.rs` and `main.rs` (`/readyz`, the boot
probe), the proxy chart's VRRP check, `crates/sip-txn/src/layer/event_receiver.rs`
and `events.rs` (the keepalive lane), `event_age.rs` (the queue's delay),
`crates/b2bua/src/overload/event_queue_gate.rs` and
`crates/b2bua-runner-kit/src/runner_env/event_queue_env.rs` (the event-queue gate).

## Context

A worker told the proxy one thing about itself, "ready or not", on its OPTIONS
answer, and the proxy used it for two different questions: may this worker
take a new call, and may an in-dialog request of a call it owns reach it.

- A gating backend's open breaker made a worker answer OPTIONS `503`
  not-ready (ADR-0043 §11). The proxy treated a not-ready primary like a dead
  one for in-dialog requests, sent them to `w_bak` only when the backup was
  `Alive`, and otherwise ran a fresh selection that never falls back for an
  in-dialog request. With the backend down for the whole cluster, every
  in-dialog request of every established call, the BYE included, got `503`
  `no_target_available`, and the calls stayed up on the workers. With one
  worker gated, its in-dialog requests went to its backup and forced a
  takeover of calls the worker still held.
- The `503` carried no load payload, so the proxy's stale-payload sweep
  floored the fallback worker's admission cap to 1 cps and the proxy refused
  new calls itself: no worker saw them, and no record of them was written.
- The fresh-pod guard sent every in-dialog request but ACK and CANCEL to
  `w_bak` for 20 s after the proxy first saw a worker. The cookie names no
  incarnation, so the guard also diverted the dialogs a worker created after
  it joined, and, after a proxy restart, every dialog of every worker. The
  case it was built for (a worker routed before its first OPTIONS answer) is
  covered by `Unknown` health and by the worker's own Ready gate, which
  latches only once its partition is bootstrapped and current and its bulk
  reclaim's park pass ended.
- A freshly started proxy answered `503` to everything, in-dialog requests
  included, until its first probe round, a full probe interval after boot.
- Taking a worker or a whole site out of service cleanly needs a state that
  refuses new calls and keeps serving established ones for as long as the
  operator wants. The only "no new calls" state was the terminal `Draining`
  of a SIGTERM, which hands every call over within seconds.

## Decision

### 2. The OPTIONS answer

A worker answers its peer proxy's OPTIONS `200`
whenever it serves dialogs (Ready, Cordoned, Draining), always with its
load payload (`X-Overload`), its `X-Readiness`, and its `X-Incarnation`
(the process's boot generation, ADR-0011 X9). It answers `503` only while
NotReady (not yet bootstrapped, or its bulk reclaim's park pass not ended),
with its `X-Incarnation` and no payload.

```
X-Readiness: new=accept
X-Readiness: new=refuse; cause=backend
X-Readiness: new=refuse; cause=cordoned
X-Readiness: new=refuse; cause=draining
X-Readiness: new=refuse; cause=overload
```

`cause` is free text for metrics and logs; the proxy acts on `new` alone.

The worker holds no transaction for an out-of-dialog OPTIONS: every copy
is answered afresh under a To-tag derived from the request (RFC 3261
§8.2.7), so a retransmitted probe can draw a newer payload or readiness
than the copy before it.

### 3. The proxy's view of a worker

The proxy's view of a worker is health `Unknown | Alive | Dead` plus
acceptance. A `200` makes it `Alive` and sets acceptance from `new` (an
absent header reads `accept`); a `503` sets acceptance to `refuse` and
leaves health as it was; any other final response makes it `Alive` and
keeps acceptance. Missed probes (`HEALTH_THRESHOLD`) and the departed
address tombstone (ADR-0031 D4) make it `Dead`. The proxy has no `Draining`
health and reads no `503` Reason text.

A turn of a worker's health to `Dead` is a **dead verdict** from `Alive`, or
from `Unknown` while its endpoint reads ready; and so is an answer of a worker
read `Alive` (or `Slow`, ADR-0069) naming another incarnation than the last one
read, an in-place restart the probe never missed: the old process is told dead
first, then the new answer applies (§8). A readiness flip is no verdict: in-dialog
routing follows the probe's reading alone. The proxy tells a verdict to every
other `Alive` worker, routed or not, on an out-of-dialog OPTIONS carrying the
notice, signed with the cluster key the workers share (ADR-0055 §12) over the
ordinal, the telling proxy process's incarnation and the notice's number in it,
one per verdict:

```
X-Worker-Dead: worker-0; proxy=9f3a01c2d4e5b607; n=12; sig=<base64url>
```

A departure, a readiness flip and the silence of a worker not ready that never
answered, a booting pod, are no verdict. A worker takes a notice only when it
verifies and its number stands above every one it took from that proxy
incarnation on that worker; no clock is compared, so a proxy whose clock
stands apart from the worker's is heard all the same. An equal number is a
repeat of the verdict taken, a lower one is refused and counted
(`b2bua_dead_notices_refused_total`). What a proxy incarnation told is held
`B2BUA_DEAD_VERDICT_HOLD_MS` (42 s, at least Timer F, the last a repeat of its
notice arrives) from the last notice heard of it; a boot refuses a shorter
hold. A proxy with no cluster key tells nothing and a worker with none trusts
nothing. A worker takes each verdict once, however many copies reach it, and
runs on it the takeover half of the departure sweep over the calls it backs
for the dead worker (ADR-0047 D1, D2) once its own replication stream from
that worker confirms the death: the proxy now routes their traffic to it, and
the stream tells a dead worker from a live one the proxy misread, whose
traffic it relays to that worker. An undecided call's decision is asked again
there (ADR-0047 D4).

### 4. In-dialog routing reads liveness only

A request carrying a verified
cookie goes to `w_pri` while `w_pri` is `Alive`, whatever its acceptance;
otherwise to `w_bak` while `w_bak` is `Alive`. It never runs a fresh
selection. An `Unknown` worker (just joined, re-hosted, of a new
incarnation, or before a proxy's first probe answer) is not routed. A
worker that refuses new calls keeps every dialog it owns, and no takeover
is caused by its acceptance. A CANCEL goes where its INVITE went while
that node is an `Alive` worker its cookie names, and a retransmission
repeats its first copy's target on the same terms; otherwise each follows
the cookie.

### 5. No answer without a target

An in-dialog request whose two workers are
both absent or not `Alive`, or that reaches a proxy before its first
worker view, is dropped and counted
(`sip_proxy_no_target_dropped_total{kind}`), never answered `503` (but on a
connection, ADR-0090 §4): the
sender's retransmission reaches the next view. A worker that receives a
copy of a replicated call's initial INVITE (the call's CSeq, and a branch
naming the call's server transaction, unanswered or answered 2xx in the
record) takes the call over, whichever worker the cookie names: the copy is
absorbed by the transaction the record rebuilds, which repeats the 2xx the
record holds. The worker holding the record serves the call; when the
primary still lives, the callee may get the dialled INVITE twice under one
branch. A call whose routing decision the record does not hold is no
copy's: the decision may be in flight at a primary the proxy misread dead;
a confirmed verdict, the departure or a reclaim asks it again (ADR-0047 D4). An initial INVITE whose cookie
names another primary and that copies no such record gets no final while
this worker hears that primary on its replication stream, or holds a record
of the call the INVITE's identity and CSeq opened
(`b2bua_foreign_invite_copies_dropped_total`; its transaction, which arms no
100 before a consult (ADR-0070), is relinquished with nothing sent, however
long the router lags): the primary still owns that transaction, and a final
from this worker would end the caller's. One whose primary reads dead here
(a confirmed verdict, or a confirmed departure) gets the bare `503` and no
call is born (`b2bua_new_calls_total{reason="primary_dead"}`): no living
worker holds its transaction, and the previous hop reroutes the call. The
`503` waits, the copy's transaction unanswered, until the primary's
replication address refuses a connect, or the start bound (ADR-0070)
counted from this worker's first receipt of the copy has passed:
the primary received the INVITE no later, so a stalled primary that thaws can
no longer start the call; the copy is judged again then. While the stream
does not hear the primary, the copy is held as a routed message is (ADR-0047
D1): judged again once the stream confirms the death, dropped once it
refutes it.
Accepted residuals:
- a copy of an undecided call whose primary really died is dropped: the
  confirmed dead verdict (§3) takes the call over and asks its decision again;
- a copy reaching the backup while its stream still reads the dead primary
  heard, up to 750 ms after the last frame, and no confirmation of the
  primary's death is pending there, is dropped; the caller's next copy is
  held and answered (a copy that finds a confirmation pending is held at
  once);
- a copy reaching a worker that runs no Backup flow from its primary (its
  Backup gate not latched yet after a restart, or the primary not listed in
  its membership yet) is dropped: a live primary misread dead may still
  serve it, and a dead one leaves the caller to her Timer B; both
  conditions are short and need the primary's death or misreading besides;
- a primary whose whole process froze, its socket included, reads the
  INVITE from its receive backlog at the thaw and stamps its receipt then:
  the INVITE's age is unknowable to it, so its start bound does not cover
  the time it spent frozen. A freeze longer than the backup's confirmation
  plus the start bound (about 6 s at the defaults) can let it start a call
  whose caller the backup already refused, and ring the callee; only the
  INVITEs read from the backlog at the thaw are exposed;
- a discovered pool whose watch never delivers a listing never has a first
  view, so every request is dropped: an initial INVITE ends on the caller's
  Timer B instead of a fast `503`; the drop counter and `/readyz` show it.

### 6. New calls

A new dialog goes to an `Alive` accepting worker. When none
accepts, it goes to an `Alive` refusing one (the fallback of ADR-0043 §12),
which answers it with its own refusal and writes its call record. The proxy
authors a refusal of a new call only from its own overload gates (the
self-gate and the per-worker admission cap, ADR-0009 X6), never from a
worker's state. The stale-payload sweep caps only a worker whose payload is
stale while it is `Alive`: a `200` always carries one, so a refusing worker
is never floored by it.

### 7. The cookie's `w_bak`

The cookie's `w_bak` is the rendezvous winner among `Alive` accepting
workers other than the primary, and among all `Alive` ones when none
accepts. A worker leaving the service is not chosen as the backup of new
calls while another is alive, and a cluster that refuses everywhere still
replicates. With no other worker alive, it is the winner among the other
ordinals the proxy knows and does not read alive (ADR-0055 §8); it is
empty only when the proxy knows no other ordinal. A gone worker is known
while an endpoint lists its pod, or for `DEPARTED_ADDRESS_TTL_MS` after its
address departed. The worker replicates to
the cookie's `w_bak`, unchanged.

### 8. No fresh-pod guard

The guard, its 20 s window and its promotion
reason are removed. A worker joins `Unknown` (ADR-0012 D4) and is routed
once a probe answers `200`, its endpoint ready or none ready (§11), which its
Ready gate allows only after its partition is bootstrapped and current and
its bulk reclaim's park pass ended; a
worker that answered while it read not ready is routed as soon as it reads
ready. The calls its backup changed while
it was away are folded by on-demand reclaim, stand-down (ADR-0047 D7) and
the version vector (ADR-0014). The proxy resets a worker to `Unknown`
when its `X-Incarnation` changes, so a restart in place at the same address
is never routed on the previous process's health. The cookie format is
unchanged.

### 9. The worker's states

- **NotReady**: not yet bootstrapped, or its bulk reclaim's first park pass
  not ended (ADR-0055 §8); OPTIONS `503`.
- **Ready**: accepting, unless a gating backend's breaker is open, which
  reports `new=refuse; cause=backend` and refuses new calls (ADR-0043 §10),
  or else the event-queue gate refuses, which reports `new=refuse;
  cause=overload`. Never latched. The gate reads, when it reads, the
  transaction event queue's depth, and the delay of the two queues a
  request crosses to reach the router: the larger of the age of the oldest
  event waiting in the event queue and the wait of the oldest datagram in
  the inbound UDP queue ahead of the transaction layer (an empty queue
  reads zero), so a router or a transaction layer that takes nothing still
  reads a growing delay, and the backlog trips the gate wherever it sits.
  It refuses at the refusal depth
  (512) at once, and on the delay once it has stayed at or past the
  refusal delay (300 ms, below T1) for the refusal interval (150 ms,
  CoDel's persistence: a CPU-quota throttle gap, or a slow turn shorter
  than the two together, trips nothing; a single turn of at least 450 ms
  trips it on the next reading, and while the gate is read 450 ms is the
  longest one event waits before the worker refuses). It accepts again once depth and delay have both stayed at or
  below their accept bounds (64, 50 ms) for the hold (3 s, at least two
  probe intervals). The router reads it at each event it takes, the
  OPTIONS answer at each probe; each reading is a clock read and a few
  atomics, the transaction layer stamping each event as it enters the
  queue, with no lock on the event path.
  The same gate is the event-queue rung of the worker's admission ladder
  (ADR-0037 item 11): a new normal INVITE that still reaches the worker
  while the gate refuses gets the ladder's `503` as it arrives, ahead of
  the queue it would wait in, from the gate's first refusing reading on,
  before any probe reads it; emergency INVITEs and in-dialog requests are
  never refused by it. Only the router reads the gate, so a router held in
  one turn writes no refusal: the transaction layer reads the event
  queue's age itself as each new INVITE arrives, and refuses from that
  same 450 ms (ADR-0037 item 11). The inbound queue's wait persists only
  across readings of the gate: it counts from the first reading that finds
  it past the refusal delay, never from before, so one datagram left
  stale by a pause of the whole process trips nothing, and no stage
  refuses on a single reading of that wait. The ingress brake reads the
  gate's state as each datagram arrives, and makes the gate's refusal of a
  new normal INVITE there, ahead of the queue the calls in progress wait
  in, counted under the gate's reason: while the gate refuses, that queue
  holds no new call. The bounds, their defaults
  and the boot checks between them are the runner's `B2BUA_EVENT_QUEUE_*`
  grammar. The proxy keeps a refusing worker `Alive` and every dialog it
  owns on it (§4), and places new calls elsewhere (§6): a worker whose
  process is starved of CPU while its load signal reads low sheds new
  calls instead of being read dead and taken over.

  The limit: shedding new calls frees the CPU they would cost, no more.
  The 450 ms is the wait of the oldest datagram at the trip; what queued
  behind it while arrivals outran the takes waits that long times the
  ratio of the two rates, then less as the queue drains. A worker with the
  CPU its calls in progress need serves them, late by that much at the
  trip. A worker with less CPU than its calls in progress need sheds
  every new call and still falls behind: its inbound queue grows to its
  bound, requests inside its dialogs time out and calls end. In both cases
  its probes are queued ahead of the backlog (§12), so while they reach
  that lane it stays `Alive`, keeps its dialogs and is not taken over: the
  damage of the second case then stays on its own calls. §12 lists where a
  probe can still be late. ADR-0049 §2.11 states what each depth may cost.
- **Cordoned**: `new=refuse; cause=cordoned`. New calls that reach it are
  refused (bare `503`, its call record written); every established dialog
  is served normally. Reversible, no timer of its own: the operator's next
  step uncordons it, sends SIGTERM, or releases its calls (10). The cordon
  is held by the process: a restart clears it.
- **Draining**: SIGTERM or withdrawal (ADR-0031 D6); terminal;
  `new=refuse; cause=draining`; the handover drain of ADR-0031 D2,
  unchanged. A cordoned worker that receives SIGTERM drains the same way.

### 10. Operator routes

The operator routes are on a listener of their own bound to the worker's
loopback (`B2BUA_ADMIN`), reached through `kubectl port-forward`; the
probe server and every SIP face answer none of them:
- `POST /admin/cordon`, `DELETE /admin/cordon`; `GET /admin/cordon` returns
  the state, the live call count and the worker's pid. Gauge
  `b2bua_cordoned`.
- `POST /admin/release-all` releases every call the worker owns without
  signalling: each established call's record is closed (answered, ended
  now, cause `operator_release`), its admission holds freed and its replica
  deleted on the backup, and its dialogs dropped; no BYE is sent and no
  backend is consulted. A 2xx still owed its ACK is ACKed, and a leg
  still ringing (a transfer target) is CANCELled, as in setup. A later in-dialog request for it is answered
  `481`. A call still in setup is aborted as usual: `503` to the caller,
  CANCEL to the callee. Only an explicit call releases; neither a cordon
  nor a SIGTERM does.

### 11. The proxy's readiness

`/readyz` is Ready when SIGTERM has not
latched, no recv shard is stalled, and at least one worker is `Alive`;
acceptance plays no part, so a backend outage across the cluster never
turns the proxy NotReady. A starting proxy probes every listed worker as
soon as it binds and is NotReady until its first worker view (the first
registry snapshot and one probe round). A node announces the proxy's
addresses exactly while `/readyz` passes, which also requires the external
face usable (ADR-0056 §3); the livenessProbe keeps reading `/healthz`
alone.

The proxy probes every worker present in the slice and not `terminating`,
routed or not. While one reads ready, only the ready ones are routed. **While
none reads ready the proxy routes on the probe's answers**: every worker
present and not `terminating` stands in its view on the health the probe holds,
so those that answer are `Alive` and those that stay silent are not. The slice
then speaks of the orchestrator's reach to the nodes, not of the workers: a
node controller that loses their heartbeats marks every endpoint not ready
while the workers serve, replicate and do not drain (ADR-0031 case 3b,
ADR-0055 §6). The rule reads the slice and the health as they stand, with no
state of its own and no timer:

- **The fleet flips one worker at a time.** Each flip with a ready member left
  leaves the routing and is told as a verdict, which the worker's stream refutes;
  its in-dialog requests go to its backup meanwhile (§4). The last flip empties
  the view, tells nothing, and the workers left before it are routed at once on
  the health their probes kept.
- **A worker that does not answer** reads `Dead` by the usual misses, whatever
  its endpoint says, and that is the verdict (§3). A fleet booting silent, or a
  stalled worker (ADR-0033 §4), is no worker: `/readyz` fails and new calls get
  the proxy's refusal until the routes withdraw. A whole fleet crashing on live
  nodes is read by the probe, 2.6 to 3.6 s, and not by its flips; `/fitz` turns
  unfit on the isolation window, 2 s, so the withdrawal comes about as it does
  with a ready member left, and new INVITEs reach a dead worker for about 2 s.
- **A `terminating` worker never counts**, and the proxy stops probing it. Every
  member terminating is no worker.
- **It ends** at the first reading of a ready member: routing follows readiness
  again. A worker still not ready leaves the routing with no verdict, nothing
  about it having changed, and its in-dialog requests go to its backup until it
  reads ready, as any not-ready worker's. A second emptying reopens it.
- **A worker restarted inside it** answers its probe once bootstrapped and takes
  new calls and in-dialog requests. Its reclaimed calls stay parked until a
  message arms them or its own endpoint reads ready (ADR-0055 §8), since it
  cannot tell a proxy routing on answers from one that holds no address for it.
- **A proxy started inside it** needs no memory of an earlier view: its first
  round reads the workers, and its first view latches at the round's end.
- **A proxy's own pod read not ready** is another matter: its node's speaker
  withdraws the node whatever `/readyz` answers (ADR-0056 §1).

`sip_proxy_routing_on_answers` is 1 meanwhile, and each turn logs a line.

Open: the rule reads "none ready" literally. A worker the slice still reads ready
while the probe reads it `Dead`, beside a not-ready worker that answers, leaves no
worker to route to. Say w1 reads not ready and w0 powers off: the probe reads w0
`Dead` within 3.6 s, the slice reads it ready until the node controller's grace
runs out, 45 to 53 s after the loss (measured), the projection holds only w0,
`/readyz` and `/fitz` fail, every proxy withdraws, and in-dialog requests are
dropped as unroutable. About 50 s; as long as the cut when only the path from the
proxy to w0 is cut, bounded by w1's own toleration of the orchestrator's eviction.

A worker out of the routing while another reads ready stays one the proxy knows:
its address reads `Dead` for as long as it is a member, so its own requests leave
as a worker's. The answers to them follow the owner rule to its backup, so a
keepalive falling due then is unanswered and ends the call at Timer F
(`no_worker_reads_ready.rs`, the keepalive cell), and a call whose two owners are
both out, with a third worker ready, has its in-dialog requests dropped for as
long as that lasts.

### 12. The keepalive lane

The worker's transaction layer passes each
out-of-dialog OPTIONS (§2: no transaction) that is a probe signed with the
cluster key up on a small bounded lane of its own, apart from the event
queue. The signature (`X-Probe-Signature`, HMAC-SHA256 of the request's
Call-ID behind a domain of its own, base64url) is the proxy's: its health
probe and its dead notifier sign every OPTIONS they send, and a proxy with
no key signs none. Any other out-of-dialog OPTIONS is still answered with
no transaction, but rides the unattributed lane (§13), counted under its
Call-ID's budget and dropped by an engaged brake, so a stranger's OPTIONS
never take the probes' room. A worker with no cluster key (replication off)
can verify no signature, so it takes every out-of-dialog OPTIONS on the lane
and ahead of the brake, a stranger's included, and warns at start
(`keyless_worker_probe.rs`). A full lane drops the newest and
counts it (`b2bua_txn_keepalive_lane_drops_total`), and the prober
repeats. The router takes the lane first whenever it waits for work, but
after an OPTIONS turn takes other ready work first for one turn, so a
steady stream of probes starves nothing: a probe waits for the turn in
progress and, when that turn was itself an OPTIONS and other work is
ready, one more turn, never behind the queued call and transaction
events. The answer is built on the router loop as for any
event, and the dead notice it carries (§3) is taken right after it, so
verdicts apply in the order their OPTIONS arrived. A frozen or
partitioned process, and a wedged router loop or transaction owner,
still answer nothing and are still read `Dead` (§3). The inbound UDP queue
ahead of the transaction layer has the same lane: the ingress brake reads
every arriving OPTIONS, whatever the queue holds, and queues a signed
probe on a lane of 64 that the transaction layer takes ahead
of what waits, in turn with the queue while both hold a datagram. A probe
then waits for the transaction owner's turn in progress, one more, and
the router's, whatever the backlog; a stream of OPTIONS takes every other
turn at most and never stops the calls in progress. Residuals: past 64
queued a probe waits as any other datagram; a captured probe sent again
verifies again, since the signature names the request and no instant, so
a sender on the path can still fill the lane with copies; and the
kernel's receive buffer ahead of the pump has no lane,
so a pump that falls behind its arrivals delays or loses a probe there.
In those two cases a worker that still turns is read `Dead`. An OPTIONS
that queued as any other can also be taken after a later one that found
room on the lane, so two dead notices can apply out of their order of
arrival: one more sweep of the same worker at worst. The
lane is opt-in in the transaction layer (`keepalive_lane`), so its other
users keep one queue. A slow but still turning worker stays `Alive`, and
the delay of its in-dialog requests is not capped.

### 13. The unattributed lane

What rides it: every request that matches no transaction and whose
Request-URI states no `callRef`, other than an initial INVITE (a new call,
judged by admission), a CANCEL and an out-of-dialog OPTIONS (§12): a tagged
request for a dialog the worker never had, an out-of-dialog non-INVITE, an
ACK passed up with no transaction. An in-dialog request of a call states its
`callRef` while the Contact the worker gave is its remote target, so it rides
the event queue. A CANCEL does too, whatever it matches: one that matches no
INVITE here may cancel one a takeover rebuilds (§5). The `Cancelled` of an
INVITE that rode the lane rides it, behind that INVITE, so the router never
takes it before the INVITE it cancels; an ACK a transaction matches rides the
event queue.

The transaction owner is the lane's one sender. It reads the lane's room
before it stamps, judges or opens anything for the request; a request that
finds the lane full is dropped there and counted
(`b2bua_txn_unattributed_lane_drops_total`), as if the network had lost it.
No transaction, 100 Trying, copy record or answer is left, so the sender's
retransmission is judged afresh, its copy record kept. A CANCEL of an INVITE
on the lane that finds it full is dropped before the layer answers it: no
200, no 487. The worker's bound is 1 024 requests.

The inbound UDP queue ahead of the transaction owner applies the same rule
(`sip_txn::names_no_call`): while the ingress brake is engaged (the queue at
its threshold, 70 %, or the event-queue gate refusing), it drops a request
that names no call before the queue, other than an ACK (the ACK of a non-2xx
final states its INVITE's Request-URI and ends that INVITE's transaction),
counted
(`b2bua_udp_ingress_brake_unattributed_dropped_total`). A flood faster than
the owner takes the queue then holds it near the threshold, and the rest of
it serves the datagrams of calls, which it no longer tail-drops.

The router takes the lane only when the keepalive lane, the event queue,
the timers, re-entry, fail-back and readmission have nothing ready. Taking
from it reads neither the event-queue gate nor the age the transaction layer
refuses new calls on. A request on the lane waits until the router has no
other work: no bound caps its wait while the event queue stays busy. Requests
on the two queues can be taken out of their order of arrival, as the network
can reorder two transactions. A takeover copy's self-release (ADR-0014) waits
for every unattributed server transaction of its Call-ID to answer, so it
never overtakes the request that opened one; an ACK passed up with no
transaction can be taken after it.

Residuals: a request that states a forged `callRef`, and a flood of stray
CANCELs, ride the event queue and are answered there as before. A request of a live call whose Request-URI an
element rewrote rides the lane, so a flood can drop it; its retransmission
recovers it (an ACK of a 2xx, the next 2xx retransmission). Responses that
match no client transaction stay on the event queue. Past the receive
pump's own rate, the kernel's receive buffer ahead of it loses datagrams of
every kind. The lane is opt-in in the transaction layer
(`unattributed_lane`), so its other users keep one queue.

## Amended

- ADR-0010 X8: the OPTIONS answer is `200` while the node serves dialogs, a
  Draining node's with `new=refuse; cause=draining`; only NotReady answers
  `503`.
- ADR-0011 X6: a Draining node answers OPTIONS `200` with `new=refuse;
  cause=draining` instead of a `503`; only NotReady answers `503`.
- ADR-0043 §11: the open breaker sets `new=refuse; cause=backend` on a `200`
  instead of a `503`. §12: the fallback stands, and "a node not-ready on a
  backend still serves calls" now holds for in-dialog requests (4).
- ADR-0031 D4: the proxy's `Draining` grace is gone; a leaving worker's
  in-dialog requests move when its ordinal leaves the projection or the probe
  reads it `Dead`.
- ADR-0046 §2: readiness counts `Alive` workers, whatever their acceptance,
  among those it routes to, and waits for the first worker view; D4: the VRRP
  check also reads the first-view latch.
- ADR-0031 D1: a `ready` member is the routing target while one reads ready;
  none reading ready, every member present and not terminating is, on its answers.
- ADR-0012 D4, ADR-0014 §5, ADR-0009: an address change resets health to
  `Unknown` and re-arms nothing; affinity is the ACK/CANCEL exemption and
  liveness routing (4); the drain grace and the fresh-pod guard are removed.

## Consequences

- A backend outage refuses new calls at the workers, each with its call
  record, and touches no established call.
- One worker cut from its backend loses no call: new calls go to the others,
  its own dialogs stay with it.
- A restarted worker's new calls stay on it; a restarted proxy diverts
  nothing once its first probe round has answered.
- A site is taken out of service by cordoning its workers, waiting on their
  call counts, then SIGTERM (calls handed to backups elsewhere) or
  release-all (no backup outside the site). Nothing places a call's backup
  outside its site today (ADR-0015 is unimplemented).
- An in-dialog request with no live worker gets no answer; the sender's
  transaction timers end it.
- A starved worker's backlog does not delay its probe answers past the
  probe's reply window: it reads refusing, keeps its dialogs, and is never
  taken over for it. Its new calls go to the other workers until its queue
  has stayed drained for the hold.
- Pinned by proxy tests (in-dialog to a refusing primary, to a `NotReady`
  backup, with no target; a `w_bak` among accepting workers; an incarnation
  change resets health; no guard after a join or a proxy restart; no `503`
  before the first view), worker tests (the OPTIONS answer in each state,
  cordon reversal, release-all), and failover-harness cells (a cluster-wide
  backend outage with established calls ended by their BYE; a re-INVITE right
  after a primary returns, served by the primary), and the event-queue cells
  (an OPTIONS behind a backlog answered within the reply window; the refusal
  by depth and by a persisting delay with its hold; a stalled router reading
  the age of the event behind it; a held router's INVITE refused on arrival
  past that age, with no 100; a wait shorter than the interval refusing
  nothing; a backed-up worker kept alive, its
  dialogs on it, new calls elsewhere; a dead notice behind a backlog taken
  once, in order; a wedged or partitioned worker read dead), and the cells of
  `no_worker_reads_ready.rs` (the flips' spacing and order; a death inside the
  view and after a refuted flip; the view's end; a restart and a proxy started
  inside it; a terminating worker).
