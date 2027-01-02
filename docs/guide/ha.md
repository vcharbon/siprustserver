# High availability: guarantees and constraints

This page tells you what the worker pool keeps when a worker is lost, and on which conditions.
The guarantee is two promises, and six rules, R1 to R6, that state them. The rest of the page
explains the mechanism behind them and what the pool does when a condition does not hold. Each statement names the decision
record (ADR) that holds it. The proxy side is in [proxy-integration.md](proxy-integration.md).

## Terms

| Term | Meaning |
|---|---|
| Worker | One B2BUA process. It serves calls and keeps copies of the calls of its peers. |
| Proxy | The stateless front proxy. Two of them route every message to a worker. |
| Primary | The worker that serves a call. The proxy selects it when the call starts. |
| Backup | The worker that keeps the copy of a call. Each call has one backup. |
| Owner | The primary or the backup of a call. |
| Call record | The full state of one call. The primary replicates it to the backup. |
| Turn | The work a worker does for one event of a call: a message, a timer, an answer from a backend. |
| Effect | What a turn sends off the worker: a SIP message, a request to a backend. |
| Sync cap | The longest time an effect waits for the backup. The default is 100 ms. |
| Clean end | The worker ends the call as RFC 3261 permits: a final response, a BYE on each dialog, one CDR. |
| Accepted call | A call whose caller heard a 100 Trying. |
| Copy lifetime | How long a copy lives after its last write: `B2BUA_REBOOT_BUDGET_SEC`, 600 s by default. |

## The guarantee

HA makes two promises.

1. **One worker is lost, inside R1's preconditions: the parties of an accepted call see no
   loss.** R1 lists the exceptions. A new call that the loss meets fails fast (R6).
2. **Any other fault, or several together: HA does no harm.** On a worker that the proxies still
   reach, a call does at least as well as with the same faults and no HA. R2 lists the exceptions.

A fault is one worker or one proxy lost, a partition, a cut link, a freeze, or a worker that is
slow or has no CPU. A replication delay inside R1's bound is not a fault. The behaviour of an
endpoint is not a fault.

R1, R4, R5 and R6 state the first promise. R2 states the second. R3 bounds what any incident
leaves behind.

**What is a defect.** Find the case first: the bar is not the same.

- **One worker lost, the replication healthy** (R1's preconditions hold): the parties see no
  loss. Each departure from a rule that R1's exceptions do not list is a defect. That the same
  loss with no HA ends as badly, or worse, excuses nothing.
- **One worker lost outside R1's preconditions**: beside a partition, a stalled or cut link or a
  latency past R1's bound, or at sync `off`. An outcome worse than the same faults with no HA is
  a defect, except for the exceptions of R2. Any other departure is a limit of the design.
- **Faults that lose no worker**: the same bar, no harm from HA.
- **Two workers lost**: the calls they shared are lost. That is a limit of the design (R4).
- What R3 forbids is a defect in every case.

### What no design can do

Some deviations have a fix that makes a different fault worse. The design refuses these fixes.

| Limit | The fix to refuse | What the fix breaks |
|---|---|---|
| A worker cannot tell a dead peer from a peer that it cannot reach. | Take a call over on one sign alone, for example the verdict of one proxy. | In a partition the peer still serves the call. Two owners act, and HA ends a call that works. |
| A slow worker looks like a worker that is cut off. | Move the calls of a slow worker to their backups. | A partition gives the same sign. The calls leave a worker that serves them. |
| After a crash, no worker knows if the last effect left. | Refuse the caller on the guess that the callee was not dialled. | The callee can ring already, and answers a caller who is gone. |
| Two copies that both changed in a split have no true order. | Merge them field by field, or let a clock select one. | The call continues in a state that neither party has. |
| A primary cannot know when a slow backup will answer. | Wait for the backup with no limit, or refuse new calls until it answers. | One slow backup stops the calls of a healthy primary. |

A deviation that only such a fix removes is a limit of the design, not a defect. To repeat what
the call record holds is not a guess: it is the design (R1, exceptions 3 and 4).

### R1. Losing one worker is transparent to an accepted call

Preconditions:

- the sync level is `applied`;
- the call has had a backup since its start;
- every replication round trip, the backup's apply included, completes within 90 % of the sync
  cap (90 ms at the 100 ms default): the design holds there, and the tests prove it. Keep the
  round trip at or under half the cap (50 ms) for margin. Past 90 %, the pod or the link is
  sick: that is outside the promise;
- each worker has guaranteed CPU (the Kubernetes Guaranteed QoS class);
- one worker is lost at a time, by a kill, a crash or a restart. A freeze then a thaw is not a
  loss;
- the endpoints retransmit as RFC 3261 requires;
- a lost worker that restarts does so within the copy lifetime minus one keepalive period of its
  loss: 300 s at the defaults (600 s minus 300 s). A copy lives the copy lifetime from its last
  write, and each keepalive round writes the call, so a quiet call's copy is at most one period
  old at the loss. A call that holds a limiter set also writes at each refresh, so its bound is
  longer. A restart past the bound may lose a quiet call and its CDR.

The promise: the parties see what they would have seen with no loss, except for this closed
list.

1. One more 100 Trying per change of the worker that serves the call.
2. A lost unreliable provisional: a 180 or 183 sent without RFC 3262 that the dead worker held.
3. An answer on the sender's retransmission, when the answer died with the worker. A reliable
   provisional may leave one more time (RFC 3262 §3). A request the caller sent before the answer
   may be lost with the worker. If a later request of hers is taken before its repeat, the repeat
   is refused 500 (RFC 3261 §12.2.2), and the call goes on.
4. A request whose answer died with the worker, sent again, once. This holds for SIP peers and
   for outside services (the decision backend, the limiter): they must accept a repeat
   (ADR-0039). The ACK of a 2xx may be sent again by a worker that takes the call over, within
   64·T1 of the turn that composed it; the callee absorbs it (RFC 3261 §13.3.1.4). A callee who
   answers as he is cancelled may get the BYE with no ACK before it, from the worker that takes the
   call over.
5. One CDR, or two with the same `incarnation`. A CDR that the dead worker had not published is
   lost.
6. The B2BUA's own keepalive OPTIONS may shift when the call changes serving worker. After a
   takeover they go out only with the call's messages, until the lost worker takes the call
   back. The reclaim restores the schedule, its first probe possibly brought earlier.
7. A CANCEL that crosses the answer (RFC 3261 §9.1), seen from either side, in a window that an
   unannounced kill widens by its detection time, and a restart in place by its duration. A callee
   who answers in that window, as a deadline of the attempt expires, gets the CANCEL.
8. A request crossing the end of its dialog may be answered 481 by either side. The end is a BYE,
   a CANCEL or a refusal: a PRACK or an UPDATE repeated after it may draw 481, as may a BYE the
   caller sent after her CANCEL. When a BYE was lost with the primary, the request may also be
   carried out before the call ends, and the BYE's retransmission may then draw 481. When a
   callee's refusal was lost with the primary, he answers 481 to a request of the caller before
   the answer. She does not get that 481. An UPDATE or a PRACK with an offer draws 491, a PRACK
   with none 200, any other request 487. Her call goes on once he repeats his refusal.
9. During an unannounced kill, a service deadline shorter than the takeover time may expire. The
   call then ends or continues cleanly.
10. After a restart in place, the backup can still serve a call that the primary has taken back:
   the backup changed the call while the primary read it, and the proxies do not route to the
   primary yet. If the two workers change the call within one replication delay of each other,
   the call gets a clean end. A service can also read an error in place of the answer to its
   request (ADR-0055 §7).
11. A new call whose decision backend had not answered when its primary was lost is refused 503 if
   it is taken over past its start bound (4 s by default): the backup does not ask the backend
   again (ADR-0070 §4). An unannounced kill alone takes up to 3.6 s of it to notice.
12. A worker restarted in place knows nothing of a call whose record was deleted before the restart.
   It sends no CANCEL to a callee who rings only then, and no ACK or BYE for a late 2xx. A late
   copy of a refused INVITE starts a new call.
13. A deadline on an unanswered INVITE may expire later, up to 4.5 s after the restarted worker or
   the backup takes the call up: a callee whose 2xx was lost is heard only at its next copy.
14. A caller who cancels as her call is refused may get a second, different refusal. Her INVITE is
   already over, so her device only acknowledges it again (RFC 3261 §17.1.1.2).

A refusal the worker had not sent yet, the caller's 480 or 487, is not lost with it: the backup
sends it.

The price: every effect of a turn waits for the backup's apply, the 100 Trying included. The
100 Trying of a new call waits up to one sync cap after the call's first write, 100 ms by
default, when the backup is slow (ADR-0055 §3, ADR-0070).

#### A call over TCP or TLS

The front proxy holds the connection, so it stays open when a worker is lost. The rule is weaker than
R1, since nobody repeats a message over a connection
([ADR-0089](../adr/0089-a-quiet-call-over-a-connection-survives-a-loss.md)). One leg over TCP or TLS puts
the whole call under it.

- A call that had no message for one sync cap (100 ms) before the loss sees no loss, only a delay: 0.6 s
  at most for the next message of a party when the worker's process is lost, about 4 s when its machine
  goes silent.
- A busier call has no promise on how it goes on or ends, but R3 and R4 hold.

This holds when one worker is lost, or when its link to the proxy is reset. It does not hold when that
link goes silent with the two ends alive: what the worker sent on it in the last second is lost. A planned
exit of a worker is [R5](#r5-a-planned-exit-and-the-loss-of-a-backup).

When a proxy is lost, its connections are lost too, and the call needs a silence before and after:

| What is lost | Silent before | Silent after | The next message is late by |
|---|---|---|---|
| A proxy that stops, from the time its address moves until it closes its connections (1 s) | 100 ms | 100 ms | 0 |
| An address that goes back to a proxy that returns | 100 ms | 100 ms | 0 |
| A proxy killed, or its machine silent | 100 ms | 30 s | 1.5 s at most |

The first two rows need peers that connect again at once
([Two proxies](proxy-integration.md#two-proxies)). When no peer does, the last row applies.

### R2. When protection fails, a call is never worse off than without HA

This holds on a worker that the proxies still reach.

- Each party's outcome ranks at least as high as with the same faults on a call that has no
  backup: goal met, then clean end, then a dialog left to its own timers.
- A worker that the proxies still reach never loses or ends a call because of HA.
- Extra signalling comes only from a row of the window table, and each extra message is closed
  by its answer (ADR-0055 §11).

Named exceptions:

- at sync level `off` only, the callee may be dialled twice, when the routing decision died
  with the primary;
- when both owners changed a call without each other, in a split or because the primary froze
  until its backup took over, the call gets a clean end ([Split](#split));
- a survivor above its admission ceilings after a takeover refuses new calls until its count
  falls ([overload.md](overload.md)).

### R3. Nothing is left behind

In every incident and every tier:

- no call is left without an owner;
- every request that reaches a live worker draws its final response;
- once a call has ended, its limiter count is released at the end, and every other trace of it
  on every worker (call, copy, client or server transaction, timer) is gone within the copy
  lifetime.

The limiter count is released at the call's end. Only where no surviving copy knows that the
call ended (the call had no copy, or the primary died with the end in a degraded tier) does the
limiter's lease free it, 120 s later, as it would without HA. A limiter that was faulted itself
fails open and repairs its count.

### R4. Blast radius

A call that neither of its two owners lost sees nothing. Two workers lost together lose only
the calls they shared.

### R5. A planned exit and the loss of a backup

A planned exit (drain, rollout, scale-down) and the loss of a call's backup change nothing for a
call that a backup holds.

Over TCP or TLS this holds with no silence before the exit: the worker asks each proxy for no more, and
the proxy keeps the next messages for the backup. They wait a few tenths of a second, and several
seconds when the CDR broker is slow, 20 s at most. It does not hold for a worker whose endpoint is removed
from the slice without the `terminating` state, as when a label of its pod changes: its links are cut at once.

Temporary limitation, over TCP or TLS: the backup can send once more the ACK of the call and the
last request of the worker, or the INVITE it was cancelling, and a keepalive can come early or late.

### R6. A new call fails fast

A new call that the pool cannot serve gets a bare 5xx, or a timeout no longer than the
detection window, so that the SBC reroutes it. It never gets a provisional followed by
nothing. This holds too for a new call whose `Route` names the proxy. When the worker it was
sent to died, the 503 leaves as soon as another worker receives a retransmission and the dead
process's replication address refuses a connection. When nothing answers there (a lost machine, a
partition), it leaves once the lost worker can no longer start the call, 4 s after that
retransmission arrived (ADR-0070).

## The model

```mermaid
flowchart LR
    caller([Caller]) --> P
    subgraph front ["Proxy pair"]
        P[Proxy A]
        Q[Proxy B]
    end
    P -->|routes by cookie| W1
    Q -.->|same cookie, same route| W1
    subgraph pool ["Worker pool"]
        W1[Worker 1<br/>primary of the call]
        W2[Worker 2<br/>backup of the call]
        W3[Worker 3]
    end
    W1 ==>|call record| W2
    W1 --> callee([Callee])
```

- Each worker is the primary of its own calls and the backup of calls of its peers.
- The workers replicate directly to each other on TCP. There is no external store (ADR-0011).
  They share a LAN, with no firewall that rejects between them. A device that rejects these
  connections makes a live worker read as dead: its backup then refuses a new call that the worker
  may still start (R6). A device or a policy engine that drops them does not have this effect.
- The proxy writes the names of the two owners in a signed cookie. The cookie travels in each
  message of the dialog. Thus a proxy needs no state to find an owner (ADR-0055 §8).
- The service logic of a call does not know that HA exists. The call record holds all the state
  of a service, and the replication carries it (ADR-0055 §1).

## The replication round trip

The guarantee depends on one exchange between the primary and the backup. The primary sends the
new call record. The backup applies it and reports its position. This page calls that exchange
the round trip.

```mermaid
sequenceDiagram
    participant C as Caller
    participant P as Primary
    participant B as Backup
    participant D as Callee
    C->>P: request
    Note over P: The turn computes the new call record<br/>and writes it to the change log.
    P->>B: call record
    B-->>P: applied
    Note over P: The effects leave now,<br/>or when the sync cap expires.
    P->>D: request
    P->>C: response
```

Three rules hold on every turn (ADR-0055 §3):

1. The turn writes the call record to the change log before an effect leaves the worker.
2. At sync level `applied`, the default, an effect leaves when the backup applied the write.
3. No effect waits longer than the sync cap. At the cap, the effect leaves without the backup.

Rule 3 is deliberate. A wait without a cap lets one lost peer stop all the calls of a worker.

Three messages have a bound of their own, 200 ms, because the transaction layer must send them
before the peer retransmits: the first 100 Trying, the ACK of a failure response, and the
answers to a CANCEL. If the turn did not release one of them at 200 ms, the transaction layer
sends it. For a new call, the 200 ms of the 100 Trying start when the worker sends the request
to the decision backend, and not before (ADR-0070).

If each round trip completes before these bounds, the backup knows what the parties saw. R1
asks for a margin: each round trip within 90 % of the sync cap, and an operator keeps it at or
under half.

## The three tiers

The tier of a call follows from measured facts. It does not follow from a setting alone. The
tier says which rule holds the call when one worker is lost.

| Tier | Conditions | Rule |
|---|---|---|
| Guaranteed | R1's preconditions hold: sync level `applied`, a live backup since the start, each round trip within 90 % of the sync cap, and no message left at its 200 ms bound. | R1: the other owner continues the call, and the parties see what they would have seen with no loss, but for R1's exceptions. |
| Degraded | Sync level `applied`, and one of the other conditions does not hold. | R2: the call continues, or the worker gives it a clean end, or its dialogs are left to the timers of the endpoints. Each deviation is a row of the window table. See [Degraded operation](#degraded-operation). |
| Off | Sync level `off`. Effects do not wait for the backup. | R2, each time a worker is lost. |

R3 to R6 hold in every tier. "Lost" means killed, crashed, lost with its node, or restarted. A
planned exit is not a loss. See [Incidents and timings](#incidents-and-timings).

No tier continues a call whose config generation the other owner does not hold. That owner
ends the call cleanly. See item 11 of [What you must provide](#what-you-must-provide).

### The CDR count

The worker that ends a call writes its CDR (ADR-0055 §5).

| Case | CDRs for the call |
|---|---|
| No incident | 1 |
| The backup is lost | 1 |
| The primary is lost and the call had a backup | 1 or 2 |
| The replication stalls, then the primary is lost | 1 or 2 |
| The call had no backup and its worker is lost | 1 or 0 |
| A split that heals | 1 or 2 |
| A split that does not heal | 0, 1 or 2 |

These are the CDRs that the workers write. A worker keeps a written CDR in memory until it
publishes it, and a worker that dies loses the CDRs it did not publish (R1, exception 5).

Two CDRs of one call carry the same `incarnation`. Your billing chain must remove the duplicate
with this field. Do not use `call_ref`: a caller that sends its INVITE again with the same
Call-ID and From tag makes a new call with the same `call_ref` and another `incarnation`.

## Degraded operation

The pool does not stop when a condition fails. It continues with a weaker promise, and a metric
shows each case.

| What fails | What the worker does | What you lose if a worker dies then | Metric |
|---|---|---|---|
| The round trip is slower than the sync cap | The effect leaves at the cap. The write stays in the change log until the backup applies it. | The backup can be behind the parties. It gives the call a clean end on the first message that shows the difference. | `b2bua_repl_outbox_released_total{reason="capped"}` |
| The backlog to the backup is above its high mark (10 000 writes or 5 s) | New calls start with no backup, and keep none for their whole life. No call is refused. Below the low mark (1 000 writes and 1 s), new calls get a backup again. The marks are measured for each backup. | A call with no backup dies with its worker. | `b2bua_repl_calls_unbacked` |
| The backup is at its ceiling for copies, a count or a memory size | It refuses the copy. The call has no backup for its whole life. | The same. | `b2bua_repl_backup_shed_total{bound}` |
| The link to the backup goes down | Waiting effects leave immediately. | The calls written during the cut are in the same case as a slow round trip. | `b2bua_repl_outbox_released_total{reason="backup_lost"}`, `b2bua_repl_serving_flows` |
| The backup is restarting | New calls are admitted. The bootstrap of the backup brings them. | A call is not protected until the bootstrap completes. | `b2bua_repl_serving_flows` |
| The backup panics on a write of the call (a defect of the software) | It drops its copy and tells the primary. The call has no backup for the rest of its life. | The same. | `b2bua_repl_record_panics_total` |
| The only other worker is gone past the proxy's tombstone (`DEPARTED_ADDRESS_TTL_MS`, 32 s), and no endpoint lists its pod | The proxy names no backup. New calls start with no backup, and keep none for their whole life. | A call with no backup dies with its worker. | `b2bua_repl_new_calls_unbacked_total{reason="none_named"}`; `b2bua_repl_calls_unbacked` does not count it |
| The two owners cannot reach each other, and the parties reach both | Each owner serves what reaches it. See [Split](#split). | The call can end. | `b2bua_repl_serving_flows` |

### What a clean end is

When the record of the surviving owner cannot explain a message, the owner does not guess. It
ends the call (ADR-0055 §4):

- it sends what RFC 3261 requires for the message;
- it sends a BYE on each dialog that the record or the message names;
- it writes one CDR and releases each limiter hold.

In the Degraded and Off tiers, R2 permits a closed list of deviations. Each one has a name and a
test that triggers it. The most visible ones are:

- a request into a dialog that the dead owner already ended. The peer answers 481, one time for
  each dialog;
- a dialog that only its endpoints can end, with their own timers. This occurs when the dead
  owner held a teardown, or the effects of a response or of a timer, that the backup never
  received;
- a second attempt to the callee, when the routing decision died with the primary at sync
  level `off`;
- a 503 to the caller, when the routing decision died with the primary after the start bound
  (`B2BUA_CALL_START_BOUND_MS`, counted from the receipt of the INVITE). The backup does not
  ask the decision backend again (ADR-0070).

What R3 forbids is never permitted, in any tier: a call with no owner, a request with no final
response from a live worker, a trace of an ended call past the copy lifetime.

### Split

A split is a partition that cuts the owners from each other while the parties reach both.
The pool does not prevent a split. It reconciles the two copies when the link returns
(ADR-0055 §7).

- If one copy contains all the changes of the other, the pool keeps that copy.
- If each copy contains the other, the pool keeps the copy of the primary.
- If neither contains the other, the call gets a clean end on each dialog that the two copies
  know.

No clock decides between two copies. A worker that finds its name bound to another process
stops immediately (ADR-0055 §6).

## What HA does not cover

| Case | Result |
|---|---|
| The two proxies are lost together | The service address is unreachable until one proxy returns. |
| A primary stays down past R1's restart bound, and the copy of a quiet call reaches its lifetime before a request arrives for the call | The backup ends its copy of that call and writes the CDR if the primary left the slice, or if the backup reads it dead and its endpoint reads not ready (ADR-0055 §5). The CDR ends at that instant, not at the real end of the call. A later request for the call gets 481. |
| The backup reads a primary dead, and the endpoint of the primary reads ready when the lifetime of a copy ends | The backup drops its copy with no CDR: the primary can still serve the call. If the backup ended the call for the primary in that time, that CDR is lost (ADR-0047 D8). |
| A primary is alive, its link to its backup is cut from the dead verdict until the lifetime of a copy ends, and its endpoint reads not ready at that instant | The backup takes the primary for lost and writes a CDR for the call, which can be the second. When the link returns, the delete of the backup reaches the primary, which drops a copy of the call that it still serves (ADR-0047 D8). |
| A primary read dead restarts in its pod (same pod, same address), and the lifetime of a copy of a call it took back ends in the seconds before the backup hears it again | The backup writes a CDR and deletes its copy. The primary drops the call, and the next request for it gets 481 (ADR-0047 D8). A pod created again under a new UID does not have this risk. |
| A worker is lost before it published a CDR | That CDR is lost (R1, exception 5). The worker keeps CDRs in memory until it publishes them, and drops new ones when its queue is full. The queue of the broker has a maximum length and drops its oldest record. Counters show the loss at each stage. |
| The decision backend is fully down | New calls are refused with 503 (R6). Calls in progress continue. |
| The limiter is down | Calls are admitted without a count. The limiter fails open (R3). |
| A survivor is above its admission ceilings after a takeover | It keeps the calls it took over. It refuses new calls until its count falls (R2). See [overload.md](overload.md). |

The backup of a call is any peer. The selection does not know zones or racks. Do not put the
workers of one pool on links that cannot complete the round trip within 90 % of the sync cap;
size them for half.

**The two owners of a call do not change.** The proxy selects them when the call starts, and
they stay the owners until the call ends. This is a design restriction:

- When one owner is lost, the call does not get a new backup on a third worker. The other
  owner serves the call alone. The call has a backup again only when the lost worker returns
  and completes its bootstrap.
- Thus the pool tolerates one lost worker at a time. If a second worker is lost while the
  first is away, the calls whose two owners are those two workers are lost.
- Put each worker of a pool on its own node: use a required pod anti-affinity on the node.
  If two workers share a node, one node fault loses each call that they own together.

## Incidents and timings

All values are the defaults.

| Incident | How the pool sees it | What it does | The parties see |
|---|---|---|---|
| Planned exit: rolling update, drain, scale-down | The worker gets SIGTERM, or sees its own endpoint withdrawn. | It serves its calls until its backups hold them or the calls end, for 8 s at most. Then it stops its turns, sends its last limiter releases and CDRs, waits up to 3 s for its backups to read its last writes, and exits (ADR-0031). A worker with no call exits immediately. | Nothing, for a call that a backup holds (R5). |
| Worker Service deleted and created again | All endpoints leave the slice at the same time, the endpoint of each worker included. | No worker drains and no backup takes over. Each worker keeps its calls. Until the endpoints return, the proxy has no worker to route a new call to and answers it 503, and it drops an in-dialog request (BYE, re-INVITE) unanswered (ADR-0031). A peer that fails during the gap is taken over only when the endpoints return. | New calls get a 503 for the time of the gap. An in-dialog request goes through on a retransmission after the endpoints return, before the client's transaction timeout (Timer F or B, 32 s); a longer gap fails it, and a selector that matches no pod keeps the gap open. |
| Worker killed or node lost | The probe of the proxy reads it dead in 2.6 to 3.6 s. Each backup confirms on its own replication stream. | The backup takes over the calls with work in flight once its stream confirms the death: one connect bound (2 s) after the verdict, 5.6 s after the last answer at the defaults, since the idle bound is below the shortest verdict (checked at render) and the stream went idle before it, counted in the time the backup ran (ADR-0045). A call still in setup past the 4 s re-ask start bound gets a bare 503 and the caller's SBC reroutes (ADR-0070). A quiet call moves on its next request (ADR-0047). | Retransmissions, then the call continues. |
| Worker slow: its probe answers arrive between 1.6 s and 2 s after the probe | The proxy reads it slow in 2.6 to 3.6 s, and alive after three answers in time. | Nothing is taken over. The worker keeps its calls and gets no new call (ADR-0069). | Slower answers from that worker. |
| Worker slow, then killed | The proxy reads it dead at most 3.6 s after the last answer it received from it, 3 s after a late one (the slow window and one probe interval). | As for a kill. | As for a kill. |
| Worker slow, then restarted | Its first answer in time names a new identity: the proxy reads it dead. | As for a kill. | As for a kill. |
| A CANCEL crosses to the other proxy while a worker is slow | That proxy holds no memo of the INVITE. It sends the CANCEL to the first worker in rank that serves dialogs, which can be the slow worker the INVITE went past. | The worker holding the INVITE does not get the CANCEL. | The call rings until its own timers end it. |
| One proxy reads every worker slow, the other reads them alive | The proxy stays announced. | It answers the normal new calls of its flows 503. | The SBC retries those calls elsewhere. |
| Worker alive, its answers later than 2 s | The proxy reads it dead, as a killed worker. Its backup still hears its stream. | Its requests inside a dialog go to the backup, which relays them to it while it hears its stream (ADR-0047 D1), until the worker exits or answers in time again. | Slower answers from that worker. |
| Every worker turns slow in the same probe round | From the last answer in time to the first late one, more than 2 s can pass: each proxy reads isolated meanwhile. | The route guards withdraw the POP. It returns after the first late answer and the guard's hold. | The SBC sends the POP's traffic to the other POPs for about 10 s. |
| Worker restarted | It returns empty, with a new identity. | It takes its calls back from the backups. It reads ready when it holds them, or after 10 s if it cannot reach a peer (ADR-0014). | Nothing more than for the kill. |
| Backup lost | The stream of the primary to it ends. | The primary continues. Its calls have no backup until the backup returns and completes its bootstrap. | Nothing (R5). |
| Replication link cut, then restored or not | A stream with no data for 2 s reads down. | The puller connects again and continues from its position (ADR-0045). The backup's stale copy lives out its lifetime. | Nothing (R2: with no worker lost, the parties see what they see with no cut). |
| The proxies disagree: one reads the primary dead, the other alive | The backup's own stream still hears the primary. | The backup relays what it is routed to the primary (ADR-0047 D1). | Nothing (R2). |
| One proxy lost | The routers remove its routes. | The other proxy routes with the cookie. | Retransmissions over UDP. Over TCP and TLS, see [A call over TCP or TLS](#a-call-over-tcp-or-tls). |
| The POP returns after a total outage | Its proxies read fit again. | It takes its full share at once. The workers' admission refuses the excess with fast 503s. | The SBC retries the refused calls elsewhere. |
| A backend answers slowly, inside its budget | The request has a deadline (ADR-0039). | The call waits for the answer. | A longer setup. |
| A turn of a call never returns: a poll stays on the CPU (a query of death) | The watchdog of the worker reads the poll stuck after 10 s of CPU (ADR-0057). | The worker ends that call with its CDR, deletes the copy on the backup, and exits. The backup takes over the other calls. For 212 s after it deletes the copy (a proxy's Timer C of 3 min, plus 64·T1), the backup answers 503 with no `Retry-After` to each new INVITE with the Call-ID and From tag of that call, before it asks the decision backend. It serves all other calls. | Nothing more for the parties of that call. A retry of that call that reaches the backup within 212 s gets 503. When the backup deleted the copy before the exit, and every retry comes within 212 s, the incident costs one worker, not two. A later retry, from a hop whose timeout is longer, is routed and stops the backup the same way. |

At the end of the grace of a planned exit, the worker ends each call that no backup holds. A
caller in setup gets 503. An established call gets its CDR and nothing on the wire, so the
worker does not cut media that still flows. The chart refuses a pod grace period that is
shorter than the planned exit.

A call with nothing in flight needs no action at the loss of its primary. The backup takes it
when its next request arrives. This prevents a burst of traffic on each failover.

### A lost node

The chart makes the worker pods tolerate the taints `node.kubernetes.io/unreachable` and
`node.kubernetes.io/not-ready` with no time limit. A node whose kubelet stops reporting while
its worker runs (a kubelet stopped, its certificate expired, the control plane cut off from the
node) never evicts that worker: the worker keeps serving its calls. The chart refuses a worker
toleration of those taints with another effect or a time limit, and a worker toleration with no
key or of `node.kubernetes.io/out-of-service`, which would keep the pod of a lost node forever.

Kubernetes keeps the pod of a worker on a lost node until the node is deleted, the node gets
the taint `node.kubernetes.io/out-of-service`, or the pod is force-deleted. Until then the
worker stays a member: its endpoint reads not ready, and no backup sees it leave. A backup
that reads it dead writes the CDRs of its quiet calls, and of the calls that the backup ended
for it, only when each copy reaches its lifetime, 600 s after its last change. When the
worker leaves, its backups discharge at once each call it left ended, and a call that a backup
ends later gets its CDR at its end (ADR-0047 D8).

Power the node off, or confirm that it is off, before you delete the node, taint it or
force-delete the pod. A worker that still runs after its pod is gone serves calls that its
backups serve too.

## What you must provide

1. **Two workers or more.** Each call has one backup. A pool of one worker runs with no HA.
2. **A fast link between all the workers.** The round trip must complete within 90 % of the
   sync cap (R1); size it at or under half for margin. Put the pool in one site. The link must also carry one record at the record cap in
   2 s: 8 MiB/s at the default cap of 16 MiB. On a slower link, a backup gives up on its
   replication stream each time the stream carries a record at the cap, then pulls it again.
3. **One shared key, on the workers and on the proxies.** Each worker gets the same
   `B2BUA_CLUSTER_KEY`, 32 to 64 bytes of text. A worker with replication on refuses to start without it. Give the same
   key to each proxy as `PROXY_CLUSTER_KEY`. A proxy with no key cannot tell the backups that a
   worker is dead. The calls with work in flight then wait until Kubernetes removes the pod,
   which takes minutes.
4. **Clocks that slew.** Use chrony in slew mode on the hosts. A clock that steps makes the
   timers of a copy fire early.
5. **Memory for a takeover.** A survivor holds its own calls and the copies it turns live.
   Size its limit for the two. See [overload.md](overload.md#sizing).
6. **Guaranteed CPU for each worker.** Give the worker pods the Kubernetes Guaranteed QoS class
   (R1).
7. **Backends that accept a repeat.** See R1, exception 4.
8. **A CDR consumer that removes duplicates.** See [The CDR count](#the-cdr-count).
9. **Endpoints that follow RFC 3261.** The guarantee uses their retransmissions.
10. **A lost worker back within R1's restart bound**, or its node removed from the cluster so
    that its pod leaves (see [A lost node](#a-lost-node)).
11. **Each config generation on every worker first.** This applies when your embedder gives the
    engine a source of config generations. Install a generation on each worker before you make
    it current on any worker. Keep it on each worker while a call can pin it. A worker that
    serves a call whose generation it does not hold ends the call cleanly, in every tier. It
    does not continue the call. The counter `b2bua_config_generation_missing_total` counts these
    calls (ADR-0076 §6).

## Settings

| Setting | Default | Role |
|---|---|---|
| `B2BUA_REPL` | off | Turns the replication on. |
| `B2BUA_REPL_SYNC` | `applied` | The sync level: `applied` or `off`. |
| `B2BUA_REPL_SYNC_CAP_MS` | 100 | The sync cap. It must stay below the two bounds of the next row. |
| `B2BUA_REPL_ACK_BOUND_MS`, `B2BUA_REPL_CANCEL_BOUND_MS` | 200, 200 | The longest wait of the ACK of a failure response, and of the answers to a CANCEL. Each must stay below SIP timer T1 (500 ms). A worker without replication does not read them: it holds the ACK and the answers for 200 ms at most. |
| `B2BUA_REPL_BACKLOG_HIGH_ENTRIES`, `_HIGH_AGE_MS` | 10 000, 5 000 | The backlog above which a new call gets no backup. |
| `B2BUA_REPL_BACKLOG_LOW_ENTRIES`, `_LOW_AGE_MS` | 1 000, 1 000 | The backlog below which a new call gets a backup again. |
| `B2BUA_REBOOT_BUDGET_SEC` | 600 | The lifetime of a copy that no write refreshes. |
| `B2BUA_DRAIN_GRACE_MS` | 8 000 | The longest time a planned exit waits for its calls: the accept window and one routing decision at least. |
| `B2BUA_DRAIN_ACCEPT_MS` | 2 600 | How long a draining worker still accepts a new call; a later one gets the bare 503. No exit comes earlier. |
| `B2BUA_DRAIN_MIN_MS` | 2 600 | The shortest planned exit of a worker whose backups hold its calls; at least the accept window. |

A worker checks the relations between these values when it starts. If one relation fails, the
worker does not start and names each value involved. [TUNING.md](../TUNING.md) gives each
relation and the effect of a higher or lower value.

## What to monitor

| Metric | Read it as |
|---|---|
| `b2bua_repl_outbox_released_total{reason}` | `applied` is the Guaranteed path. `capped` counts round trips slower than the sync cap: each one is a call outside R1's preconditions. `backup_lost` and `no_live_backup` count effects that had no backup to wait for. `call_released` counts the effects of a call that the worker released. `superseded` counts the entries of a call its backup served meanwhile (a takeover over a frozen worker, a discharge by the backup): no SIP, limiter release or outside request of their turns left. |
| `b2bua_repl_round_trip_seconds{peer}` | The replication round trip under `applied`, per backup: how long each held effect waited for its backup to apply the write, the span the sync cap bounds. An effect released at the cap counts as the cap. `SiprustReplicationSlow` fires when the p99 passes half the sync cap, 50 ms at the default. |
| `b2bua_repl_calls_unbacked` | Live calls admitted without the backup named for them: over the backlog mark, refused by that backup or panicked on there, or their record not written. Zero in normal operation. |
| `b2bua_repl_new_calls_unbacked_total{reason}` | New calls admitted with no backup: `backlog`, the backup reads too slowly; `none_named`, the proxy lists no other worker. |
| `b2bua_repl_serving_flows{state}` | Replication streams: `live`, `stale`, `down`. |
| `b2bua_repl_backup_shed_total{bound}` | Copies that a backup refused at its ceiling: `calls` or `rss`. |
| `b2bua_repl_takeover_hydrated_total` | Copies turned live by a takeover. |
| `b2bua_drain_exits_total{reason}` | How each planned exit ended. `caught_up` and `quiescent` are the transparent ones. |
| `b2bua_clock_wall_divergence_ms` | The drift of the wall clock of the host against its monotonic clock. A step of the host clock shows here. `SiprustClockStep` fires on a step above 500 ms. A drift against the other hosts does not show. |
| `b2bua_cdr_dropped_total{reason}` | CDRs that a worker did not deliver, by reason. `close_deadline` counts the CDRs that the exit bound cut. |
| `sip_proxy_worker_health{state="dead"}` | 1 for each worker that a proxy reads dead and still routes. `SiprustWorkerDead` fires when it stays 1 for 120 s. A worker whose endpoint reads not ready leaves this series: see the next row. |
| `b2bua_repl_peers_pulled_not_ready` | Peers that a worker keeps while their endpoint reads not ready. `SiprustPeerPulledNotReady` fires when it stays above 0 for 120 s. Most often a lost node whose pod stays. See [A lost node](#a-lost-node). |
| `b2bua_repl_reap_read_dead_discharged_total{kind}` | Copies that a backup ended at their lifetime, with their CDR, because it reads their primary dead and not ready: `ghost`, a call that no worker ended; `deferred_terminal`, a call that the backup ended for its primary. |
| `b2bua_new_calls_total{reason="discharged"}` | New INVITEs refused because a peer ended a call with the same Call-ID and From tag after a stuck poll. A rise follows a query of death on a peer. |
| `b2bua_new_calls_total{reason="primary_dead"}` | Retransmitted new INVITEs that a proxy re-placed on a worker after their primary died before replicating the call, answered with a bare 503 once the primary's process is gone or can no longer start the call, so that the previous hop reroutes the call. A rise follows the death of a worker during setups. |
| `b2bua_foreign_invite_copies_dropped_total` | Retransmitted new INVITEs that a proxy re-placed on a worker and that it drops unanswered: their primary is still heard on the worker's replication stream (up to 750 ms after a dead primary's last frame), its death was held for confirmation and refuted, more copies were held for one primary than the worker keeps, the worker runs no replication stream from the primary and does not read it dead or departed, the worker holds the record of the call that it takes over, or its store cannot tell. A rise follows a proxy that reads a live worker dead, or a worker's death during setups. |

### Alerts

The chart ships the rules (`alerts` in `values.yaml`, `deploy/helm/siprust/files/alerts`) and the
dashboard *Alert signals* draws what they read. `critical`: calls are being lost, or the next
failure loses some. `warning`: a part failed, or a margin is gone. `info` pages no one: it dates
an event for whoever reads another alert. No rule restarts or evicts anything.

| What is lost | Alerts |
|---|---|
| The second copy, for now: a worker lost now takes its calls with it | `SiprustNoLiveBackup`, `SiprustReplicationStreamStale`, `SiprustReplicationStreamDown`, `SiprustMissing{component="worker"}` |
| The second copy of some calls, until they end | `SiprustCallsUnbacked`, `SiprustNewCallsUnbacked`, `SiprustBackupShed` |
| The margin of R1's round trip | `SiprustReplicationSlow`; `SiprustEffectsReleasedAtCap` (info) counts the turns already past the cap |
| One worker | `SiprustWorkerLost` when a survivor that backs up its calls takes the verdict, `SiprustWorkerDead` or `SiprustPeerPulledNotReady` when it stays lost for 2 minutes: read [A lost node](#a-lost-node) |
| A clean end (R3) | `SiprustTerminalLost`, `SiprustReplicasDischarged`, `SiprustCopiesDiverged`, `SiprustBootstrapStalled`; `SiprustLimiterLeaseLapsed` (info) counts what the limiter's lease freed |
| The new calls (R6) | `SiprustNewCallsRefused` on a worker, `SiprustNoWorkerForNewCalls` and `SiprustNewCallsRefusedByProxy` on a proxy |

- **A planned exit raises info only**: `SiprustCallsTakenOver` and `SiprustProcessStarted`. One
  exception: `SiprustReplicationStreamStale` for one scrape, when it falls in the bootstrap of a
  worker so quick to return that no scrape saw it gone. Any other warning means the worker did not come back in time, and its calls have lost their second copy:
  `SiprustReplicationStreamDown` after 30 s, `SiprustNewCallsUnbacked` once the tombstone lapsed,
  `SiprustMissing` after 1 minute, `SiprustNoLiveBackup` and `SiprustPeerPulledNotReady` after 2. A
  node drained with no other node to take its worker raises them all.
- **`SiprustNewCallsUnbacked` says what `SiprustCallsUnbacked` cannot.** The gauge leaves out the
  calls for which the proxy named no backup: it lists one worker alone, or the tombstone of a
  lost one has lapsed. `reason="none_named"` counts them as they are admitted.
- **A crash shows as a start.** A process that dies takes its last counts with it, so
  `process_start_time_seconds` is what remains: `SiprustProcessRestartedInPlace` when the
  container restarted in its pod, `SiprustProcessStarted` alone when the pod was replaced. A
  worker pod deleted by force and replaced within seconds reads as that one info.
- **What no alert sees**: how a planned exit ended. The process leaves before a scrape reads
  `b2bua_drain_exits_total`, or the CDRs its exit bound cut
  (`b2bua_cdr_dropped_total{reason="close_deadline"}`); its log lines say both.
- **Scrape every 15 s, 30 s at most.** The shortest window is 1 minute and a rate needs two samples
  in it.

## How the guarantee is proven

The base is a failover sweep. 15 call flows are cut at each point of each turn, by 11
incidents, at the 2 sync levels. A cut point is one of three instants: the write is in the
change log, the backup applied it, the effects left. The incidents are the primary killed
(announced, unannounced, or restarted), the backup killed, a split (healed or not), a stall then
a kill, a kill of a call with no backup, a replication cut (healed or not), and proxies that
disagree on a live primary. A list that only shrinks, `failover-sweep.ratchet`, names each
failing cell with the decision that owns its correction, and each test's count of Guaranteed
cells, which must not fall.

| Rule | What proves it |
|---|---|
| R1 | Each Guaranteed cell is compared with the same call run with no incident, R1's exceptions folded and CDRs taken once per `incarnation`. 1 872 cells are Guaranteed, in 79 tests: the four kills and proxies that disagree, on each flow, plus the plain call with its replication delayed 45 ms each way, which stays Guaranteed (at 60 ms no cell is). `restart_bound_of_a_quiet_call.rs` restarts a lost worker seconds inside and seconds past the bound; `keepalive_after_a_takeover.rs` holds exception 6. |
| R1, late by how much | The quiet sweep (ADR-0089) cuts each flow in its silences, over UDP: 384 cells, 376 of them quiet. It holds them to the uncut run and to a bound on the delay. Its own list is `quiet-sweep.ratchet`. |
| R2 | In the Degraded and Off tiers, every deviation must be a row of the window table, and each row names a cell that must trigger it. An incident that loses no worker (a replication cut, proxies that disagree) is compared with the uncut run in every tier. |
| R3 | A teardown ends every failover run, each sweep cell and each hand-written test: once the calls are over, the limiter holds no set and none was freed by its lease where a surviving copy knew the call ended; past the copy lifetime no worker holds a call, copy, transaction or timer. |
| R4 | `bystander_of_a_lost_worker.rs`: among three workers, a call whose owners both survive sees what it sees with no loss, an INFO in flight across the loss included. |
| R5 | The `primary_stopped` cells of the TCP and TLS quiet sweeps compare each exit with the uncut run. The drain cells of `transparent_v1` compare a drained or restarted worker's calls with the uncut run. Backup-killed cells are compared with the uncut run in every tier. |
| R6 | A cell whose caller heard no response at a kill and was not served must get a bare 5xx, or a timeout no longer than the detection window. One the pool then served is compared with the uncut run. |

A cell that departs from its rule is listed in the ratchet with its cause until its correction
lands. Runs on a real cluster add incidents under load: worker kill, node stop, partition,
packet loss, clock skew. The runner, hakit, charges each failed call to the incident that
caused it and compares the total to a budget. Each budget names the rule it judges:

| Rule | What a cluster run judges |
|---|---|
| R1 | `worker-kill`: the calls up at the crash end whole (`established`); the only failed setups are the new calls of R6; a CDR is missing only for a call the dead worker was primary for and ended within the sink's in-flight span before the crash (exception 5), two CDRs of one `incarnation` count once, and a CDR's end may lead the caller's by the retransmission of exception 3, whose final may come past the setup deadline (`final_late`, 2.1 s of the offered rate, each at most 8 s past the deadline). Of the calls in setup on a killed worker, at most 2 % may be answered with a 180 or 183 of exception 2 never heard, 3 calls at least (`ringing_lost`, for `kill_worker` and `kill_worker_held` alone, where the profile's `owner_check` reads each call's worker). The window's tier is read at the crash: `b2bua_repl_outbox_released_total{reason="capped"}`, `b2bua_repl_calls_unbacked` and `b2bua_repl_backup_shed_total` over the longest call's life, and the p99 of `b2bua_repl_round_trip_seconds` against 90 % of the sync cap over the last minute. The label is a reading; a kill under a small replication delay that keeps every round trip well inside that bound must read Guaranteed (one failure at a time: a delay near the bound plus a kill is two). |
| R2 | `dependency-fault`: a partition or a dependency lost, the calls up at the fault end whole. |
| R3 | The end check: after the last window, the longest call life, the copy lifetime and the reap, every worker reads 0 on `b2bua_active_calls`, `b2bua_repl_meta_backup`, `b2bua_txn_active_transactions` and `b2bua_census_dialogs`, and every limiter on its held calls; a pod that reports nothing is a finding. |
| R4 | The owner check: an impact in a crash window on a call whose cookie (`w_pri`, `w_bak`) names neither struck worker is a finding, and so is one whose INVITE the window's capture does not hold. |
| R5 | `worker-drain`: the calls up at the drain end whole. |
| R6 | `worker-kill`: a new call the crash meets ends unanswered or with a bare 503, never a provisional followed by nothing. |

A run with no replication takes the same kill as a baseline: `hakit compare` reads the loss per
class of both runs, per share of the traffic the struck worker carried, and the replicated run
must lose no more, R1's exceptions aside.

The sweep and its tiers are in
[ADR-0055](../adr/0055-services-are-ha-blind.md) and
[testing/ha-acceptance.md](../testing/ha-acceptance.md).
