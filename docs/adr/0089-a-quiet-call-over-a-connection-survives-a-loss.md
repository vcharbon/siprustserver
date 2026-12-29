# A quiet call over a connection survives a loss

**Status:** accepted. Extends ADR-0055 (what a loss may change), ADR-0085 (SIP over connections) and
ADR-0090 (the front proxy holds the connections). It holds for the loss of one
worker or one front proxy, and for a reset of their link.

**Owner:** `crates/failover-harness/src/sweep/{around,quiet,at}.rs`, `sweep/uncut/lateness.rs`;
`crates/sip-net/src/link/{outbox,line,proxy}.rs`, `crates/sip-proxy/src/core/connections.rs`.

## Context

Over UDP the endpoints repeat what is not answered, and R1 (`docs/guide/ha.md`) rests on it: a message
that dies with a worker is sent again. Over a connection nobody repeats (RFC 3261 §17.1.1.2, §17.1.2.2,
§17.2.1), but for a 2xx to an INVITE (§13.3.1.4) and a reliable provisional (RFC 3262 §3). What a dead
worker's machine had acknowledged and the worker had not read is lost, and nobody knows it.

## Decision

### 1. One leg over a connection puts the whole call under this rule

A call with a leg over TCP or TLS is a stream call. A call with none keeps R1 to R6.

### 2. Quiet is a silence around the loss, one table for all

A call is quiet at a loss when no message of it was on any hop for this long before and after it.
100 ms is the sync cap.

| What is lost | Before | After |
|---|---|---|
| A worker, or its link to a proxy | 100 ms | 0 |
| A proxy, planned: it stops, or an address goes back to the proxy that lost it | 100 ms | 100 ms |
| A proxy, by a crash: its process is killed, or its machine goes silent | 100 ms | 30 s |

The loss of a proxy is the instant its address is led to the other one. A planned one assumes that the peers
whose connection is cut open another at once: one of them is enough for the whole address (ADR-0090). An
address where nobody does falls under the last row. Its 30 s outlast the longest a dead connection
passes for open (25 s, `TcpStreams::dead_within`) and one dial nobody answers (1.5 s).

| | Promise |
|---|---|
| A quiet stream call | Its parties see what they would have seen with no loss, late by at most §3. |
| Any other stream call | None on how it goes on or ends. |
| A new call sent once the proxy knows the loss | Another worker serves it. |
| A new call sent before that | None: served, refused or unanswered. |
| Every call, whatever was promised | Nothing left behind (R3), no other call touched (R4). |

A planned exit of a worker has no such condition: it can close its connections in order, so every
stream call is held to the uncut run. An incident that loses no message (a backup lost, the replication
cut) keeps the full promise.

### 3. Late has a bound, stated per incident

Over UDP, the bounds a quiet call is held to are these.

| The loss | A party's next message | What the primary owed by itself |
|---|---|---|
| Backup killed | Not late | Not late |
| Primary killed, the proxy told | Not late | A final the backup holds: one T1. Else the outside service's answer time, asked again. |
| Primary restarted | Not late | The same, plus the restart when the service is asked again |
| Primary killed, the proxy not told | Its first repeat past the probe's verdict (3.6 s): 7.5 s at most | The same, plus the verdict |

Over connections nobody repeats, so a message waits where it is until somebody has it (§5).

| The loss | A party's next message | What the primary owed by itself |
|---|---|---|
| Link reset, both alive | The pause before the link is opened again: 0.1 s | The same |
| Primary killed, or restarted at its address | The time to open a link and that pause: 0.6 s | The verdict, 3.6 s, plus the outside service's answer time when it is asked again |
| Proxy, planned | Not late | Not late |
| Proxy, by a crash | One dial nobody answers: 1.5 s | The same |
| Primary's machine gone, silent | The replication's silence and its connect, 2 s each, and that pause: 4.1 s | The verdict, that connect and the service's time: 5.6 s and more |

A message may come early by one replication round trip per turn: a survivor with no backup waits for none.
The B2BUA's own keepalive OPTIONS has no bound: it may shift, or wait for the
call's next message (R1, exception 6), and the sweep does not judge when it comes.

A new call whose backend had not answered, taken over past its start bound, is refused 503 (ADR-0070
§4; R1, exception 11). The quiet sweep's ratchet lists those cells, over UDP and over connections.

### 4. The quiet sweep is the rule's judge

Every shape is cut in every silence of its uncut run: 1 ms, 700 ms and 3.5 s before the message that
ends it, and at the sub-points of the primary's turn when a timer or a backend's answer ends it. Each is also
cut on both sides of the silence §2 asks for after the loss.

A cell measures its silence from its own recorded messages. A shape with no silence fails its test, and
a ratchet holds the exact count of quiet Guaranteed cells.

A worker's planned exit loses no message, so every stream call is held to its uncut run, quiet or
not, and is also cut so that the exit comes at each millisecond of each exchange. The backup may repeat the
last ACK of a call and its last other request, the INVITE of a call being cancelled included,
and shift a keepalive: a limitation, not the rule.

A stream call that was not quiet is still held to R3 and R4, and to the protocol: a worker that
outlives the loss answers each request it took. The one gap it
may leave in a dialog's CSeqs is that of a request the capture shows lost on a link.

### 5. What a lost link had taken is written again, or goes to the call's other owner

- **Each end keeps what it wrote** until the other's kernel acknowledged it. The proxy forwards without a
  state, and gives each copy of a request one branch (RFC 3261 §16.11), as another proxy does: the
  party's transaction absorbs a second one while it is open. Over a connection it closes with the final
  answer (§17.2.2, Timer J), so a request answered just before the loss may be served twice. That call was
  not quiet.
- **A link that breaks is opened again at once**, both machines answering, and what was not
  acknowledged is written again first. The worker's transactions absorb a copy.
- **A worker that does not come back within `resumed_within`, refuses or stays silent is lost.** Each
  message the proxy kept or is given for it goes, the same bytes, to the other worker the call's signed
  cookie names. With no such worker, or no link to it, it is refused to its sender (ADR-0090 §4). An
  initial INVITE goes to nobody else: the callee could ring twice.
- **A live worker that stops reading is lost too**, once its queue and the kernel's buffers are full for
  as long as a silent machine is given.
- **The backup asks before it serves.** A message that comes on a link for another worker's call is
  held while that worker's death is asked of the replication, however lately it was heard. Alive, the
  worker keeps the call and the request is refused.
- **A worker that exits asks each proxy for no more**, by an OPTIONS on the link (RFC 3261 §11). The proxy
  answers 200, writes what it was given before and closes its half. The worker reads to that end,
  serves it all, and only then checks again that its backups hold its calls. What the proxy is given
  meanwhile waits for up to `left_within`, and goes to the other worker once this one is gone.
- **A refusal taken over leaves at the takeover.** No copy of the INVITE comes to draw it.

Workers exchange the call's context alone: no message goes from one to the other.

## Considered

- **A list of the messages a loss may cost.** A tester could not say from a capture whether a call was
  covered.
- **A silence after the loss of a worker.** The proxy holds what it wrote: nothing excuses losing it.
- **One silence for every loss of a proxy.** 30 s has no excuse where the proxy stops in order.
- **A copy of each message to the backup before it is acknowledged.** It would cover every call, for
  one more round trip on every message.
