# Overload protection

A worker under more load than it can carry stays up and keeps the calls it has. It refuses new
calls early, with an answer that tells the caller when to try again. This page lists each
protection, its limit, and what the caller sees.

## The five promises

1. **New calls are refused before memory or CPU runs out.** Ceilings on live calls, on live
   transactions and on process memory bound what a worker admits (ADR-0037). You must set the
   ceilings: they are off by default.
2. **Calls in progress continue while the worker has the CPU to serve them.** A request inside
   a dialog passes the load checks. No limit refuses the BYE, CANCEL or ACK that a worker
   sends, or their answers. When the worker has less CPU than its calls in progress need, the
   worker refuses all new calls, and calls in progress can fail: a re-INVITE can time out and a
   call can end. The failures stay on the calls of that worker, and each call ends at both
   parties. See [A worker with less CPU than its load needs](#a-worker-with-less-cpu-than-its-load-needs).
3. **Emergency calls pass the load gates.** They stop only at their own, higher ceilings.
4. **A caller that got 100 Trying gets a final response from a live worker.** The call is
   forwarded, or the caller gets 503 in 5 s, for each internal failure (ADR-0022).
5. **One call cannot take the worker.** Each call has a bound on its messages, its legs, its
   timers and the work of one turn. A call that passes a bound is ended (ADR-0057).

## Where a new call can be refused

```mermaid
flowchart LR
    I([INVITE]) --> PG["Proxy<br/>CPU gate and rate gate"]
    PG -->|pass| S1["Worker, on arrival<br/>1 input brake<br/>2 backlog"]
    S1 -->|pass| S2["Worker, call logic<br/>3 capacity<br/>4 call table<br/>5 CPU<br/>6 rate<br/>7 event queue"]
    S2 -->|pass| D[Decision<br/>and routing]
    PG -->|refuse| X([bare 503])
    S1 -->|refuse| X
    S2 -->|refuse| X
```

A new INVITE meets the gates of the proxy, then seven checks in the worker, in a fixed order.
The first two run before the worker creates a transaction, so a refusal there is cheap.

| # | Check | It measures | Limit (default) | Normal call | Emergency call |
|---|---|---|---|---|---|
| 1 | Input brake | Depth of the UDP input queue | 70 % of 8 192 datagrams, or while check 7 refuses | Refused | Passes |
| 2 | Backlog | Events that wait for the call logic | 4 096 events | Refused | Refused at 8 192 |
| 3 | Capacity | Live calls, live transactions, process memory | Off until you set them | Refused at the normal ceiling | Refused at the emergency ceiling |
| 4 | Call table | Live per-call queues | 1 000 000, less 5 % for normal calls | Refused at 95 % | Refused at 100 % |
| 5 | CPU | Smoothed use of the event loop | 0.75 | Refused | Passes |
| 6 | Rate | A token bucket of new calls | 500 a second, burst 1 000 | Refused | Passes |
| 7 | Event queue | Depth and age of the event queue, and the wait of the oldest datagram in the UDP input queue | 512 events, or 300 ms for 150 ms | Refused | Passes |

Before check 3, the worker refuses a new INVITE with the Call-ID and From tag of a call that a
peer ended after a stuck poll, for 212 s, normal or emergency. This is not a load check. See
[ha.md](ha.md#incidents-and-timings).

On a home over TCP, two more limits apply before check 7. When the messages of all connections hold
192 events, the worker refuses new calls from connections
(`B2BUA_EVENT_QUEUE_CONNECTION_REFUSE_DEPTH`). When they hold 256 events, the worker reads no more
from the connections, and TCP slows the peers (`B2BUA_EVENT_QUEUE_CONNECTION_DEPTH`). The defaults
follow the limit of check 7: half of it, and three quarters of that half. Adjust them to your
traffic: each limit must stay below the next one. The worker
also refuses the new calls of a connection that sends more than the worker reads, when this
continues for 450 ms or more. One connection holds at most 32 messages in the worker, so the calls
of other connections and of UDP peers pass.

The proxy has two gates of its own before these. It refuses new calls when its own CPU use is
above 0.8 or its rate bucket is empty. It also sends new calls away from a worker that reports a
high load. See [proxy-integration.md](proxy-integration.md).

Past a half-full input queue, the proxy drops a new call with no answer. Emergency calls pass,
and so do the calls a worker places. A dual-face proxy drops new calls on its external face only:
its internal face carries the workers' calls alone, and its first gate answers with a 503 any
call it refuses there. A single-face proxy knows a worker's call by the signs its routing trusts (ADR-0048), and
trusts them from strangers too when strangers can reach it.

The capacity ceilings are off by default. A worker with no ceiling relies on checks 1, 2 and 4
to 7 only. Set the ceilings for production. See [Sizing](#sizing).

## The refusal on the wire

A refused INVITE gets `503 Service Unavailable` with these properties:

- no `Retry-After` header: on a 503 it stops the previous hop from sending any request to the
  address for that time (RFC 3261 §21.5.4), and behind one address that stops every worker;
- no `Reason` header;
- the same bytes for each retransmission of the INVITE, for 32 s. The worker keeps no
  transaction for it.

Every other final the platform gives a new call carries no `Retry-After` either: the spent setup
budget, the decision backend down, an operator's cordon, the Call-ID and From tag of a call a
peer ended after a stuck poll, and the Call-ID and From tag of a call still live (a bare 500).

## What is never refused

| Item | Guarantee |
|---|---|
| A BYE, CANCEL or ACK that the worker sends, and the answers to them | No table, queue or limit refuses them. The kernel can lose one at a full socket buffer. The retransmission timers then recover it. |
| The answer of a backend to a request of a call | Always accepted. |
| A call that a takeover makes live | It meets no ceiling. It counts in the totals, so new calls are refused until the totals fall. |
| A request inside a dialog | It passes checks 1 and 3 to 7. Two bounds stay: the backlog at 8 192 events, and 64 queued events for one call. |

When a request inside a dialog meets one of those two bounds, a re-INVITE gets the bare 503 at
the backlog, or 500 with `Retry-After` at its call's queue, and the dialog stays. The worker drops any other request and serves its
retransmission.

## A request that names no call

A request can name a dialog or a call that this worker does not have: a BYE after the call
ended, a CANCEL after the final response, a forged request. The worker answers it 481, 405
for a method it does not support, or 501 for a method it does not recognise. It keeps no transaction for the answer (RFC 3261 §8.2.7).
Each retransmission gets the same answer again, with the same To-tag. A flood of such requests
thus uses CPU and does not count against the transaction ceiling. It keeps only small, bounded
memory:

- One entry per Call-ID in the per-Call-ID message budget. The table holds at most 262 144
  entries. The worker removes the oldest idle entry to make room for a new Call-ID.
- For a re-INVITE, its 100 Trying timer, until the timer expires 200 ms after the request
  arrived.

A request that the full event queue drops also keeps no transaction and no copy record.

Such a request waits on a queue of its own, apart from the requests of calls. The worker takes
that queue only when it has no other work. A flood of them thus delays no request of a call,
never drops the BYE of one, and does not make the worker refuse new calls while it has CPU to
spare. When 1 024 of them wait, the worker drops each new one on arrival, before it keeps
anything for it, and counts it in `b2bua_txn_unattributed_lane_drops_total`. While check 1
refuses new calls, the worker also drops each such request before its UDP input queue, and
counts it in `b2bua_udp_ingress_brake_unattributed_dropped_total`, so the flood leaves room
in that queue for the requests of calls. Its sender retransmits it. A request of a call carries the call's reference in its Request-URI when it
reaches the worker at the Contact the worker gave. A request whose Request-URI an element on
its path rewrote waits on that queue too, and its retransmission recovers it during a flood.

Two answers keep a transaction:

- the 200 to a PRACK that a released call still answers;
- the 481 to a re-INVITE when the 100 Trying of the re-INVITE was already sent, or while a takeover
  can be in progress: a peer worker left the cluster and did not come back, or the worker serves
  calls of a failed peer.

## A worker with less CPU than its load needs

A worker can have less CPU than its load needs: its CPU limit is too low, or its host is busy.
The work then waits in the UDP input queue, and the CPU reading of check 5 can stay low.

Check 7 measures how long the oldest datagram in that queue has waited. When the wait stays at
300 ms for 150 ms, the worker refuses each new normal call with the bare 503. Check 1
then makes that refusal before the call enters the queue. One old datagram, found after a pause
of the process, causes no refusal: the wait must stay for 150 ms. The worker also reports the
refusal in its answer to the probe of the proxy. The proxy then sends new calls to the other workers. Emergency calls pass.
The worker accepts new calls again when the waits of the two queues stayed at 50 ms or less, and
the event queue at 64 events or less, for 3 s.

The worker takes the probe of the proxy before the datagrams that wait. The proxy thus gets its
answer in time, and usually does not read a slow worker as dead. Two limits stay. The worker
takes at most 64 probes before the other datagrams. A worker that cannot read its socket as fast
as datagrams arrive answers the probe late.

The 450 ms is the wait of the oldest datagram. A datagram that arrives at that moment waits
longer: 450 ms multiplied by the ratio of the arrival rate to the rate at which the worker takes
datagrams.

The result depends on the CPU that the calls in progress need:

| The worker has | Result |
|---|---|
| The CPU that its calls in progress need | Call setups are refused or slow. Requests inside a dialog are late and do not fail. The proxy does not read the worker as dead. |
| Less CPU than its calls in progress need | The worker refuses all new normal calls. Calls in progress can fail: a re-INVITE can time out, and a call can end. When the worker also answers the probe late, the proxy reads it as dead and routes its calls to their backups. The failures stay on the calls of that worker, and each call ends at both parties. |

The second row is a limit of the design. To stay in the first row, give each worker a CPU limit
above the CPU that its calls in progress use at the nominal load. See [Sizing](#sizing).

## Emergency calls

The worker and the proxy read a call as an emergency call when its `Resource-Priority` header
has `esnet.0`, `wps.0` or `q735.0`. Nothing else marks a call: not the dialled number, not a
service URN.

Both accept the option tag `resource-priority` (RFC 4412): the worker in `Require`, the proxy
in `Proxy-Require`. A value that they do not know makes a normal call, with or without the
option tag: the call gets no 417.

An emergency call passes the input brake, the CPU check, the rate bucket and the event queue
check. These refuse it:

- an emergency ceiling;
- a full call table;
- a backlog at twice the normal limit;
- a cordoned worker;
- a call that starts after its start bound;
- a spent setup budget, or a decision backend that is down;
- the Call-ID and From tag of a call that a peer ended after a stuck poll, for 212 s.

## When the worker sends 100 Trying

The worker sends 100 Trying for a new call only when it starts the call (ADR-0070):

- The worker creates the call and writes it to its backup. The 100 leaves when the backup
  applied the write, at the sync cap, or at once for a call with no backup.
- The worker then sends the request to the decision backend. If the 100 did not leave
  200 ms after this request, the transaction layer sends it.
- Before this point, the worker sends nothing. The caller retransmits its INVITE. The
  previous hop, for example the SBC, can then send the call to a different worker on its own
  timer.
- A call that starts 4 s or more after the worker received its INVITE
  (`B2BUA_CALL_START_BOUND_MS`) gets 503, and the worker calls no callee. This applies to
  emergency calls too.
- The worker receives an INVITE when it reads the datagram from the socket. The time in the
  inbound queue of the worker counts. The time in the socket buffer of the kernel does not
  count. If the first copy of the INVITE is lost, the worker counts from the copy that it reads.
- The same start bound applies when a backup takes over a call that did not get its routing
  decision. The backup counts the start bound from the time at which the first worker received
  the INVITE. Before the start bound, the backup asks the decision backend again and serves the
  call. After it, the backup sends 503 and calls no callee: the backup does not know if the
  caller got 100 Trying.
- Set the start bound plus the sync cap (`B2BUA_REPL_SYNC_CAP_MS`) below the time for which the
  previous hop retransmits an INVITE with no 100 Trying before it sends the call to a different
  site. For an SBC that retransmits for at least 5 s, the default of 4 s gives a margin of
  900 ms.

A re-INVITE gets its 100 Trying at the latest 200 ms after the worker takes it from its inbound
queue.

## The first INVITE always gets a final response

When a worker sent 100 Trying, the caller stops its own timers and waits. The worker then owes a
final response, for all internal failures (ADR-0022). The promise is that of a live worker. If
the worker dies, the backup of the call keeps the promise. A call with no backup has none: see
[ha.md](ha.md#what-ha-does-not-cover).

- One setup budget of 5 s (`B2BUA_CALL_CONTROL_TIMEOUT_MS`) runs from the receipt of the INVITE.
  It covers the time in the inbound queue, the wait for a slot, each request to the decision
  backend, each limiter request and the retries on other routes. The wait for a slot stops at
  the start bound.
- When the budget is spent, the caller gets 503. With replication on, the 503 can leave up to
  100 ms later, at the sync cap.
- A call that ends unanswered for a different internal reason gets the same 503 from one last
  check, so no path can forget the caller.

After the routing, different bounds apply. If a callee sends nothing in 5 s, the worker asks the
decision for a different route. With no other route, the caller gets 480. A call that rings for
150 s gets 408.

The caller does not wait for a slow backend again after each failed callee. These requests use the
time that the call did not use of its 5 s. The time in which a callee rings does not count. When no
time is left, each request gets 200 ms. If the backend does not answer in that time, the caller gets
503. After a callee answered the call, each request gets the full 5 s.

## When a backend fails

| Backend | Bound | When it does not answer | Effect on calls |
|---|---|---|---|
| Decision service | 5 s in total for a call setup | The worker stops sending when the requests of 3 calls in 2 s get no answer of any kind (`<P>_BREAKER_REQUESTS`). It probes each second. | New calls get 503. Calls in progress continue. |
| Call limiter | 150 ms for an admit | The call is admitted without a count. | No call is refused. A limit can be passed during the failure. |
| CDR sink | A queue of 1 024 records | The worker drops the record and counts the drop. | None on calls. |

The decision service row applies to a decision engine built on the HTTP backend client of this
repository (`http-net`). One HTTP answer of any status closes the breaker again. A request is sent a second time only
after a connection failure, and only if its budget leaves time for a full attempt (ADR-0043).

The limiter fails open by design. A limiter failure must not stop the service
(ADR-0040). A limit that must hold during a limiter failure needs a different control.

## Bounds on one call

These bounds stop a call that grows without end, by a fault of a peer or a defect in a service.

| Bound | Default | When passed |
|---|---|---|
| Messages of one call between two keepalives | 200 | The call is ended. The BYE carries `Reason: SIP;cause=503;text="message-cap-exceeded"`. |
| Events of one call between two keepalives: its messages, its timers, the answers to the requests of the worker | 2 000 | The same, with `text="event-cap-exceeded"`. |
| Legs of one call | 1 200, plus 600 for each hour | The turn is cancelled and the call is ended. |
| Timers of one call, open requests of one call | 400 each | The same. |
| Dialogs of one leg | 100 | The same. |
| Actions of one turn | 100 000 | The same. |
| Size of the record of one call, encoded | 16 MiB | The same. The record is measured when the worker writes it, so the turn's record is not written and not sent to the backup. A BYE is never refused, so a BYE can leave a record above the bound. A worker with a lower bound can take over a record above its bound. In both cases the next write of the call ends it. |
| A session description: media sections, lines, bytes in a line | 64, 1 024, 2 048 | An INVITE or an UPDATE gets 488 with a `Warning`, and a call in progress continues. In another message the description ends the call. `b2bua_descriptions_past_bound_total` counts both. You cannot change this bound. |
| Events queued for one call | 64 | See [What is never refused](#what-is-never-refused). |

`SiprustCallsNearAWindowLimit` fires when more than one interval in a thousand takes over half of
one of the first two bounds (100 messages, 1 000 events), and at least five intervals did in 15
minutes, before a call is ended for it. The first interval of a call starts at its INVITE and ends
at its first keepalive.

You can raise a bound. You cannot remove one. A worker refuses to start with a bound at zero, or
with a record size above 32 MiB, half of the 64 MiB replication frame.

A call that the worker ends for a bound gets a normal teardown. Each leg gets a BYE or a CANCEL,
and a caller with no answer gets 503. The name of the bound does not go on the wire. It goes in
`b2bua_cap_trips_total`.

### Calls that do not end

A call cannot stay in a worker with no owner.

| Mechanism | Default | Effect |
|---|---|---|
| Keepalive | An OPTIONS in each dialog each 300 s | No answer in 32 s, or an answer that shows the dialog is gone, ends the call. |
| Teardown timer | 32 s | A teardown that gets no answer ends at this time. |
| Maximum duration | Set by the decision for each call, at most 2 147 483 647 ms (about 24.8 days). 1 h when the decision gives no value. | The call is ended at this time. |
| Reaper | A sweep each 30 s | A call with no activity for 900 s is released, with its CDR. |

## The process

| Fault | Detection | Action |
|---|---|---|
| The event loop does not turn | 10 s | `/ready` and `/healthz` answer 503. A worker that also stops answering the probe of the proxy reads dead in 3.6 s. The proxy then routes its calls to their backups. |
| The event loop still does not turn | 15 s | The process exits. With HA, the backups take the calls. |
| One call spends 10 s of CPU in one step | A watchdog thread reads the CPU time of each runtime thread | The worker leaves that call to its parties and exits with code 70. |
| A long-lived task panics | Immediate | The task starts again after 1 s. |
| The proxy panics on a message | Immediate | That message is lost. A new INVITE gets 503. The other calls continue. If the messages of 32 calls panic in a row and it serves no other call between them, the process exits. |
| The logic of one call panics | Immediate | That call is torn down on the wire and released. The other calls continue. |

An overload is none of these faults. A UDP input queue that never empties holds no event loop:
the worker and the proxy read at most 128 datagrams of it in a row, then the other work of
their thread runs, as the timers, the answers to the probes and the finals of the calls. The
watchdog thus never reads an overload as a stuck step.

The code of the worker and the proxy is written so that input cannot cause a panic. See
[engineering-rules.md](engineering-rules.md). The rows above are the second line of defence.

## Sizing

The capacity ceilings come in pairs, and each pair has a relation that the worker checks when
it starts.

| Setting | Role |
|---|---|
| `B2BUA_MAX_CALLS`, `B2BUA_MAX_CALLS_EMERGENCY` | Live calls above which normal calls, then all calls, are refused. |
| `B2BUA_MAX_TXNS`, `B2BUA_MAX_TXNS_EMERGENCY` | The same for live SIP transactions. |
| `B2BUA_MAX_RSS`, `B2BUA_MAX_RSS_EMERGENCY` | The same for the memory of the process. |
| `B2BUA_REPL_BACKUP_MAX_CALLS`, `B2BUA_REPL_BACKUP_MAX_RSS` | Copies that a worker keeps for its peers. |

The emergency value must be above the normal value. The backup ceiling must be at or above the
emergency ceiling of each peer, so that each admitted call can have a backup.

Size the memory limit of a worker for a takeover. A survivor holds its own calls and each copy
it turns live:

```
memory limit × (1 − slack) ≥ base + (C + B) × bytes per call + (N + reserve) × bytes per transaction
```

`C` is the emergency call ceiling, `B` the backup ceiling, `N` the transaction ceiling.

The chart computes all the ceilings and the memory when you set `sizing.enabled`. You give it a
traffic profile: the calls a second, the mean call duration and the mean ring time. You also
give it the measured bytes for a call and for a transaction. [TUNING.md](../TUNING.md) gives the
method and a worked example.

After a takeover, a survivor above its ceilings keeps all its calls and refuses new ones until
its count falls. With a mean call duration `T`, `L` live calls and a ceiling `C`, that takes
`T × ln(L / C)`.

## What to monitor

| Metric | Read it as |
|---|---|
| `b2bua_new_calls_total{outcome,reason,class}` | Each new call, and why a refused one was refused. |
| `b2bua_capacity_level` | 0: open. 1: normal calls refused. 2: all calls refused. |
| `b2bua_active_calls`, `b2bua_txn_active_transactions`, `b2bua_capacity_rss_bytes` | The three quantities against their ceilings. |
| `b2bua_overload_elu_ewma` | The CPU reading of check 5. |
| `b2bua_udp_tail_dropped_total` | Datagrams lost at a full input queue. |
| `b2bua_event_queue_refusing` | 1 while check 7 refuses. |
| `b2bua_udp_queue_wait_ms` | The wait of the oldest datagram in the UDP input queue. |
| `sip_net_listener_unread_connections{listener}` | Connections a worker does not read now, because it takes messages too slowly, or refused too many of theirs. |
| `sip_net_listener_connections{listener}` | Connections that peers opened, against `sip_net_listener_connections_max`. |
| `sip_net_listener_turned_away_total{listener,reason}` | Connections closed at the door. `full`: strangers or too many peers fill the listener. `address_full`, `address_rate`: one address opens too many. `peer_full`, `peer_rate`: one authenticated peer does. `unplaced`: your `zoned_by` function failed for the address. |
| `sip_net_listener_handshakes_total{listener,result}` | Connections that a TLS listener secured, or why it refused them. `crowded` shows a flood. |
| `sip_net_messages_total{peer,transport,direction,kind}` | The messages of each authenticated peer, those that the overload brake answers included: which one sends too much. |
| `sip_net_message_limit_total{peer,verdict,kind}` | Messages past the limit on each peer. `_none` counts the peers over TCP together. `spared` counts those that a limit never refuses: BYE, ACK, CANCEL, PRACK, answers, emergency calls. |
| `sip_net_listener_pre_ingress_total{listener,action}` | What the overload brake did with the messages of a TCP or TLS home. `replied` is the 503 of the brake. |
| `sip_net_messages_unreached_total{peer}` | Messages that no connection took to a peer. `_overflow` includes the peers that the worker never connected to. |
| `b2bua_cap_trips_total{cap}` | Calls ended for a bound. |
| `b2bua_cap_peak{cap}`, `b2bua_call_record_bytes` | How near calls come to each bound. The histogram gives the size of each call record that a worker writes. |
| `b2bua_limiter_breaker_open`, `b2bua_limiter_uncounted_calls` | The limiter is unreachable, and how many calls run without a count. |
| `b2bua_cdr_dropped_total{reason}` | CDRs that a worker did not deliver. `buffer_full` counts the CDRs lost at a full queue. |
| `b2bua_loop_stalled` | 1 while the event loop does not turn. |
| `sip_proxy_self_external_invites_rejected_total` | New calls the proxy refused for its own load. |

A Grafana dashboard for these metrics ships in `tooling/hakit/content/dashboards/`.
