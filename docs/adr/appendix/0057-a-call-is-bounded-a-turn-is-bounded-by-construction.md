# Appendix: A call is bounded by caps; a turn is bounded by construction; a stuck poll ends the process

The decision part is [ADR-0057](../0057-a-call-is-bounded-a-turn-is-bounded-by-construction.md).

## Owner

`crates/b2bua-core` (the turn's fuel, the caps checked at insert, the
`Tripped` result, the framework-only timer types), `crates/call` (the keepalive
clamp), `crates/b2bua` (the shell's handling of a tripped turn, the failure hook,
the task-to-call map), `crates/b2bua-sdk` (the cap settings),
`crates/b2bua-runner-kit` and `crates/sip-proxy-runner` (the poll watchdog and its
exit), `crates/sip-message` (the bounded cursor), the site scanner of the ADR-0051
ratchet (the loop and recursion sets).

## Context

Nothing bounds what one call costs when the decision service or a service built
on the B2BUA misbehaves. A decision service that answers every failure with
another route dials until the setup deadline; a route that fails at once costs
no timer, so its pace is only the decision round trip. The message caps (per
keepalive window, and per lifetime at dispatch) are the only per-call bounds; a
service can reset the window by arming the keepalive timer early, and can loop on
a timer type neither cap counts. The call record's collections grow without a cap
of their own: the legs and attempts a call dials over its life (a release reroute
on an answered call has no count), the timer ledger, the request records, the CDR
events, the dialogs of a leg, a service's ext value. Nothing counts the actions
one turn returns.

Inside the process, Rust cannot preempt a thread and tokio cancels only at an
await. A synchronous loop that never exits holds its worker thread for ever. A
stack overflow is no panic: the guard page aborts the process, with no unwind and
no `JoinError`. One unbounded recursion in the parser, on a request a peer
retransmits and an upstream element moves to its next target, takes down every
node the request reaches.

The goal is survival: a node receiving one pathological call per second, from a
defect no test found, keeps serving the others. A panic in a turn already costs
one call (ADR-0020 X6); this ADR brings every other runaway to that cost, or
prevents it.

## Decision

### 1. A cap is a failsafe

A cap sits well above any valid call (§9). No cap shapes valid traffic, and no
cap can be switched off: it can be raised. A cap only a defect reaches (in a
service, the decision service or the B2BUA) is a **defect cap**; a cap a peer's
traffic can reach (§2) is a **peer cap**. Both end the call the same way; they
differ in what is alerted (§7).

The message caps are the peer caps that bound a peer's rate. They keep their own
handling (ADR-0020): the per-window cap answers an unanswered caller `503` and
tears the call down on the wire, the lifetime cap sends its `message-cap`
verdict. The lifetime cap holds with the reaper's sweep on or off.

A window is the time between two keepalive fires. A call's first runs from its
INVITE to its first keepalive fire, one interval past the answer; its last ends
with the call. A window has two limits:

- The messages limit (`max_messages_per_call`) counts each SIP message the
  transaction layer hands the call: every request, ACK and CANCEL included, and
  every response, one the router answers or drops before the rules too (a stray,
  a 2xx to an ended round, a 1xx past a rejection). A reader of a packet trace
  leaves out what the stack sends, and what the layer absorbs: a 100, a
  retransmission it answers itself, the ACK to a refusal, save that of a
  re-INVITE the call waits on.
- The events limit (`max_events_per_call`) counts each of those messages and
  every other turn of the call: a timer's fire, a rung and a limiter refresh
  among them, a timeout, the answer to the stack's own work. It is a defect cap,
  which ends a loop of the stack's own the messages limit never sees.

A call going away is held to twice each limit, so its teardown takes one window's
worth at least. Past that it ends at once: what it held to send leaves, a NOTIFY and
a BYE queued behind a NOTIFY (ADR-0055 §2) and the BYE of a caller dialog possibly
confirmed (ADR-0055 §4) among them, its legs are forced terminal, its CDR is
written, and a 2xx still to come is ACKed and BYEd on no call's behalf (§13.2.2.4).
The BYE waiting for the caller's ACK leaves too, without it: §15 has the callee side
wait for that ACK or for the end of its 2xx's transaction, and here the call that
would wait is over. The other choice leaves her in a dialog nobody ends. A caller whose
copies of the 2xx were all lost so far, on a call its callee then floods to that end,
gets the BYE while her INVITE is still pending: a loss and a hostile peer together. A CANCEL
not yet allowed on the wire (§9.1) is the INVITE transaction's to send, past the call. Every entry a peer can add to the record of such a call takes one
message of its own, so these limits bound its dialogs, requests, timers, CDR
events and ring turns together, where the collection caps below are off (§4).

Both end the call the same way, behind the event that passed them, a call past
both for its messages. The record carries both counts; each closed window is
observed once, by the node that serves the call. After a takeover while the first
node lives, a window may be observed twice, or its count carried into the next.

The refresh of a counted call's limiter lease is an event, so the startup check
refuses a `B2BUA_KEEPALIVE_SEC` whose refreshes, one each
`LIMITER_REFRESH_SECONDS`, take over half of the events limit. A shorter period
learnt from a short lease at run time is not refused.

What reaches the call's queue and neither limit counts is bounded by what raises
it:

- a flush, a refused flush or a stand-down notice: one for each write of the
  call's other owner, a counted turn there; a catch-up write, one for each time
  this node catches up with its backup;
- a deferred park or arming: one for each reclaim of the call;
- a self-release: one for each time the transactions of a takeover copy clear; a
  drop on the backup's delete, which ends the copy;
- a re-send or re-ask notice that finds nothing to send or ask: one for each
  time a node takes the call up; a relay session gone that names no live call
  here: one for each report of the relay;
- a fire the timer ledger no longer holds: one for each arm; a reaper's verdict
  that no longer applies: one for each sweep;
- a message a seeded transaction takes when the call re-offers it: the layer
  absorbs it, or hands it to the call again, counted then;
- a request refused `500` while the store fails (ADR-0023), which leaves the call
  as it is: the lifetime cap counts it at dispatch.

A message or notice of another incarnation of the call is not the call's.

Two timer rules close the window's escapes:

- a `Keepalive` is armed exactly one keepalive interval out, whoever arms it and
  whatever it asks for, so the window resets at most once per interval;
- `Rung`, `NotifyAnswerCap`, `HeldAnswer` and `ReinviteRetry` are framework-only
  types: a rule's arm of one is dropped as a defect, as an undeclared lifecycle
  action is. The events limit counts their fires; the lifetime cap counts none.

A rule's other delay is held to `MAX_DELAY_MS` (`i32::MAX` ms, about 24.8 days),
a longer one armed at it and noted as a defect; a route's maximum call duration,
on the first route, a failover or a reroute, is held to it too, so the caps that
grow with the grant read the held value. The startup check refuses a
`B2BUA_KEEPALIVE_SEC` past it. Every deadline sum on the clock in the pure crates
saturates, and so does every move and measure of a ledger deadline in the
shell's restore and reclaim passes (`router/restore_hygiene.rs`,
`router/reclaim/bulk.rs`).

### 2. The call record's collections are capped at the insert

`b2bua-core` checks each collection's length when an action would grow it:

| Cap | Collection | Kind | Bounds |
|---|---|---|---|
| `B2BUA_CAP_LEGS` | `b_legs` (never pruned) | peer | legs a call dials over its life, for every cause (REFER and 3xx chains included), media legs included |
| `B2BUA_CAP_ATTEMPTS` | `attempts` | defect | routes tried, refused admissions included (ADR-0042) |
| `B2BUA_CAP_TIMERS` | the timer ledger | defect | timer keys held at once, service-minted keys included |
| `B2BUA_CAP_REQUESTS` | request records | peer | requests in flight, relays and service HTTP included |
| `B2BUA_CAP_CDR_EVENTS` | `cdr_events` | peer | |
| `B2BUA_CAP_DIALOGS` | the dialogs of one leg | peer | forks, late fork 2xx |
| `B2BUA_CAP_HEADER_UPDATES` | stored header updates | defect | |
| `B2BUA_CAP_EXT_BYTES` | one service's ext value, encoded | defect | |

The caps are collection lengths, not new counters: the record already replicates
and merges the collections, and the check costs the same with or without a
backup. An undiverged takeover copy reads the same lengths and trips the same
way; a union merge after a divergence may exceed a cap neither copy reached, and
the merged call is torn down anyway. A route that fails at once is one attempt
like any other; no wait is added between attempts. A consult that grants no leg
(a refused REFER, a release consult) is bounded by the window's limits.

The header text a message-ring entry keeps is cut, never refused, at a bound per
value and per entry (`B2BUA_CDR_HEADER_VALUE_BYTES`, `B2BUA_CDR_HEADER_ENTRY_BYTES`).
Its tags are kept whole. A request refused before the rules (one naming no dialog,
a stray CANCEL, an ACK) counts toward both limits of the window and its record is held to the
record-size cap, a BYE's too, since it ends no dialog; past either the call ends
behind the answer that request is owed (`router/refused_request.rs`). On a call
going away the request is answered and counted the same, and is no write (§4).

A service's HTTP request carries a timeout no longer than
`B2BUA_CAP_SERVICE_HTTP_TIMEOUT_MS`; a longer one is clamped.

The allocator's bytes per turn are reported (§7), never a trip. Admission
(ADR-0037) bounds what the caps do not, the process's memory as a whole.

### 4. A trip fails the turn, as a panic does

A cap or the fuel crossed makes the core return `Tripped { cap }` in place of the
turn's result. The shell discards the result: nothing of the turn is committed,
so the store holds the call as it was before the event, its last safepoint (the
record of an initial INVITE is written before its first fold). The fired timer
the turn consumed stays in the safepoint's ledger with no driver timer behind it,
and the teardown's retirement of the call's timers clears it. The shell then:

- writes the safepoint owing the release of the call's limiter key (ADR-0040), so
  the termination releases every hold the call took, an initial turn's admission
  or an off-turn fold's alike;
- writes on the safepoint what the transaction layer made true of the event in
  hand whatever became of the turn, so the teardown starts from the wire as it
  stands. A non-2xx final to the INVITE that dialled a leg: the client
  transaction completed and ACKed it (RFC 3261 §17.1.1.3), so that leg awaits no
  final and is owed no CANCEL (§9.1). An INVITE's `Response` timeout (nothing
  answered it): the leg's CANCEL then waits unsent in the transaction and the
  leg awaits nothing.
  The caller's CANCEL: the layer answered it 200 and her INVITE 487 (§9.2), so
  she is owed no 503 and the CDR states none. A callee's refusal or dead hop on a
  route that fails over leaves no leg alive, and the teardown answers the caller
  at once. A 2xx to the INVITE this side last sent on a confirmed dialog: the
  teardown's BYE follows its ACK (§13.2.2.4, §15). A relay whose originator
  awaits a final stays pending instead: she is owed the teardown's 487
  (§15.1.2), and the 2xx draws its ACK when it is repeated. The final or the
  timeout of this side's BYE: the leg is waited for no more (§15.1.1). A leg
  that ends takes its timers. A 2xx to the INVITE that
  dialled a leg is not written (its ACK is the call's to send), nor is a
  provisional, nor the timeout of an INVITE that rang: that INVITE still rings,
  and its CANCEL's 487 is still coming. A panicked turn's event is written the
  same way (ADR-0020 X6);
- answers an in-dialog request in hand, when it holds a server transaction the
  turn would have answered, with the stack's bare `500` built from the event. The
  caller's initial INVITE is not answered here: the verdict's teardown answers it
  (ADR-0022);
- reports the turn through the dispatcher's failure hook, as a panic is reported,
  labelled with the cap. The hook sends the verdict whether or not the reaper's
  sweep is on, and a call's strikes are pruned at its release.

The `fatal-error` verdict then ends the call from its safepoint through the
normal rules, as it ends a panicked call: `teardown_on_the_wire` sends a BYE to
each confirmed leg, a CANCEL to each leg whose INVITE still rings and the bare `503` an unanswered
caller is owed, with `TerminatingTimeout` bounding the wait. The CDR, the limiter
release and the delete, the backup's copy included, run through the one
enforcement path. The reaper's verdict turns run with the collection caps off
(the fuel stays): a safepoint at a cap would otherwise trip again on the
teardown's own BYE record, CANCEL record, timer or CDR event, and the second
strike's discharge would leave the parties connected. So does every turn on a
call already terminating, for the same reason: the answers to its teardown and
its `TerminatingTimeout` would trip, and the call would never end. What a
peer sends in that window is bounded by twice the window's limits (§1) and that
timeout. One rule holds what a message costs the calls beside such a call, whatever the
message (`router/going_away.rs`, `router/record_cap.rs`; each kind of message a row of
`router/going_away_messages_tests.rs`):

- one that changes no compared field of the record (ADR-0055 §7), and any request refused
  before the rules (§3), is no write. Its counts, its sequence, its ring rows, its CDR events and the final kept for its copies stay on the
  live copy and ride the next write; past twice the record-size cap the rows, the events and
  that final are left out, the rows counted as dropped, which the CDR states;
- one that changes the call, a further dialog above all, is a write held to twice the
  record-size cap, which a replication frame still carries. Past it the call is forced
  terminal as past a window's limit, by one `fatal-error` verdict outside the strike ladder.
  A BYE's turn is not held, at most one for each dialog, nor is the turn that begins the
  teardown.

The stack's own turns there, a fire or the answer to its own work, are writes: no peer sets
their number. An
unreliable provisional that would open a further early dialog on a leg is
absorbed at the dialog gate (ADR-0041): the call has nothing left to ring. A
reliable one is owed its PRACK (RFC 3262 §4) and is served. A verdict turn that fails
for any other reason is the second strike: the discharge forces the call terminal
with no rule run (ADR-0020 X6).

During setup, before an INVITE left for a callee, the call ends with the caller's
bare `503` and nothing else: a bare `5xx` is the failure an upstream element
moves to its next target on (RFC 3261 §16.7), and each node the call reaches
pays one cap at most. The cap's name reaches the counters, the logs and the CDR,
never the wire.

### 5. Loops and recursion are bounded by construction

The ADR-0051 ratchet gains two site sets, counted by a scanner over the crates'
syntax (`tooling/site-scan`, stable toolchain; clippy counts neither) in the
same allowlist as the panic set:

- **loop sites**, in the pure tier and in services built on the SDK: `loop`,
  `while`, each `Iterator::next` or `next_back` written by hand, the
  constructors of infinite iterators (`iter::repeat`, `repeat_with`,
  `successors`, `from_fn`, `cycle`), and an iterated range (or `iter::repeat_n`)
  whose end is neither a constant nor a collection's `len()`, an immutable
  local bound to one of those included and a wide integer type's `MAX`
  excluded. A loop is a `for` over a finite collection or such a range, or the
  helper `bounds::bounded(max, …)`, which charges one unit per iteration and
  returns an error past `max`; the `bounds` crate holding it is outside the
  set. A `loop` or `while` the compiler evaluates, in the initializer of a
  `const` or `static` item or an inline `const` block, is none: its
  evaluation limit ends it; a closure, `async` block or item inside one runs
  as other code does and is read as such. With §2's caps, a turn's work is
  bounded. The shells' event loops (`loop { select! }`) belong to no call
  and are not loop sites;
- **recursion sites**, in every tiered crate: a cycle in a crate's call graph,
  direct or mutual, resolved by path: a path naming a function of the crate
  (`Trait::f` and `<T as Trait>::f` included), called or passed as a value,
  and a method called on `self` are its edges, a call through a trait reaching
  its default and every implementor's own. A recursion is allowed only behind
  a depth guard, `bounds::Depth`, which returns an error past its maximum
  depth or when `stacker::remaining_stack()` falls below a margin: a function
  on each cycle takes one and calls `descend` on it. Each guarded site has a
  test at its maximum depth. The rule chain runs one rule per event and no
  rule calls the chain, so `dyn` rule dispatch carries no recursion; other
  calls through `dyn`, function pointers, a method called on another receiver
  and drop glue are outside the scanner and inside review.

A macro's own body is outside the scanner for both sets; its arguments are
read where they parse as expressions.

In `sip-message`, a loop over the input is a `for` over an iterator of it, or
the bounded cursor: at most `len + 1` iterations, each consuming at least one
byte, or a recoverable no-progress error (ADR-0051: no panic). The fuzz campaign
carries a no-progress target.

Bounded is not cheap: nested loops over capped inputs stay finite and may still
be slow. §6 is the backstop for that, and for everything outside the sets.

### 6. A poll stuck on the CPU ends the process

A thread registers with the watchdog on its first `on_before_task_poll` (poll
hooks, under `tokio_unstable`), through a thread-local: only threads that run
polls register, so blocking-pool threads, which tokio also starts its workers
from, never do. The runtimes built with its hooks are the main runtime, the
control thread (the probes, the limiter's release sender) and the replication
thread (the changelog server). The CDR thread is never watched, and the log
writer is a plain std thread that runs no polls: a sink that stalls costs
counted records or counted log lines, never the process. Each
registered thread keeps a sequence number in its slot, odd
inside a poll and even between polls, and its thread id. A watchdog std thread
reads the slots once a second (twice per threshold below two seconds), and each
registered thread's CPU time
(`/proc/self/task/<tid>/schedstat`). A poll is **stuck** when its slot stayed odd
on the same sequence number while its thread spent more than
`B2BUA_STUCK_POLL_CPU_MS` (default 10 000) of CPU. A thread that is throttled,
starved, stopped or blocked spends no CPU and never reads stuck; driver work
between polls is never charged; wall time is never read. An overload is never a
stuck poll: `PacketQueue::take` spends one unit of the task's cooperative budget
per datagram it returns, as tokio's own channels, timers and sockets do, and the
proxy's resolver one per packet it releases, so a loop whose input queue never
empties still ends its poll every budget of 128 items. Two residuals remain. A
task that yields on its budget on a multi-thread runtime is woken again on its
own worker and is not stolen, so a stuck poll on that worker delays it until the
watchdog's exit. A backlog of N timers due at once delays the next packet read,
the probe's among them, by ⌈N/128⌉ polls; the backlog is bounded, and without
packets nothing refills it. The router's pass over a whole partition, a
restarted node's bulk reclaim, takes 128 calls per loop turn and yields after
each, so one of its polls spends what a batch costs, plus, as each of its two
passes starts, one light scan of the partition's references, linear in the
partition with no body decoded; the loop serves other work between two
batches. A thread blocked behind
a stuck one is not stuck, and needs not be: the stuck one is. A node whose
`schedstat` cannot be read refuses to boot.

A stuck poll, in a call body or anywhere else, logs the task, the call when it is
a call body (the dispatcher maps each body's task id to its call), and the CPU it
spent. When it is a call body, the exit then writes the call's discharge
(`discharge_result`: no rule code, the CDR and the limiter release, the backup's
copy deleted), best effort within the shutdown's flush bound: the input the
record carries (a fired timer, an undecided decision, a retransmitted request) is
not re-run by the backup's takeover or by the node's own reclaim after its
restart. The parties of that one call are left connected. The process then
leaves through the worker's shutdown path; the watchdog thread arms a hard
`std::process::exit` past the shutdown's flush bounds plus one second, so the
exit completes even when the only worker is the stuck one. The discharge first
fences the stuck body off: a turn of it that goes on, slow rather than stuck,
stops at its next fence check (before its write, its CDR, its sends and its
release), and the call's worker runs no further item of it; a body that is no
longer the call's in-flight one ended its turn, and its call is left to the
takeover, as it is once the CDR sink's close has begun or the node is
superseded. The discharge owes the release of the call's limiter key whatever
the record says: the stuck turn may have sent an admit. The
runtime's workers keep no LIFO slot: a task the stuck poll woke last would wait
there, unstolen, and the discharge's write would never reach the backup. The
cost is the slot's shortcut: a task one task wakes runs after those already
queued on that worker. HA takes the node's
other calls over (ADR-0047). The front proxy's runner carries the same watchdog
and hard exit (`PROXY_STUCK_POLL_CPU_MS`); it holds no call, and its traffic
moves off it as its route is withdrawn (ADR-0056).

The discharge's delete states the discharge (the mark on the replication
`Delete`), and the peer that applies it refuses the call's identity, its Call-ID
and From-tag, until 212 s after the apply: an initial INVITE on it, the previous
hop's retry placed on that peer or a copy of the stuck INVITE placed there under
the dead primary's cookie, gets the bare 503 at router ingress, ahead of the
admission ladder and of any routing consult, and no call is born
(`b2bua_new_calls_total{reason="discharged"}`). The window is a previous hop's
Timer C (more than 3 min, RFC 3261 §16.6 item 11), on which a hop that heard the
100 retries, plus 64·T1 for the copies of the retry, which also covers the copies
a hop still in Calling sends. The 503 states no `Retry-After`, which would keep
the previous hop off a healthy node (RFC 3261 §21.5.4). Once the peer applied the
delete, the caller's own retry placed on it within 212 s does not carry the input
there; a retry later than that, from a hop whose Timer C or timeout is longer, is
consulted. The peer holds at most 1 024 identities, the oldest forgotten first;
an ordinary delete refuses nothing, and a lookup never extends the window.

A spin that escapes §5 thus costs one node per delivery of the input that causes
it, and the discharge keeps the record, and the call's retries within 212 s, from
delivering it again; §5 and fuzzing are what keep that input from existing.

### 7. Detection

- `b2bua_cap_trips_total{cap, kind}`, and `b2bua_cap_near_total{cap}`, counted on
  each crossing of half a counted collection's cap by a turn that lands (a
  service's ext value is measured once per turn and has no crossing);
- a trip is logged through an `observe::WaveSet` per cap (ADR-0026), the call
  named in its per-call trace, so a decision service that trips every call does
  not make logging scale with traffic;
- the turn's wall time as a histogram, `Instant` around the turn, and the
  allocated bytes of an in-dialog `rule_chain_turn`, jemalloc's
  `thread.allocated` read around that synchronous call on the one thread it runs
  on (the initial turn's folds span awaits and are not measured);
- the watchdog's log line, the last before the exit;
- `b2bua_cap_peak{cap}`, the largest reading of each cap a landed turn left
  (a collection's length, the ext value's bytes, the turn's actions), and
  `b2bua_cap_peak_per_hour{cap}`, an aged cap's reading per started hour of
  the call's grant: the measurement of §9.

A defect-cap trip is an alert; a peer-cap trip is a counter.

### 8. Configuration

Each cap is a `B2BUA_CAP_*` variable with its role, default and relations in the
settings' documentation, on by default. Startup refuses:

- a cap at zero;
- `B2BUA_CAP_ATTEMPTS` below `B2BUA_CAP_LEGS × (MAX_LIMITER_FAILOVER + 1)`, since
  every leg may follow refused admissions;
- `B2BUA_CAP_SERVICE_HTTP_TIMEOUT_MS` above the service answer deadline less its
  margin;
- `B2BUA_CAP_ACTIONS_PER_TURN` at or below `B2BUA_CAP_LEGS` (its base) plus the
  teardown's two further actions: a call at its leg cap before any grant could
  not be torn down. A teardown takes one action per unresolved leg, far fewer
  than the legs a granted call may have dialled;
- `B2BUA_CAP_RECORD_BYTES` above half the replication frame's cap: the frame
  that carries a record at the cap, its body and its index keys, also carries
  its envelope, and a record stored past the cap still fits.

The upstream defaults are constants stated with their derivation from the
scenario catalogue's heaviest shapes; a deployment sets its own from measurement
(§9).

### 9. Defaults are a measured maximum times a factor set by what the cap costs

Each default is the largest value measured over the replay corpus and a soak
(the maximum over valid calls, never the average) times a factor that follows
what reaching the cap costs the node:

| Caps | Factor | Why |
|---|---|---|
| the fuel | 500 and more | an action costs CPU and the turn's transient effects, and the CPU has orders of magnitude of room; above the teardown of a call at its base leg cap |
| attempts | 1 000 | an attempt record holds tens of bytes |
| legs | 100 | a route count, and the record's heaviest entry: kilobytes each |
| timers, requests, dialogs, CDR events, header updates, ext bytes | 20 | memory a call holds: past twenty times, a few runaway calls weigh on the node |

A cap on what grows with a call's age (legs, attempts, CDR events) is a base
plus a rate per hour of the call's granted maximum duration, read from the call,
each its factor times the largest measured, since captures truncate long calls.
The measurement also states the memory one call holds with every cap reached at
once; past what the sizing formula counts, admission (ADR-0037) refuses new
calls before the node grows further. The ACKs a call keeps for repeated 2xx are
bounded by count, not measured: two per dialog that sent a re-INVITE, one per
other dialog, and 16 more per call (§10).

### 10. A peer's repeat draws a bounded answer

The count and the last re-ACK are on the record of the INVITE whose final the
copy repeats, exempt from the comparison (ADR-0055 §7): a meeting keeps the
higher count and the later re-ACK, a re-anchor moves the last re-ACK's instant,
and a takeover copy may count again.

A dialog's next INVITE replaces its INVITE record. The ACK the previous
INVITE's 2xx drew rides the new record as its newest earlier ACK, ahead of the
earlier ACKs the previous record kept, each with its 2xx's count and last
re-ACK, at most `EARLIER_ACKS_PER_DIALOG` (4): the dialog re-ACKs the 2xx of
any of its last five INVITEs. A copy of one of those 2xx arriving once a later
INVITE left echoes its own CSeq (RFC 3261 §12.2.1.2) and answers nothing
pending: it is re-ACKed with that 2xx's ACK, on that count and at the pace of
a copy of the last INVITE's 2xx (ADR-0057 §10). A copy of a 2xx older than
the dialog keeps draws nothing and is absorbed, counted under `kind="2xx"`.

An earlier ACK has no time limit. A compliant answerer stops at its own 64·T1
(§13.3.1.4), and that T1 may be larger than this stack's (§17.1.1.1), so a
limit at this stack's 64·T1 would absorb the late copies of such an answerer,
which would end the call at its give-up. The pacing bounds the turns instead:
past the count, a copy draws a re-ACK only T1 or more after the last one.

The caps drop entries; they never trip. When a dialog sends an INVITE, its
chain keeps the four newest; past `EARLIER_ACKS_PER_CALL` (16) older ones
over all the call's dialogs, the entries furthest back in their own dialog
go first, a dialog earlier in record order first among those as far back. A
dialog's newest earlier ACK is never dropped: it is the record of the INVITE
before its last, as the last INVITE's own ACK is. A call so holds at most two
ACK datagrams per dialog that sent a re-INVITE, one per other dialog, and 16
more. An ACK is a few hundred bytes, a few kilobytes with a delayed offer's
answer; with the dialogs capped, that stays inside `B2BUA_CAP_RECORD_BYTES`.

A dialog also keeps the Contact of each target refresh its peer sent that this
stack has not answered yet, four at most (`PENDING_TARGETS_PER_DIALOG`), the
oldest dropped first. A compliant peer has one re-INVITE and one UPDATE
pending at a time (RFC 3261 §14.2, RFC 3311 §5.2), so the cap drops only an
entry whose final this stack never sent; a copy of a refresh replaces its own
entry.

A next INVITE closed with no 2xx taken (a rejection) gives the dialog back the
record of the INVITE before it, rebuilt from its newest earlier ACK with its
count, keeping the older ones. A takeover seed sends the newest earlier ACK
ahead of a re-sent INVITE (§14.1); the older ones are record state the rules
read. The earlier ACKs and their branches are compared state. A meeting of two copies keeps, per CSeq, the higher count and the later
re-ACK of one 2xx wherever each copy holds it: on that INVITE's own record or
among the earlier ACKs of a later one.

The re-ACK re-passes the retained ACK datagram raw (RFC 3261 §13.2.2.4: one
ACK per 2xx): same Via branch, so the answerer's INVITE server transaction
quiesces, where a fresh branch would mint a new transaction; same body, so a
delayed offer's answer rides every repeat. It answers only a copy nothing else
claims: a first final of a re-INVITE is its relay's or its machine's, and a
copy arriving before this side's ACK left draws nothing, the answerer's own
ladder covering the ACK in flight. A leg its BYE terminated still owes it
(RFC 5407 §2 and App. D). It is the b-leg twin of the a-leg
`unacked-2xx-retransmit`, which repeats this stack's own 2xx.

## Considered and deferred

- **A pool for the core fold, a leaked thread at `SCHED_IDLE`.** The pure core
  fold runs on dedicated threads and the body awaits its result; the watchdog
  resolves the body's wait with "stuck", the body takes §4's path, and a late
  result lands in a dropped receiver. A stuck thread is left at `SCHED_IDLE` and
  replaced; the process ends past a leak budget. One stuck call then costs one
  call, not a node. Cost: one handoff between threads per turn, about 3–8 µs of
  CPU (1–3 % of an 8-core node at 20–30k turns/s, estimated), about 12 call sites
  given owned inputs, a call stuck twice dropped by the shell alone; `SCHED_IDLE`
  protects only a process without a CPU quota; the parser and the shell's
  synchronous code stay outside it. It is independent of the rest of this ADR and
  is built when §6 records a stuck poll.

## Considered and rejected

- **Discharging a tripped call with nothing on the wire.** The B2BUA relays no
  media: parties left connected keep talking, unbilled and outside the limiter,
  and a peer able to reach a cap would get a free call.
- **Refusing a service's `Keepalive` arm**: services arm it on answer; the clamp
  bounds its rate without taking dead-peer detection away from their calls.
- **Cancelling a turn by timeout**: tokio cancels at an await, and the turn's
  shell awaits the store and replication; a cancel there leaves effects half
  applied. A synchronous spin never reaches an await at all.
- **A wall-time trip**: box load, cgroup throttling and a debugger all read as
  slow; a trip must be deterministic, and the same on a takeover copy.
- **Killing or recovering a stuck thread**: `pthread_cancel` through Rust frames,
  and unwinding or `longjmp` out of a signal handler, are undefined behaviour.
- **A cooperative cancel flag in the bounded helpers**: the helpers already bound
  their loops; the flag would only shorten a finite computation.
- **A process or a WebAssembly sandbox per turn**: a copy of the record across a
  boundary every turn.
- **A memo of the bytes of a request that stuck a poll**: §5 and the fuzz
  campaign keep such a request from existing; the exit's discharge keeps the
  record from carrying it.
- **Replicated per-call counters**: they need merge rules and diverge on quiet
  turns; collection lengths need neither.
- **A Q.850 cause, or the cap's name, on the trip's final**: the wire learns
  nothing of the caps.
- **A count-only mode**: a cap that only counts protects nothing.
