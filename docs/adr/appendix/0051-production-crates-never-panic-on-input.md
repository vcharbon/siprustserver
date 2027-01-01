# Appendix: Production crates never panic on input; pure crates do no effects

The decision part is [ADR-0051](../0051-production-crates-never-panic-on-input.md).

## Context

A SIP server takes bytes from any peer. A panic on them costs more than the packet:

- Datagrams are parsed inside loops every call shares (the transaction owner, the proxy's
  receive shards). A loop that ends makes the process exit, and a UDP peer retransmits the same
  datagram, so one bad packet becomes a crash loop of every node behind the proxy.
- A panic in a call's handler task is contained to that call, but only because panics unwind
  and the task boundary catches them.
- Stack overflow (recursion driven by input) and allocation failure abort the process; no panic
  boundary sees them.

Clippy sees only the crate's own syntax: indexing and `unwrap` are visible, a panic inside a
library call (`split_at`, `Vec::remove`, `DelayQueue::insert`, `Instant + Duration`) is not.

## 1. Two tiers, declared per crate

A std `HashMap` / `HashSet` serves lookups only: its random seed defends a peer-keyed map, and
its iteration order is that seed, so a pure crate never iterates one. The rule holds by type: a
pure crate names no std `HashMap` / `HashSet` (a pure-tier `disallowed-types` entry) and looks
up through `lookup-map`'s `LookupMap` / `LookupSet`, which keep the seed and offer no iteration,
no ordered `Debug` and no `Serialize`; the iterating methods stay listed as well. Where order
reaches output it uses a `BTreeMap` / `BTreeSet` or an `IndexMap` / `IndexSet` (insertion
order).

No crate of either tier reads the system clock (`Instant::now`, `SystemTime::now`, their
`elapsed`, the clock crate's `Clock::system`, `Clock::checked_system` and
`raw_system_wall_ms`) or sleeps a thread (`std::thread::sleep`), each a `system clock` entry of
the root `clippy.toml`: a paused runtime moves tokio's clock and a clock handed down, never the
system's, so a read there leaks real time into a paused-clock run. The one read a process needs
(its start, handed down as a parameter) stands under its `#[expect]`; `just panic-sites-report`
lists each with its reason. An untiered crate that runs in process on a paused clock declares
`[package.metadata.purity] clock = "paused"` and is held to the same, with no allowlist.

A feature is test support only where `purity.toml` lists it. `media` is production code an
embedder opts into: the closure check lets it through, and `just media-off` holds the crates it
gates without it (docs/glossary/media-relay.md).

## 2. The panic set

The parser's reading-role entries (ADR-0053 §6) in the `disallowed-methods` list are counted
beside the panic set: a parser built with no reading role is a site in every member, tiered or
not, and the deployment's ingress parser one outside its composition root.

Offset arithmetic outside the `arithmetic_side_effects` modules moves into cursor methods and
checked access instead of being checked operation by operation: the input is bounded by the
datagram, release does not check overflow, and a wrapped offset meets a checked access and
becomes a parse error. Rewriting every `i + 1` to checked or saturating form would add error
branches no input reaches and invite silent defaults.

In the other pure crates `arithmetic_side_effects` is at `deny` at each lib and bin root, test
code exempt, beside the panic set; a crate the ratchet still counts carries it in a
`cfg_attr(not(test), deny(…))` of its own. A site is written by what its value means:

- a counter saturates, or returns the function's error through `checked_` where sticking at
  the top is not safe; a generation matched on equality wraps, so two consecutive instances
  differ;
- a deadline, `Duration` or configured-seconds sum saturates in place: a `Duration` operator
  panics in release too. An `Instant` deadline goes through the clock crate's `deadline`
  helpers, which hold it at their ceiling;
- a size or an index bounded by memory saturates where that reads as clearly as the operator;
- an operation bounded by construction (a constant divisor, the guard just before it) keeps
  the operator under `#[expect(clippy::arithmetic_side_effects, reason = "…")]`, the reason
  stating the bound, on the smallest item that holds it.

`Iterator::sum` and `product` are outside the lint.

## 3. Mechanics

The ratchet pass runs clippy with the set force-warned on the lib and bin targets of the
workspace (resolved as the test build resolves them), counts the sites of every tiered crate and
holds per-file counts in `panic-sites.allow`, so no workspace `-D warnings` gate sees the set
early and no source attribute hides a site from it. An entry goes down, or up only by sites git
sees moved into its file from a counted site elsewhere and by sites a rule the base did not count
reveals (a lint or list entry the change adds); the total rises by the revealed sites alone.

At zero the crate's `#![cfg_attr(not(test), deny(…))]` exempts all test code, and the pass counts
`iter_over_hash_type` in pure crates only. The disallowed lists stay with the pass for every
tiered crate, since one list holds both tiers' entries, and a crate whose remaining sites are all
of the lists keeps its attribute. No attribute states the loop and recursion sites of ADR-0057 §5.

## 5. Panic strategy and backstops

A datagram is parsed once, by the parser only: a receive-path hook's parse travels with the
queued packet and the loop takes it.

What a panic outside a call's own task costs, each counted once:

- an event's intake (`router/intake.rs`, `router/lost_event.rs`): a new initial INVITE is
  answered the bare 503, one whose loss cannot be judged included; any other request, a
  provisional and an INVITE's 2xx are datagrams lost, sent again by their peer. A notice the
  router raises to shed, drop or meet a copy, and the report of a CANCEL, go to their turn all
  the same, the CANCEL's behind the turn of the INVITE it names. Any other event nobody sends
  again ends, through the reaper, the call whose turn would have taken it: its incarnation, its
  timer's generation;
- the park or the arming of one call (`router/reclaim/panicked_restore.rs`): its own queue takes
  the step again once. A second panic of the arming is a turn's. A second panic of the park, or
  a first one that ended the call or met it ending, ends it off the wire from its body
  (`router/cut_short/stored.rs`), whatever step of that panics: its CDR, its limiter key and
  relay session, its record. The caller of an undecided one is refused the bare 503 first. The
  second park announces the call only while its record is the one it was parked from;
- the reap of one expired replica (`router/reclaim/reap/panicked.rs`): what it owes is released
  there and its CDR written. A decode or a judgement of the primary that panics is made once
  more. The CDR is counted lost when the body does not decode, both tries of either panic or
  that write does;
- one record off a peer's replication stream (`repl/puller/record.rs`): the stream goes on past it.
  On the Backup flow a `Put` leaves the call with no backup for life, as a replica refused at a
  ceiling does: the copy held is dropped and the primary told, so no copy the primary wrote past is
  taken over. An earlier call's copy on the ref goes too, displaced as by a write that applies: the
  delete that call had is in this write, one entry a ref. A `Delete` drops the copy, but one that
  states no answer over a copy a takeover copy wrote, whose primary published none, leaves it to a
  takeover or its TTL, as the guard of ADR-0031 D3 may owe. A live takeover copy hears nothing of
  the record and plays on until it is quiesced. On the Reclaim flow a `Put` is stored unread, and
  the call's own turn reads it behind the boundaries above; over a copy it does not follow, that
  copy stays. A `Delete` there leaves the call, which its parties end. The drop of a copy the last
  pass of a bootstrap did not carry (`repl/puller/carried.rs`) has the same boundary: the copy stays
  and the sweep goes on. No run of these ends the puller: each is told and counted, and a puller
  made again would read a scan's from the first key;
- one entry a replication server sends (`repl/server/panicked.rs`): the stream goes on past it. On
  the Backup flow its call is left without a backup, told by a delete that names no call, so an
  earlier call's copy goes too, unless the guard of ADR-0031 D3 keeps it; on the Reclaim flow with
  the replica alone. A scan that panics is read again past the entry it was at;
- one call's timer (`timers/driver.rs`): that timer is lost, and its call ends at its other timers
  or as stale at the reaper. A timer leaves the driver's tables ahead of its queue entry and enters
  them behind it, so no turn cut short leaves a key that names another call's slot;
- one turn of the transaction layer (`sip-txn` `layer/turn.rs`, `layer/cut_turn.rs`). A transaction
  enters its map whole and leaves it by steps each taken whatever the others do
  (`layer/leaving.rs`), so its timers, its place on its call's books, its Call-ID's count and the
  identity held for it never outlive it. What else a turn cut short leaves half done is settled
  behind it. A server transaction it opened, its request handed to nobody, is forsaken: a new INVITE
  draws the bare 503, its copies the same one; a request on a connection the refusal owed there;
  over UDP any other is sent again. A final set with no hold takes its hold. A client transaction
  that nothing would end, one whose final nobody was told, and a request whose send panicked are
  told as a `Timeout`. One still waiting lost a message, which its peer or its own timer sends
  again. An INVITE whose CANCEL was reported takes the 200 and the 487 still owed. The backlog's
  retry is armed again, and the sends a turn owes at its end are taken one by one. A worker counts
  such a turn on `b2bua_txn_turn_panics_total`, a proxy one of its probe's and of its dead
  notifier's on `sip_proxy_txn_turn_panics_total`.

The router's loop, the timer driver, the transaction layer's and a proxy's recv shard end once
messages of 32 calls panicked in a row (`shared_loop::PanicRun`). A message served of a call outside
the run ends the run, and so does 64·T1 with no panic; an out-of-dialog OPTIONS and the node's own
events do not. In the router a call counts by its `callRef`, or its Call-ID where no call resolves,
so none ends the loop the others share.

A message the proxy panics on (`sip-proxy` `core/handling.rs`) is lost alone, and its sender told
where nothing had been given to a socket for it, nor for an earlier copy: a copy of a request that
was forwarded or rejected draws nothing, so an INVITE its worker has is refused by no copy and its
CANCEL goes to that worker. The hop of a request and its reject are remembered as they leave, which
is what tells such a copy. An initial INVITE draws the bare 503, and its copies the same one: its
previous hop reroutes it. Any other request that came on a connection draws what one nobody takes
draws there (ADR-0090 §4), and one on its way to nobody the refusal it was owed. Any other datagram
is dropped: its sender's next copy is handled anew. What the cut handling had written stays: a
refusal noted (its next copy draws it), a token spent. The process ends with a shard that ends. In
the proxy a call counts at most twice whatever its legs: by the Call-ID of the INVITE that opens it,
and as its worker states it (`core/whose_call.rs`), on its own Via (`cr`), which the answers of a
peer repeat, and in its Contact (`callRef`), which the requests of a peer are for. All OPTIONS count
as one. So neither a call nor a peer's supervision ends the loop the others share. A name lookup
that panics costs the packets waiting on it, and the send of one of them that packet: the name is
looked up again.

Residuals:

- a CANCEL the consumer hands back whose turn panics behind its report leaves its INVITE without the
  487: the caller ends it 64·T1 later (RFC 3261 §9.1). A server transaction whose final panicked
  before it was set, one a re-offer opened and one whose held answers panicked as they left, leave
  at their backstop;
- a `CallQuiesced` that panics on its way out is lost: its takeover copy ends by its own timers;
- a command of the transaction layer that panics reads as a closed layer to its caller, but for a
  request it sends;
- a lost in-dialog INVITE whose 100 already left (the loop ran 200 ms late) is not sent again:
  its originator waits for its own bound;
- the parties of a decided call ended because it cannot be parked hear nothing from this node: a
  copy its backup serves answers them until it is quiesced;
- a proxy on which every new INVITE panics does not restart by itself while it still serves
  another call: a message of a call outside the run ends the run, the ACK of a 503 it gave does
  not. Its new callers are refused at once, for their previous hop to reroute.
  `sip_proxy_handling_panics_total` and
  `sip_proxy_rejects_total{reason="handling_panicked"}` climb, and the alert `SiprustPanic` fires
  for as long as they do;
- 32 calls of one peer, all panicking less than 64·T1 apart on a shard that serves no other call
  meanwhile, end the process, and so the calls of its other shards;
- a request on a connection whose handling panics behind something given to a socket for it is
  not answered: a forward may have left, and a 503 would contradict its answer;
- a stored record whose read panics too stays until its TTL runs out, its CDR counted lost and
  its limiter key left to its lease.

A runner's boot returns its refusal to the binary's root, which logs it once through the running
log writer and exits with a failure code.

The CDR drainer is supervised, its queue, close deadline and closed signal in state each run
takes over (`cdr/buffered/drainer.rs`), counted as `task="cdr_drainer"`:

- a panic of the sink's write is caught: the record counts dropped once, through the sink so
  its observer is told (`CdrWriter::dropped`; a sink's count is the last thing its write does,
  so a write that panics counted nothing), one error line per minute carries the count, and
  the sink drops its partial state (`CdrWriter::after_panic`; the RabbitMQ sink retires a
  session the panic unwound through, its earlier publishes still resolving, and keeps one the
  panic never touched);
- any other panic of a run starts a new one after the restart delay, at once when a close
  begins meanwhile, the sink told first; records keep queuing, bounded;
- in a close, one run that panics is made again at once and writes until the deadline; a
  second is not: the rest of the queue counts dropped and the close ends by its deadline;
- the RabbitMQ sink's confirm tracker is not restarted: its panic ends its session at once and
  counts its pending records dropped. An observer's panic is caught where it is told, and its
  record counts all the same.

The worker's vital list holds the drainer's supervisor, which ends only when the drainer's work
does.

## 7. Locks in the shell

The tables derived from the call map are written by one module (`b2bua` `store/inner.rs`), in
three writes: a call enters, is replaced, or leaves. A write states the call it is on, the keys
it leaves and the calls whose keys it takes before it touches a table, and ends the statement
behind the last. A statement still open when the next write or the reaper's pass takes the lock is
what a panic cut: the pass repairs that call and reads no other call's entries. Nothing of a call
that is gone stays, a resident one has its stamp, its keys and its place in its backup's list, a
key the write took goes back to its call, and a key a live call owns never moves. Each cut is
repaired under a lock of its own, once, the last cut first.

Residuals. These scans hold a lock for a time that grows with the calls held, and no single call
starts one (times at 100,000 calls):

- a drain's poll, every 100 ms: whose backup holds the calls (22 ms), and whether one is still
  undecided (4 ms);
- the reaper's pass, for the calls gone stale: 0.2 ms, 10 ms if all are;
- the sample of the store's gauges, which takes a handle on each call;
- the listings of the calls as a drain or the node ends, once each;
- a backup's bootstrap, for the calls it backs, under the lock of the replicas' metadata: 19 ms;
- the transaction layer's sweep of what it remembers, every 10 s, on its loop: 13 ms.

## 8. Property lane and fuzzing

The no-panic property lane's entry points: message parse, typed header reads, SDP, multipart, the
transaction layer's packet handling, the proxy's per-datagram path, replication frames and call
snapshots, decision and limiter DTOs, timer arming from a snapshot, and the B2BUA's turn over
generated event sequences.
