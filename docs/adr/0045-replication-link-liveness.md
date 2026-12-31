# Replication link liveness

**Status:** accepted. Amended by ADR-0055 §3 (the hold of the ACK and the first
provisional reads the applied position). The `Noop` is a 500 ms heartbeat and the idle bound
2 s, so the stream confirms a dead verdict on a silent peer within 2 s (ADR-0047 D1).

Owner modules, the full settings table and the test pins are in the
[appendix](appendix/0045-replication-link-liveness.md).

## Context

Workers replicate over raw TCP, each pulling its peers (ADR-0011, ADR-0014). An unbounded
link waits on the kernel's SYN retries, on a peer that vanished without a reset, on a peer
that stopped reading, or on a name lookup. A malformed peer list, no kube client at boot or a
listener that failed to bind leaves a worker without HA while it reports healthy, and one
failed accept can end the replication server. [Detail](appendix/0045-replication-link-liveness.md#context).

## Decision

1. **Connect bound and backoff ceiling.** A puller gives up a connect attempt,
   lookup and connect together, after `connect_timeout_ms` (2 s) in every
   phase, bootstrap or not, and backs off
   from 100 ms doubling to `backoff_max_ms` (2 s). One attempt costs at most
   one connect bound, so the low ceiling is cheap, and it bounds how long a
   healed link waits for its next reconnect.
2. **Idle bound.** The server sends a `Noop` at least every `noop_interval`
   (500 ms, the heartbeat) on a caught-up stream, every stream alike. A
   puller that receives nothing for `idle_timeout_ms` (2 s) leaves the stream
   and pulls again from its
   retained watermark through the ordinary backoff. A stream that stayed
   connected for the idle bound resets the backoff to its floor; a shorter
   one does not, so a peer that closes every stream at once is redialled with
   a growing backoff.
3. **Blocked send.** Every send is bounded by `send_stall` (15 s), on both
   ends. A server send still blocked then drops the stream, which ends the
   serve task and releases the changelog its guard pinned; a puller send
   (its `PullRequest`, its `Position`s) leaves the stream like the idle bound.
4. **Socket options.** Both ends set TCP keepalive (5 s idle, 2 s interval, 3
   probes) and a 15 s `TCP_USER_TIMEOUT`, so the kernel closes a dead
   connection on an idle and on a busy socket alike. An option the kernel
   refuses is logged; a value it would round or refuse is refused at boot.
5. **Failed accepts.** A failed accept never stops the replication server: it
   logs a warning once per run of failures, pauses 100 ms and accepts again.
   Only a closed listener ends it.
   An accepted connection that sends no opening `PullRequest` within the open
   timeout is closed, and one accepted while the cap on concurrent
   connections is served is closed at once; both are counted
   (`b2bua_repl_inbound_dropped_total{reason}`). A peer reads either close as
   its stream ending unheard, so the open timeout is at least the idle
   timeout and the cap holds every peer's two flows and a reconnect of each.
6. **Bounded lookup.** Each peer name lookup is bounded at 2 s, single-flight
   per name, with the stuck-lookup cap of `ResolvedTarget` (ADR-0043, the
   outbound backend client policy). A lookup past its bound reads as
   unresolvable; a discovered peer then falls back to its pod IP. A lookup
   that finds no address falls back on the address the flow last found; with
   none, the attempt ends unresolved at the connect bound, and an unresolved
   attempt confirms no dead verdict (ADR-0047 D1).
7. **Boot refusals.** With replication on, a malformed peer list, a malformed
   link bound, an idle bound under twice the `Noop` interval, and a listen
   address that cannot be bound refuse the boot naming the variable. The host
   binds the listener before the core spawns (`ReplicationSetup::listener`).
   A puller announcing another protocol version is refused at connect with a
   `StreamRefused` naming the server's, counted
   (`b2bua_repl_streams_refused_total`), and pulls again after its backoff.
8. **Kube client retry.** A kube client that fails to build is built again in
   the background (1 s doubling to 30 s). The worker stays wired; its view is
   empty and unsynced until the informer lists.
9. **Readiness over an unsynced view.** `membership_settled` holds readiness
   while the view is unsynced, for at most the bootstrap hard timer from the
   supervisor's start. Past it the worker goes Ready with the view it has and
   peers join as the informer fills it: the risk an unreachable peer already
   carries under the same timer (a rebooting worker may serve before its
   reclaim pullers exist).
10. **Peer errors are expected.** A DNS or connect error toward a peer is the
   ordinary state after a reboot and is never a configuration error. It never
   gates readiness: peers stay excused by the bootstrap hard timer, and
   replication never gates readiness after the latch.
11. **Running time.** The connect and idle bounds, a confirmation's wait on
   an open stream and how recent a frame is for the peer to be heard count
   the node's running time: the wall time less the gaps a 100 ms heartbeat on
   the pullers' runtime could not beat through (a process or host freeze, a
   starved runtime). A freeze shared with the peer reads as no silence of it.
   A bound ending while the heartbeat has not beaten since a gap waits one
   beat, then reads the wall time.
12. **Thaw fence.** A gap in the node's running past `B2BUA_FREEZE_GAP_MS`
   (the router's, from its last stamp, or the heartbeat's), or a Reclaim
   stream that opens, starts a catch-up per backup peer: the router, the
   commit and the outbox act on no call this node is primary of until a
   Reclaim stream of its backup answers with its first `Noop` a request sent
   after the start, or `B2BUA_THAW_CATCHUP_MS` passes. OPTIONS are answered.
   A turn dispatched or in flight across the gap lands its write only then
   (a turn acts off the node only through its commit and the outbox, so the
   dispatcher holds nothing), and none when the backup wrote the call
   meanwhile: the backup's write is the record. A turn's outbox entry queued
   before that write sends none of the turn's SIP.
   After the answer, each call the backup backs or this node reclaims keeps
   that check until a turn finds no backup write past its live copy. The copies
   also meet at the start of such a turn, under its lock, so an event nobody
   repeats is served. A request whose turn lands nothing leaves its server
   transaction unanswered and relinquished: its next copy is served on the met
   call. A timer whose turn lands nothing stays on the ledger, and the meeting
   arms it again.
   What the router holds of one call costs the others nothing. Its events stay
   in order. A call with 32 held moves: they, then its later ones, go to its
   own queue, whose bounds and refusals are theirs, and its turn waits at the
   commit. That turn has a dispatcher permit, so one call per 8 permits moves
   at a time; past those a full call keeps what no peer sends again (timers,
   transaction outcomes, its own notices, a CANCEL answered) and the rest is
   refused as at a full queue. After the answer, the loop takes 64 held events
   per turn, one per call in turn, reading the fence again for each.
   An unanswered catch-up starts no other on a reconnect until one answers.
   Once caught up, the node writes once, on the call's own queue behind the
   flushes the catch-up brought, each such call with an INVITE to serve its
   backup wrote nothing of, 128 calls looked at per turn of the loop once the
   held work is free: a copy taken over on the verdict stands down on
   it (ADR-0047 D7).

### Settings and their env keys

Read at boot (`LinkSettings::from_lookup`). Unset takes the default. A value that is not a
positive integer refuses the boot. The idle timeout is at least twice the `Noop` interval,
and since a node's pullers read its peers' `Noop`s, a change raises the idle timeout first
and the interval after.

Keys, meanings, bounds and defaults: [appendix](appendix/0045-replication-link-liveness.md#settings-and-their-env-keys).

## Consequences

- A partition longer than the idle bound ends its streams: on heal the pullers
  reconnect at their next backoff step and read the compacted log from their
  watermarks, not the frames the partition held. A backup is behind a healed
  link for at most one backoff ceiling plus one connect bound (4 s by
  default).
- A blocked send is bounded per send call: a batch of the bootstrap scan
  counts as one send.
- Test pins: [appendix](appendix/0045-replication-link-liveness.md#consequences).
