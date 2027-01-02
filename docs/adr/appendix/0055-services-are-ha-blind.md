# Appendix: Services are HA-blind

The full text of [ADR-0055](../0055-services-are-ha-blind.md), section by section under the
same numbers.

**Amends:** ADR-0011 X5 (fencing by identity, §6), ADR-0014 (the replication
write path, the confirm-race trade-off, the INVITE-only seeds, §2–§4), ADR-0016
(the SDK surface, §10), ADR-0020 X3 (the CDR discharge, §5), ADR-0022 (the first
provisional of an INVITE, §3), ADR-0031 D2 and D4 and its per-axis fold (§3,
§7, §8), ADR-0037 items 4 and 6 (a replica left out makes the call non-HA, §3),
ADR-0042 §2 (the business re-check moves into timer scopes, §10), ADR-0045 (the
outbox reads the applied position, §3), ADR-0047 D5 and its residuals (the lost
round becomes the rule of §4, any method; the creation write before the first
provisional, §3).

**Owner:** `crates/call` (the request record, the subscription record, timer
scopes), `crates/b2bua-core` (the method table, the one settle entry, the evidence
rule), `crates/b2bua` (the turn engine, the replication write path, the store
and its envelope, materialise, reclaim, departure, stand-down), `crates/repl-net`
(send on write, explicit replica refusal), `crates/sip-txn` (seeds for every
method, the first provisional handed to the turn engine), `crates/sip-proxy` (the
routing rule, the Via cookie on every method), `crates/b2bua-sdk` (the seam),
`crates/failover-harness` (placement,
steering, turn points, the sweep), `scripts/purity.py` (the blind/aware
boundary).

## Terms

- **Call record**: the replicated `Call`.
- **Request record**: one transaction the call takes part in (§2).
- **Call incarnation**: the RFC 3261 §8.1.3.5 retry identity of a call on one
  `call_ref` (`call/src/incarnation.rs`).
- **Worker identity**: one boot of one worker ordinal (§6).
- **Owner**: the primary or the backup of a call; a call with no backup has one
  owner.

## Context

The call record is the unit of replication (ADR-0008, ADR-0011), so a service's
own state (`ext`, cursors, the timer ledger) replicates without an opt-in, and
`RuleCall` exposes no topology and no takeover mark
(`b2bua-sdk/src/rule_call.rs:21`). The SDK as a whole is not HA-free:
`CallEvent::CallQuiesced` (`b2bua-sdk/src/event.rs:94-97`), the takeover and
reclaim knobs of `B2buaConfig` (`config.rs:110-113, 429`) and
`CallEvent::Sip.matched_client_txn` (`event.rs:17-24`) sit in it. Below the seam,
three facts make every in-dialog method a separate HA problem:

1. **The wire runs ahead of the replica, and the replica can miss a write.** A
   turn replaces the live copy, queues its flush and sends at once
   (`router/interpret.rs:77-171`). The flush goes through a bounded channel whose
   `try_send` drops the write when full (`store/terminate_writer.rs:1-3, 69`); the
   backup polls every 100 ms (`repl/server.rs:65`); a backup at its memory
   ceiling leaves a new call's replica out (ADR-0037 item 4). The transaction
   layer sends the 100 Trying of every INVITE before any turn
   (`sip-txn/src/layer/server.rs:342-364`). ADR-0014 accepts the window as the
   confirm-race; corrections inside it were written per case (`lost_round`,
   `ack-lost-round`).
2. **Only INVITE is a round.** Takeover seeds INVITE transactions only
   (`router/materialise/seeds.rs`, `sip-txn/src/seed.rs:15-40`); the fold, the
   stand-down weighing and the proxy's response failover know INVITE rounds
   only (`sip-proxy/src/core/response.rs:137-161`; the Via cookie covers INVITE,
   CANCEL and ACK, `core/request/via_cookie.rs:51-53`). A request in flight lives
   in `inbound_pending_requests`, `pending_invite_txn`, five 2xx/ACK fields
   (`ack_branch`, `pending_reinvite_2xx`, `awaited_ack_cseq`, `answered_2xx`,
   `emitted_ack`), `owed_answer`, `own_notify`, `RetiredDialog::open_relays`, the
   `provisionals` ladder, and records of its own or none for BYE, keepalive
   OPTIONS and a service's own request. `handle-timeout` sits behind four
   per-method intercepts.
3. **Reconciliation is per axis.** A rounds-only fold keeps the local copy's
   service state while taking the other copy's dialog facts
   (`call/src/helpers/round.rs:76-82`), so service progress made only on the
   other copy is dropped; the lifecycle order the fold reads is partial
   (`call/src/helpers/lifecycle.rs:55-75`).

In the history of HA corrections that touched in-dialog behaviour, about two in
five needed rule or per-method code to learn about takeover, and the same
correction was made again for a second method or phase at least eight times.

## Decision

### 1. The contract

A service or per-method author writes single-node logic. HA lives only in the
aware crates (§11). The blind crates hold no HA type, no HA term and no HA
branch.

What a service may rely on, and all it must know:

- every per-call fact lives in the call record (`ext`, a typed slice, the
  ledger);
- an off-turn request is made for its answer alone: its side effects at the
  backend, and any load balancing or rate limiting done over HTTP, are no
  concern. The backend may receive it more than once, a node serving an
  `Active` call from its record sends every request the call awaits again
  (ADR-0039 decision 5), or, for an ending call whose sender was lost, not
  at all; its answer may come back as "no answer" at the deadline though the
  backend acted (ADR-0039); only the first answer the call awaits reaches
  the service. No
  idempotency key rides the request while no backend reads one;
- a call may end cleanly at any instant (§4);
- it keeps durations or timers in its own state, never absolute times (§9
  re-anchors the platform's instants only).

None of these is an HA statement: a single node already behaves this way
(`http-net/src/backend/retry.rs:38-52` re-sends after a timeout or a reset).

### 2. One request record for every transaction of a call

Every transaction the call takes part in, the dialog-creating INVITEs included,
is one request record: direction (received and owed an answer, or sent and
awaited), origin (relayed from the peer leg, own, held for a later answer, or
queued and not sent yet), method, CSeq, branch, the request image as sent, the
linked request record on the peer leg for a relay, the deadline, the owed ACK of
an INVITE 2xx, and the dialog usage it belongs to (the INVITE session, or a
subscription by `Event`/`id`, RFC 6665 §4.5, RFC 5057). A request record
outlives its dialog's retirement until it settles (a late fork 2xx is ACKed and
BYEd, RFC 3261 §13.2.2.4). Offer/answer is a fact of the session, not of a
request record: an offer may open in one transaction and close in another (a
reliable 18x and its PRACK, RFC 3262 §5; a 2xx and its ACK; an UPDATE, RFC 3311).

A request record settles on its final, its timeout, its leg's end, the call's
release, its deadline or a service's answer. Whatever answers a request the call
holds, or owes a final for, as a leg ends, as the call is released or as its
termination begins goes through one settle entry, for every method: a held
request draws 487 (RFC 3261 §15.1.2), a relay toward an ended leg the method
table's owed final, a relayed INVITE still pending at the termination 487 and a
CANCEL toward its target (§9.1). The entry is called at a listed set of
triggers, each with its caller, kept as one list in the settle module's doc
(`crates/b2bua-core/src/rules/actions/settle.rs`). A Confirmed leg BYEd at
termination is not settled there: its relays wait for their real finals.
Discharge, reclaim and takeover never call the entry (ADR-0022 X5). What a
record owes the wire at a takeover or a reclaim (a retained final, an `Active`
call's awaited request sent again for its answer, an undecided call's answer) is sent from the record as it
stands, not settled.

What differs by method is split three ways, none of which knows HA. The method
table holds the non-INVITE facts: the dialog usage a request belongs to, what a
dialog this side is ending makes of it, and the final a relay toward a leg that
ended owes its originator. Every non-INVITE shares one rule: a final ends the
exchange, and the client side holds through Timer K (§17.1.2). The INVITE has
its own exchange: offer/answer, the reliable-provisional ladder and its
RSeq/RAck mapping (RFC 3262 §3), an owed ACK on 2xx, 491 on glare (RFC 3261
§14), and its CANCEL. The rules hold the policy: what the timeout of this
stack's own request ends is an overridable default a service can outrank, and
how a request reaching an ending dialog is absorbed. Beyond the table:

- UPDATE: offer/answer, 491 on glare (RFC 3311 §5.2);
- PRACK: may carry the answer (RFC 3262 §5);
- REFER: opens an implicit subscription (RFC 3515);
- NOTIFY: carries subscription state; after `terminated` no NOTIFY is sent on
  that subscription (RFC 6665 §4.2.2); NOTIFYs of one subscription leave in
  order;
- BYE: ends the dialog; it is queued behind an owed ACK and behind an own NOTIFY
  in flight (RFC 3261 §15), in the dialog's one queue of requests not yet sent.

A held request record lets a service answer a received non-INVITE request on a
later turn. It carries a deadline under the originator's Timer F, 64·T1, with
a margin, and is answered by the platform when it passes (RFC 4320 §4.1,
RFC 5057 §5.1). An INVITE is never held: one a service asks to hold is answered
500 at once.

Takeover seeds a transaction from every request record, any method, client or
server, through one path. A seeded client transaction retransmits the request
record's image under its branch (§17.1.2.2). The record may be ahead of the
wire (§3), so a seed delivers what it holds as sent: a re-sent INVITE goes
behind the ACK of the dialog's 2xx before it, which its record carries
(§14.1), the caller's INVITE answered non-2xx is seeded Completed on the
final its record keeps, sent on Timer G from the seed until her ACK
(§17.2.1), and on a takeover her unanswered INVITE re-sends once at the seed
the latest provisional its record keeps, which a copy of her INVITE draws
again (§13.3.1.1); a reliable one is left to its own ladder (RFC 3262 §3). A
reclaim re-sends none: its record may be behind what the takeover copy sent
her (§8). On a takeover each confirmed dialog's ACK of the 2xx its last
INVITE took leaves ahead of every seed: the answerer may await it still, its
2xx copies lost with the dead node until the proxy reads it dead, and a later
request would reach it first (§13.2.2.4). It leaves only within 64·T1 of the
turn that composed it, which the record dates, and never on the takeover a
copy of that 2xx draws: the rules re-ACK that copy. The ACK of a 2xx may be
sent again by a worker that takes the call over, within 64·T1 of the turn
that composed it; the callee absorbs it (RFC 3261 §13.3.1.4). Two residuals
stay, both bounded by the answerer's 2xx ladder and its end at 64·T1: a
reclaim sends none, so a request that reaches it before any 2xx copy is
relayed ahead of the ACK; and an ACK and a BYE composed in one turn, applied
and unsent at the kill, leave the dialog ending, which owes none: the BYE
leaves first, and the callee's 2xx copies are re-ACKed by the rule. At sync
level off the record may be stale, so the seed ACK may follow a BYE the dead
primary already sent; the answerer absorbs it in the dialog that BYE ended
(R2). The final of a received non-INVITE request is
kept on the record while its server transaction is Completed, Timer J from
the final (§17.2.2), and seeded Completed on it, the final sent once at the
seed: the record may hold it before the wire saw it, and a copy of the
request that reaches the node serving the call draws it again, so the rules
never read the copy as a new request (a second relay, a REFER read as
glare). A re-INVITE answered with a final is kept as long, 64·T1. Its refusal
is seeded while its dialog awaits the ACK (ADR-0064 §5), that dialog ended by
its sender's BYE or not (§15.1.2), sent on Timer G for what is left of Timer H
(§17.2.1): its originator, holding a 100, asks for it no more, so the call is
taken over at the primary's loss as for the caller's own non-2xx. The seed hands that ACK up. Past the ACK only a copy of the
re-INVITE draws the refusal; a copy of an accepted one, its 2xx ACKed, is
absorbed. A copy of a kept request is judged by its branch, before the dialog's
CSeq order (§12.2.2): it is never relayed nor answered 500, whichever owner
settled it and whatever followed it. An accepted re-INVITE whose 2xx awaits its
ACK is judged after that order: its copy is the seeded transaction's, and draws
500 behind a later request. A CANCEL the
record holds as sent for a dialled INVITE rides that INVITE's seed, held
until a provisional: the seed sends the INVITE once, which the callee answers
with its latest provisional, releasing the CANCEL, or with its final, which
ends the transaction with the CANCEL unsent (§9.1, §17.2.1).

### 3. The replication write path

- **Order.** A turn writes the call record into the replication change log
  before any effect of the turn leaves the node. The order lives in the turn
  engine alone.
- **One entry per call, never dropped.** The change log holds one entry per
  call; a newer write moves it, and the terminal write (the delete) is the
  last. The turn writes into the change log directly, through no channel
  that could drop a write. A delete is kept until
  every backup of the call applied it.
- **Sent on write.** Replication stays pull-only: the backup opens the
  connection. The serving side sends a write as soon as it is in the change log;
  there is no poll cadence.
- **Calls without a backup.** A call has no backup, for its whole life, when it
  is admitted while the backlog toward its live backup is above a high-water mark,
  or when its backup refuses the replica at its own memory ceiling (ADR-0037
  item 4), or when a write of it cannot reach the backup (its body does not
  encode, or the transport refuses its frame): its entry toward the backup
  then becomes a delete. The refusal is a frame to the primary, and the
  backup's applied position moves past it. The backup refuses that call
  incarnation's later writes until the call's delete or a TTL that outlives
  the writes in flight (10 s); it keeps a bounded number of refusals, the
  oldest evicted first, and a new call on the same identity is not refused. The backlog is measured per backup peer: the entries
  above that peer's applied position and the age of the oldest. New calls get a
  backup again once the backlog is under a low-water mark. The marks read a
  backup whose open flow completed its bootstrap (it claimed a position), or
  stalled in it past the bootstrap hard deadline
  (`B2BUA_REPL_BOOTSTRAP_HARD_TIMEOUT_MS`, 10 s), slow to answer or not, so the
  entries new calls add toward it stop at the high-water mark. A
  backup no flow carries, or one still bootstrapping, is no slow consumer, and
  the call is admitted with it (user ruling: every call born while its backup
  restarts ends up held by it): its bootstrap carries the call. Its writes go
  to the change log toward that backup, one entry per call (a delete stays
  until applied). The bootstrap is dated from the first flow opened since the
  backup's last claim, re-opens included, so it holds the log for at most that
  deadline, after which the marks apply; with no open flow the log goes one
  dead-peer TTL (`B2BUA_REPL_DEAD_PEER_TTL_MS`, 60 s, ADR-0045) after the
  backup's last claim, writes and flows that never claim not counted, so it
  holds the writes of that TTL at most; a warm pull past it re-bootstraps. On its return the backup's bootstrap
  carries the call from the primary's call metadata. No call is refused for
  the backlog. A gauge counts the live calls with no backup; such a call runs
  as on a non-HA B2BUA.
- **The replication sync level: `off` or `applied`.** Every effect a turn
  sends off the node leaves through the call's one ordered outbox, at either
  level: entries leave in the order the call's turns queued them, a later
  entry never overtaking an earlier one, and no turn waits on the outbox. The
  level decides only when an entry is released. Under `off` the write is
  logged, then the entry leaves at once. Under `applied` (the default) an
  entry leaves once the backup applied the write that records it, or once a
  cap expires, whichever comes first. "Applied" means the backup's applied
  position reached the call's change-log entry, re-read on every wake: a
  later write of the call moves the entry, and the wait follows it, while the
  cap stays counted from the entry's own enqueue, so a later write never makes
  an earlier entry wait longer than the cap. A call with no live, bootstrapped
  backup waits for nothing, and an entry whose backup's flow goes down leaves
  then. No entry waits without a cap: a lost peer would stall every call.
- **What the outbox carries.** Outbound SIP (a request, a response, a
  retained datagram, a media-server leg's SIP included; the node sends no
  RTP), the requests to outside services a turn starts (a routing or service
  consult, a release consult, the limiter admit), the limiter releases, and
  the transaction effects a queued send depends on (relinquishing an answered
  INVITE's server transaction), so they run after the sends ahead of them.
  Timers, the CDR, metrics and re-entries stay in the turn. An answer
  deadline (ADR-0039) is armed at the turn with a 2 s margin, which absorbs
  the cap.
- **The first provisional, the gate and the end of a call.** The caller's
  100 is an outbox entry waiting for the call's creation write; the
  transaction layer sends it itself at the §17.2.1 bound if no entry released
  one. The hop-by-hop ACK of a callee's non-2xx final is an entry
  of the turn that took the final the same way: the transaction layer holds
  it, absorbs a copy of the final meanwhile, and sends it itself at that
  bound if the entry released none. A copy that takes the call over, and a
  node that discharges its ended body, hold the callee's INVITE Completed for
  what is left of Timer D past the final's arrival, so each copy the callee
  repeats for want of the ACK draws one (RFC 3261 §17.1.1.2). The answer the dialog gate gives a request on a live call is an entry
  too: when it took the request in order (the dialog's CSeq advanced), the
  turn writes that change to the change log and the answer waits for it; a
  change to the message ring alone is not written, nor is either on a call
  going away, whose dialogs act on nothing more: there no message that changes
  no compared field is a write (ADR-0057 §4), and its answer waits for none. The turn that ends a call
  enqueues the CDR, then logs the delete, and its entries wait for the
  delete like any other: a kill then adds a second CDR, never loses one
  (§5). A turn that ends the call with the non-2xx final that answers the
  caller's INVITE, its own or one an earlier entry still holds, writes the
  ended call instead, its entries wait for that
  write, and it logs the delete once they left, so the backup keeps the
  final until it left. A node that meets that ended body with no live copy
  of the call (the backup at a departure or a confirmed dead verdict, the
  restarted primary at its reclaim, the primary at a backup's reverse flush)
  cannot tell whether the final left: it sends it again on a Completed
  transaction, within Timer H of the call's end, which repeats it until her
  ACK (RFC 3261 §17.2.1). A primary that takes back its own ended call sends
  again the rest of what it composed too: its finals to non-INVITE requests,
  its own open requests, the BYE above all, and the CANCEL of its INVITE: at
  once, no INVITE ahead of it, where the record holds a provisional (§9.1),
  else held for one (ADR-0058 X1). While its
  outbox drains, the call stays resident and takes no turn, and neither the
  reaper nor the departure sweep acts on it; it is released once the outbox is
  empty. A takeover copy's terminal turn waits
  for its reverse-flushed write the same way. A stand-down, a self-release
  and a discharge by the backup send what the outbox still holds at once:
  the copy's write records those sends. A drain and a shutdown exit only once
  every outbox is empty, at most the cap after the last entry.
- **Releases are reported.** The turn probe's `Left` mark of a turn whose
  entry left at the cap says so; one released because its backup's flow went
  down says that instead. Under `applied` a counter counts every release by
  its reason (`b2bua_repl_outbox_released_total{reason}`: applied, capped,
  backup lost, no live backup, call released), so a stalled backup shows as
  releases with no live backup rather than a quiet cap count; a gauge counts
  the queued entries, and another the flows the node serves by state (live,
  stale, down: `b2bua_repl_serving_flows`). A histogram per backup times the
  wait of each entry queued before its write was applied and sent after the
  report or the cap, from its enqueue, in the running time the cap counts,
  never past the cap (`b2bua_repl_round_trip_seconds{peer}`), so a backup
  slowing toward the cap shows before the cap counter moves. No wait is bounded on a stale
  flow: a backup with no position report for the claim TTL is waited on for
  nothing. `no_live_backup` also counts the calls left unbacked by design
  (§3), so an alert on a stalled backup reads the `stale` gauge. No per-call state outlives the call (ADR-0037), and the
  outbox needs no admission term: it is bounded by the message rate times the
  cap. The services stay blind: the outbox lives in the aware crates.
- **A write is abandoned only with its backup.** It stays in the change log
  until the backup applies it, or until the replication link to that backup is
  down (ADR-0045 link liveness) and the call loses its backup.
- **Settings.** The level defaults to `applied` and the cap to half the
  §17.2.1 bound (100 ms); the transaction layer's own 100 leaves at the bound
  itself (200 ms). The backlog marks default to 10 000 entries or 5 s (high)
  and 1 000 entries and 1 s (low). `B2BUA_REPL_SYNC` (`off` | `applied`),
  `B2BUA_REPL_SYNC_CAP_MS` and `B2BUA_REPL_BACKLOG_{HIGH,LOW}_{ENTRIES,AGE_MS}`
  set them; a boot refuses another level, a cap not above zero and below T1
  and the §17.2.1 bound, at either level, or a low mark not under its high
  one. The held ACK of a callee's non-2xx final leaves at the latest at
  `B2BUA_REPL_ACK_BOUND_MS` (200 ms) past the final: above the cap, so the
  turn's release beats it while the backup keeps up, and below T1, so it
  leaves before the callee repeats its final; a boot refuses a bound off that
  range, naming it and the cap. The 200 to a CANCEL and the 487 to the INVITE
  it cancels are held likewise: the layer answers the CANCEL's transaction at
  once and hands the call its `Cancelled` event, and the turn that takes it
  releases both after its write, or the layer sends them
  `B2BUA_REPL_CANCEL_BOUND_MS` (200 ms) past the CANCEL, off the same range:
  below T1, so they leave before the caller repeats her CANCEL. A CANCEL of a
  setup whose turn awaits its routing decision, which the `Cancelled` turn
  queues behind, is written by that turn at once, as a turn of its own: the
  call as born, marked cancelled, its two answers released after that write.
  A node that takes over the marked call ends it with nothing on the wire;
  the decision that returns is recorded, never applied, and the `Cancelled`
  turn ends the call with the CDR it builds from it; under `off` the answers
  leave as that write is logged. A copy of the CANCEL or the INVITE while the
  answers are held draws nothing; a node killed holding them
  leaves the caller's repeated CANCEL to the backup, which answers it on the
  transaction its takeover seeds and CANCELs the callee.
- **A node with no replication holds both too**, for a fixed 200 ms at most,
  behind the call's own turns and the handler permit its turn waits for: with
  neither to wait for they leave as they come. What an earlier turn sends on
  an early dialog (a PRACK the call owes, a request it relays) then leaves
  ahead of the ACK or the 487 that ends that dialog, unless that turn lasts
  past the bound.

A graceful drain is transparent: it exits once the backup has caught up and
every outbox is empty. A call a peer is not shown to hold keeps the drain
waiting for its calls or its grace, as a non-HA B2BUA does. At the grace the
drain ends each call no peer holds (user ruling): one with no backup, or whose
backup is not shown to hold it. The change log shows a backup holding a call
when the backup, under the identity membership binds to its ordinal, reported
applying a position at or past the first counter the call's entry was sent
at, by the tail or a bootstrap scan, a mark a later write keeps only once
the backup applied it; or, for a stored call with no entry in the log
opened since (a call a restarted primary reclaimed, or written before the log
went at the dead-peer TTL), at or past the counter that log opened at. A new
identity bound to the ordinal starts from what it reported itself, and a cold
pull from the bound identity (a process restarted under the same identity)
starts from nothing. A backup away since before the call was sent, or
restarted since without reporting again, is not shown to hold it. The flow's liveness plays no part. The cells
of `failover-harness` pin these cases; nothing more is claimed. Three
residuals are accepted (user ruling):
- a backup that applied a write whose position report was lost with a flow
  break, or arrived after a later write moved the entry, reads as not holding
  the call until it reports again;
- a backup cut off under the same identity past the dead-peer TTL reads as
  not holding the calls written before its log went, until it re-bootstraps;
- a backup process dead under the same identity and not reconnected when the
  primary's grace expires reads as holding what it applied before.

Each such call is ended: an established one where it stands, its CDR written
and its holds released, with nothing sent, so a call whose media still flows
is never cut by the node; a
call still in setup is aborted as a release-all aborts it (ADR-0050 §10):
`503` to its caller (ADR-0022), a CANCEL to a ringing callee. A withdrawn
worker never sees the answer to that CANCEL (the proxy hands it to the call's
other owner), so an ending still resident halfway through the drain's flush
bound is discharged off the wire. A call its backup is shown to hold,
current or stale, is left to that copy (user ruling): the draining node sends
nothing for it, writes no CDR and logs no delete, and the parties notice
nothing until an in-dialog request reaches the backup, which serves it once
the primary is gone (§4 settles a stale copy). The drain's exit stays the
grace's and its residual counts the live calls the grace found. The ended
calls' limiter releases get a flush bound of their own once the endings left,
so such a drain returns by its grace plus twice its flush bound. A party's
later request for an ended call reaches a worker that holds no copy, which
answers `481`, or, when neither owner the cookie names is alive, is dropped
by the proxy (§8). A returned primary that has not yet read ready leaves such
a request unanswered instead, a CANCEL included, its server transaction
relinquished, and an INVITE's final too, so the sender's next copy finds the
call its reclaim brings (`liveness_on_the_probe.rs`, the in-place restart cell;
`final_answered_in_the_bootstrap_gap.rs`). A
kill is not transparent: under `applied` the backup holds every write whose
effects left before the cap, and an ACK the kill takes after the backup applied
its write is re-sent by the copy to the callee's 2xx repeat (RFC 3261
§13.2.2.4); what left at the cap, and under `off` a final or a relay that left
inside the replication window, is evidence §4 ends the call on. Full
transparency is not the goal; the window is the transport delay.

### 4. Evidence the call record cannot explain: one rule, any method

One rule, in `b2bua-core`, fires on any node. On a call no failure touched the
record is never behind the wire: triggers 3 and 6 and the early BYE of trigger 4
do not fire, and only a broken or forged peer can trigger the others, ending the
call. A node restarted behind what it sent reads as no other owner having served
the call, and an honest peer's final can trigger 1 there
(`reinvite_round_not_yet_replicated.rs`). It is a stage of its own, read before
every rule of the chain (user ruling): no service rule sees or pre-empts a
message only a lost write explains, and whether another owner served the call
reaches that stage, and the dialog gate in front of it for trigger 3, never a
rule's context. Its triggers are closed:

1. a final in a dialog whose CSeq is strictly above the dialog's local sequence,
   any method;
2. a final at or below the local sequence, under a branch of ours that no
   request record holds, at the CSeq of a request the record holds open under
   another branch (the copy re-used a sequence number the dead owner had sent,
   and this final answers the dead owner's request);
3. an ACK naming a dialog by its To-tag and an INVITE on a leg for which the
   call record holds no final sent, only on a call a takeover copy served (this
   node is the copy, or the record holds a write a copy made). On any other call
   it proves nothing: the final it answers may be a stateless refusal of a
   re-INVITE that never reached the call, which leaves the session unchanged
   (RFC 3261 §14.1, ADR-0054 §3), or the copy that answered is live and its
   write is on its way: once it arrives a copy of the 2xx draws her ACK again.
   If it never does, at 64·T1 the copy BYEs both parties, or sheds the call to
   the callee's own BYE (§13.3.1.4), whichever falls first, and the primary ends
   the call on that BYE or at its next keepalive, one CDR written
   (`reinvite_2xx_acked_while_the_copy_stalls.rs`). The dialog gate drops the
   ACK, the dialog untouched, and counts it
   (`b2bua_unexplained_acks_total`). On a served call the two cannot
   be told apart, so a re-INVITE the proxy refused, then its ACK, ends the call
   with a clean BYE (user ruling; `reinvite_refused_by_proxy.rs`). The ACK of a
   final the proxy remembers (a 503 or a 513, for 64·T1) ends at that proxy and
   reaches no worker; the residual stands for the finals it does not remember
   (483, 482, 420, 416, 400) and for an ACK that reaches another proxy instance
   or arrives after the memo forgot the refusal. A primary
   returned behind what its previous run sent, no copy having written the call,
   reads as a call no other owner served: a lost round's ACK is dropped there,
   and the callee's repeat of the 2xx that ACK never reached is the evidence,
   trigger 1 (`reinvite_round_not_yet_replicated.rs`);
4. a BYE from the callee on a dialog the call record holds as early (RFC 3261
   §15 forbids it before a 2xx); on a call one node served it is a broken
   callee, whose caller holds no 2xx, and the default `relay-bye` ends the call
   on it;
5. a 2xx whose via-extension (§12) names a leg the call record lacks;
6. a re-INVITE from the caller naming her dialog by its To-tag, on a call a
   takeover copy served, while the call record holds her INVITE unanswered: a
   re-INVITE needs a confirmed dialog, so it proves the 2xx she holds (user
   ruling). The node relinquishes her INVITE's server transaction, which draws
   no final, answers the re-INVITE 487, BYEs her dialog under its tag, and
   CANCELs each callee INVITE the record holds unanswered, a confirmed callee
   dialog BYEd.

A final with no request record that matches none of these is stray and is
discarded or re-ACKed (§17.1.1.2, §18.1.2). A caller's BYE on an early
dialog, an UPDATE, PRACK or INFO on an early dialog (each allowed there), and a
request with an unknown To-tag (481, §12.2.2) are not evidence. A response for a call no node
holds is answered as an unknown dialog would be, whichever node sent the
request: a 2xx is ACKed and BYEd from its own headers on this node's Via, a
non-2xx INVITE final is ACKed from the via-extension.

Nor is a callee's 481 to a request relayed on his early dialog, the caller's
INVITE unanswered. Where another process dialled him (the INVITE's record names
another owner, or, under this one's identity, it left before this process
started, both read on this worker's own clock), his non-2xx may have died
there, and a relayed 481 would have its reader BYE a call that goes on
(§12.2.1.2): the offer of an UPDATE or a PRACK draws 491, any other request the
487 of a relay toward an ended leg. The call goes on with the next copy of his
final, or, where he sends none (over TCP, §17.2.1, or once it was ACKed), ends
at its setup limit.

The rule sends what RFC 3261 requires for the message (the ACK of an INVITE
final, §13.2.2.4, §17.1.1.3) and ends the call cleanly over every dialog the
call record or the evidence names:

- a dialog the evidence names is BYEd with the evidence's tags and the route
  set the call record holds; this is construction, the call record is not
  repaired;
- a caller the call record holds as unanswered, when the evidence proves a
  callee leg answered (trigger 4 on a call a copy served, trigger 5), may hold a
  2xx the call record never saw: the node sends the owed non-2xx at once, under
  the tag that 2xx carried (a UAC that has the 2xx discards it, RFC 6026), holds
  that dialog as possibly confirmed, and BYEs it on her ACK naming it or at
  64·T1; the call stays terminating until then. Every tag a B2BUA mints toward the caller is derived from a per-call
  seed, drawn from the keyed identifier stream at the call's birth and
  replicated with its record, and from what the tag fronts (the leg and the
  callee's tag; RFC 3261 §19.3), so any owner computes the same tag. A BYE that
  meets no dialog draws a 481 and does no harm; an ACK proves its INVITE
  answered, so that INVITE's transaction draws no final here; a re-INVITE's
  final proves the dialog it rides confirmed and the INVITE that dialled it
  answered, so that INVITE draws no CANCEL;
- one CDR (§5), every hold released.

Every effect outside SIP is keyed per call: a limiter admit is keyed and expires
by lease unless an owner refreshes it (ADR-0040), and a consult whose route
fold the record never applied counts as one that may have sent its admit; an
off-turn request is made for its answer alone (§1); the CDR is written by
whoever ends the call (§5).

### 5. The CDR: whoever ends the call writes it

The CDR carries the `call_ref` and the call incarnation. No CDR key, no
consumer dedupe and no discharged marker: the node that ends the call writes
its CDR, the primary, a takeover copy whose primary departed (ADR-0047 D8),
the departure sweep, the TTL reap; a copy whose primary is still a member
defers it to the primary (ADR-0020 X3). An HA corner case may write a second
CDR, and it is accepted: a primary killed after ending a call whose end its
backup never applied, a split. By user ruling a kill of a primary with a backup
never loses the CDR: a split may, and a call with no backup is lost with its
primary as on a non-HA B2BUA, leaving one CDR or none (user ruling). A
drain ends at its grace each call no peer holds and writes its CDR, the
call's only one (§3).

The departure sweep takes over every call of a departed primary with an INVITE
transaction to serve, and every `Terminating` one with any request record open
(its own BYE in flight, a request it held) or a caller dialog held possibly
confirmed (§4); a `Terminating` call with nothing
left to serve finished its ending on the departed primary and is discharged
with its CDR, which may be the second (the primary wrote one when it ended the
call, and only its delete was lost). By user ruling, a quiet call of a departed
primary stays reactive (ADR-0014 §1): no eager takeover. The trade-off is a
ghost call whose parties stay silent: it ends at the endpoints' own timers
(session refresh, RTP inactivity) and at the replica's TTL, with no BYE; the
reap that evicts the replica of a departed primary's call ends it, off the
wire, with its CDR. So does the reap of a primary read dead here (a dead
verdict acted, no frame from it from the verdict to the reap, the Backup
puller from it the run the verdict was confirmed on, ADR-0047 D8) whose
endpoint reads not ready at the reap's instant: a node lost whole whose pod
object stays, which never departs. A ghost of a primary that reads ready, was
heard since its verdict, or was replaced (another puller run), is evicted
silently: that primary may still serve the call, cut from this backup alone,
or its replacement may have reclaimed it (`replica_of_a_lost_member.rs`, all
five cells). Two residuals: a primary alive and cut from its backup from its
verdict to the reap, not ready at the reap's instant, draws a second CDR from
the backup, and the backup's propagated delete drops its live copy at the
heal (`router/dropped_on_delete.rs`); a ghost's CDR ends at the reap's
instant, as no node left knows the call's real end (the quiet-call cell). A
primary restarted in its pod is ADR-0047's residual. A takeover copy that sheds once the transactions it served
cleared leaves the call to that reap the same way; a copy that holds the end
of a call whose primary departed (the call ending, or a 2xx awaiting its ACK)
never sheds, as no other node runs those deadlines, and it writes the CDR once
the call ends. Nor does one whose primary reads dead: it releases the call's
limiter key once the call ends and leaves the CDR to the primary's departure.

### 6. One author per ordinal: identity, compared for equality

Each worker identity is the orchestrator's pod UID (the informer's
`targetRef.uid`, its own from the downward API), or a per-boot token in a static
pool. Membership carries it (`topology::Peer`), and a changed identity is handled
as a changed address. A worker that finds its own ordinal bound to another
identity enters `Superseded`: it stops authoring at once (no SIP, no write, no
CDR) and exits without draining. Peers need no refusal rule: replication is
pull-only (§3) and a peer pulls from the address membership binds to the ordinal
(`repl-net/src/frame.rs:136-200`). A puller states its identity when it opens
a flow, and the serving side counts a flow's applied positions only from the
identity membership binds to the puller's ordinal. A request record names a relay's owner by
ordinal and worker identity. No order is drawn from a clock.

A worker cut off from the orchestrator is not fenced; its writes meet §7 at the
heal and its SIP meets §4.

### 7. Two writers after a split: containment

Containment holds for two copies of one call incarnation, under pull-only
replication, and with no vector ever adopted without its body.

It is the backstop, not the path. A backup takes a call over only once its own
stream confirms the primary dead, and relays what reaches it while it hears the
primary (ADR-0047 D1); a thawed primary acts on no call until its backup caught
up (ADR-0045 12). Two copies then act at once in four states:

- behind a two-plane partition, where the stream confirms a live primary dead
  while the proxy routes to the backup;
- past `B2BUA_THAW_CATCHUP_MS`, when the thawed primary's held work proceeds
  against a takeover it has not read;
- when a primary froze holding a write it never sent and its backup took the
  call over from an older copy;
- when a primary restarted in place reads the call from its partition, the
  backup writes it behind that read and plays on, and the primary's endpoint
  reads ready before the proxy routes to it. The primary takes the backup's
  copy whole and writes nothing back, so that copy stands down only on the
  primary's next write. Until then a compared write of one that crosses a
  compared write of the other on the replication ends the call.

Each copy carries a state stamp in the store envelope: the vector of its last
write that changed a compared field, set at the one site that bumps the vector.
Of two concurrent copies, R contains L when L's stamp is at or below R's vector,
component by component.

- One contains the other: take it whole and merge the exempt fields; the merged
  copy's vector is the component-wise maximum and its stamp is the container's.
  A primary that takes its takeover copy whole retires its transactions of
  every in-dialog request the copy holds settled: its final went to the copy,
  the client one would end the call at its timeout, a re-INVITE's server one
  would answer it twice (`request_settled_by_the_copy.rs`).
- Each contains the other: take the primary's.
- Neither: the node that meets the other copy ends the call cleanly (§4), from
  the copy ranked higher by `lifecycle_behind` (the primary's on a tie), over
  the union of both copies' dialogs by tags (ADR-0041): each dialog's state is
  the further of the two with that copy's INVITE exchange and the answer it
  owes (RFC 3264 §4), so the ending's
  teardown ACKs and BYEs a 2xx either copy took (RFC 3261 §13.2.2.4, §15), the
  BYE goes at the greater CSeq plus one, answered is the OR of both, CDR events
  are the union; each dialog holds every REFER subscription either copy holds,
  ended where either ended, and the lower peer first REFER (RFC 3515 §2.4.6).

A leg id names one leg in both copies: the record holds two leg-id spaces,
the node the call was created on mints `b-{n}` and any other node acting on
the call `c-{n}` (user ruling), so two copies acting at once never mint one id
for two legs, the union pairs legs by id, and every lookup by leg id is
unchanged. The space a node mints from is an exempt field (the container's
value stands); a takeover copy that plays on from the primary's copy keeps its
own space and its own exempt ledger entries, which are what it runs.

The exempt fields are a closed list; every other field is compared, so a new
field fails safe:

- maximum: the vector, each dialog's local and remote CSeq (§12.2.1.1), the
  message and turn counters, the timer generation, the limiter's change
  counter (no change number either copy reserved is reused);
- union: CDR events, each leg's message ring, a limiter release either copy
  owes;
- the container's or the base copy's value stands: keepalive request records,
  keepalive and refresh ledger entries and the ladder rungs a quiet turn moves
  (none changes a dialog), the skew offsets of §9, trace fields, the leg-id
  space a node mints from;
- the later of the two stands where the primary takes its backup's copy, the
  container's elsewhere: the answer deadline of a service's HTTP request, the
  request itself compared. A returned primary
  sends such a request again as it arms the call: the re-send alone is no
  change of state, and a write of the backup that crosses it ends nothing
  (`asked_again_behind_the_meeting.rs`).

What still ends the call in the fourth state above, or loses an answer:

- the answer to that request, a compared write: a write of the backup that
  crosses it diverges, and so do both copies' answers where each asked;
- a service's timer due on both nodes: it fires on both;
- a REFER's authorization, a consult or an admit sent again: its
  record holds the instant or the change numbers of the sending;
- a request the backup's copy asked and awaits as it stands down: its answer
  is lost, and the service reads an error at the deadline. A request the
  backup gives up before the primary's answer reads an error too.

A primary that meets its copy's ending, the end not reached yet, runs that end:
from the copy taken whole, or over the union where the two diverged. It serves
what the parties still send (a 200 crossing the CANCEL, a 487, a BYE) and dials
no next route (`event_behind_the_backups_ending.rs`), and the copy may shed
before the end (ADR-0014). It waits for the copy's next write instead while that
copy relays a request whose originator only the copy can answer
(`round_the_primary_never_read.rs`).

A node that meets the other copy's ending discharges it keeping every dialog
either copy opened, at the higher of the two sequences. A dialog it holds
further along than the ending does (confirmed where the ending holds it
early) is its own to end: it ACKs the 2xx and BYEs the dialog. An answer
that ACK owes rode the caller's ACK, which the other copy took: no ACK this
node awaits brings it, so the 2xx is ACKed with every stream rejected (RFC
3264 §6). There is no per-axis fold.

### 8. The proxy routes on one rule

The backup a placed call's cookie names is the rendezvous winner, by Call-ID,
among the other workers the proxy reads alive (ADR-0050 §7). When none is
alive it is the winner among the other ordinals the proxy knows and does not
read alive: a member it does not read alive, a member whose endpoint reads not
ready, a departed address still tombstoned. So a call admitted while its
backup restarts names it, the primary admits it backed (§3), and the backup's
return carries it. The cookie names no backup only when the proxy knows no
other ordinal. A departed address stays known for `DEPARTED_ADDRESS_TTL_MS`
(32 s) after it left; a worker gone longer whose pod no endpoint lists (a pod
deleted and its replacement not yet scheduled) is not known. A call admitted
then has no backup for its life, the unbacked gauge does not count it, and the
loss of its primary loses it: one worker lost at a time (ha.md, "Degraded
operation"). Routing reads liveness alone: an in-dialog request whose
cookie names no alive owner is dropped unanswered, and its sender's
retransmission meets the next view (ADR-0050 §5).

A response, and an in-dialog request toward the B2BUA, goes to the owner that
holds its transaction; if that owner is not alive, to the call's other owner; a
call with one owner goes to it. The proxy's Via cookie is pushed on every
method of a request a worker sends the proxy itself; a request another proxy
hands on carries none, its response going back to that proxy (RFC 3261 §16.7
step 9). Every leg's cookie names the call's primary and its backup, whichever
of the two dials the leg: the worker states the call's other owner on every
request it sends for the call, and on a leg's dialog-creating INVITE (whose
CANCEL and non-2xx ACK share its Via) the call's primary and backup; the proxy
signs the stated owners into that leg's cookie, a worker stating no primary
being the cookie's primary. An in-dialog request goes to the cookie's primary
while it is alive. A response to a leg's dialling INVITE goes to the call's
primary while it is alive, whichever owner sent the INVITE: the primary takes
that INVITE's client transaction over from the call record (ADR-0047 D7). The
proxy reads which INVITE it answers from a mark it signs on its own Via cookie
of that INVITE, never from the worker's Via, which the far end echoes. A
CANCEL repeats its INVITE's Via whichever owner sends it (RFC 3261 §9.1), and
its sender alone awaits the answer, a returned primary's own copy of the CANCEL
ending on the INVITE's final: its response goes to the owner that sent it,
which the `received` and `rport` the proxy stamped on that Via name. Any other
response, one to a re-INVITE included, is for the owner its Via's sent-by
names. While that owner is alive at the sent-by, the response follows the Via,
to its `received` and `rport`; once the owner is back at another address, it
goes there. The other owner may have sent that request under the same Via: the
owner named takes it back with the call and repeats it until it has the final.
Once a returned primary is alive, the call it reclaimed from a takeover copy
has one owner for every leg's dialling INVITE and every in-dialog request; a
re-INVITE round the copy relayed, or any other request but its keepalive it
awaits a final for, keeps the copy playing on until that final.

A worker's own in-dialog requests keep following the route set through the
proxy, which forwards them without an ownership check. While two copies run (a
split, or the moment before an owner learns the other took a dialog), both can
mint one CSeq on a dialog; §11's split cells declare that window as an RFC
deviation, and §7 ends a call whose copies diverged.

A worker reclaims its own calls in two steps. Once recovered, whether or not
its own endpoint reads ready, it makes every call of its partition resident
and parks it: no timer armed, no transaction seeded, nothing sent. A call with
an INVITE to serve, or one the backup wrote, is written once (ADR-0047 D7), so
the backup's takeover copy stands down on that write when it covers the copy
(an INVITE the copy dialled awaiting its final or not), and the burst of those
writes drains, before the proxy routes anything to the worker: the worker
answers the proxy's probes NotReady until that park pass ends (ADR-0050 §2),
though its loop answers them between the pass's batches. A worker ready on
its bootstrap hard timer reclaims its own calls from a backup it reaches only
later, while it reads ready: a request for such a call reclaims it on demand,
and the copy stands down on that write
(`late_park_pass_of_a_worker_ready_on_its_hard_timer.rs`). A copy the
write does not cover, one that wrote after the worker's pull, or holds a
non-INVITE request of its own open, plays on until a later write of the
worker covers it. Its open keepalive OPTIONS alone keeps no copy: once the
worker's record reached that CSeq and holds no other request there, the
OPTIONS' final is a stray to the worker (§4), which probes again on its
interval. An OPTIONS sent between the worker's pull and the arrival of its
write lies past that write: the worker, met by the copy's write carrying that
CSeq, writes the call once more, and the copy stands down
(`request_open_beside_a_keepalive.rs`). A message the proxy routes to the backup
meanwhile takes the call over afresh there; a final the copy takes that way is
met by the worker, which writes the call once so the copy stands down again,
and a 2xx it takes from the copy goes on along the copy's §13.3.1.4 ladder,
never sent again at once (`reclaim_takes_the_copys_dialled_invite.rs`). The worker arms the parked calls,
their timers, their transactions, the re-ask of an undecided call, only
while its own endpoint reads ready in the slice the proxy routes from. While
it does not and another worker does, the proxy routes nothing to it, so the
response to a request it sends goes to the call's other owner, which reads it as
evidence (§4) and ends the call. With no worker ready the proxy routes on the
workers' answers (ADR-0050 §11), and the worker, which cannot tell the two apart,
holds its calls all the same. The evidence rule stays as it is, every method alike
(`reclaim_waits_for_a_routable_endpoint.rs`,
`swept_call_answered_once_routable.rs`). The worker and the proxy read the
slice through informers of their own, so the two can see the endpoint ready a
few milliseconds apart; a message reaching a parked call arms it first,
save a retransmission of its caller's initial INVITE, which is left unanswered
to the transaction the arming rebuilds (RFC 3261 §17.2.3). A parked call that
its backup ended draws the owed final of §3.

A call answered at the returned worker while a proxy still reads it `Unknown`
sends the caller's ACK to the backup (ADR-0050 §4). When the answer's write
reaches the backup past the cap of §3, the backup reads that ACK as evidence
(§4, trigger 3) and ends the call from the copy it holds, CANCELling the
callee's INVITE it holds unanswered, and the worker, meeting that ending with
the callee's dialog confirmed, ACKs and BYEs it (§7): the call ends cleanly
(§1; `swept_call_answered_once_routable.rs`, the cell whose answer write is
late).

### 9. Every instant in the call record carries its own anchor

Every absolute instant the call record holds (ledger deadlines, `sent_at`
stamps, the INVITE's send time, the creation time) is replicated with the skew
composed across hops, and a local write resets the offset, so it survives any
number of takeovers unshifted. Two copies that meet, in the store or at a live
copy, are read in one clock frame first, and an item of a union both hold (a
CDR event, a ring entry) is held once when its two instants read within twice
the re-anchor deadband of each other.

### 10. The seam carries no HA value

- A leg's ring state is `Silent` or `Rang`. A restore that finds no
  provisional on record sends the leg's INVITE again, and the 18x it draws
  starts the core's ring deadline. A leg whose INVITE is not sent again, its
  dialog opened by a provisional other than an 18x, runs that deadline from
  the INVITE, inside the core; services read it as not having rung.
- A timer declares its scope (ADR-0042), and a scope "the call's setup", over
  while any leg holds a confirmed dialog and once the call is terminating,
  joins `Call`, `Attempt`, `Leg` and `Obligation`
  (`call/src/model/timer.rs:259-264`). A fire whose scope ended, on a restored
  ledger or not, is dropped by the turn engine. A rule never re-checks for a
  stale ledger, so a service overriding a core rule takes on nothing.
- `CallEvent` carries no `matched_client_txn` and no `CallQuiesced`;
  `B2buaConfig` carries no HA field. Both live in the aware crates.

### 11. The proof

- **The blind/aware boundary.** Every crate's manifest declares
  `[package.metadata.ha] side = "blind" | "aware"`; `scripts/purity.py` checks
  that a blind crate's normal dependencies are all blind. Blind: `call`,
  `b2bua-core`, `b2bua-sdk`, consumer service and decision crates. Aware:
  `b2bua`, `repl-net`, `sip-proxy`, the runners, the harnesses and every
  end-to-end test crate. The vector lives in the store envelope, not in the
  call record; the topology cookie lives outside `b2bua-core`; a consumer's decision crate
  depends on a blind seam crate, not on `b2bua`.
- **A word net** over the blind crates refuses `takeover`, `reclaim`,
  `tombstone`, `materialise`/`materialize`, `stand-down` and `replica` as a whole
  word. These words have no SIP or domain meaning there. No allowlist.
- **A failover sweep** in `failover-harness`, on the paused clock, in a lane
  of its own: one test per shape, incident and sync level. Every shape
  of a catalogue (the caller's CANCEL, the callee's reject, re-INVITE, UPDATE,
  REFER with its NOTIFYs, INFO, PRACK, a BYE crossing each, the keepalive, a
  forked answer, a media-server leg) is
  cut at every turn point, each split into write in the change log, effect
  left and write applied at the backup, by these incidents, at `applied` and
  at `off`:
  - primary killed, backup killed: each cell ends with an RFC-clean, fully
    terminated call, one CDR, full cleanup; a cell killing the primary may
    leave two (the dead primary's and the survivor's, §5), never none;
  - primary killed unannounced (ADR-0031 case 3): the proxy's probe reads it
    dead 2 s later and tells the backup, which takes over the calls with work
    in flight, an `Active` call's awaited outside answer and an undecided
    call's decision included (ADR-0039 decision 5, ADR-0047 D4); its endpoint reads not ready
    but stays in the slice 40 s later, and leaves it when the evicted pod is
    force-deleted 5 min later, when the backup settles and discharges what is
    left; judged as a kill of the primary;
  - primary killed and rebooted (ADR-0031 case 2): restarted empty at a new
    address 1 s later, published once ready, it reclaims its calls from the
    backup; judged as a kill of the primary;
  - split, healed or not: judged like a split that never heals below;
  - replication stalled past the cap of §3, then a kill: judged like a split
    (user ruling), on leaks, cleanup and the CDR count, one or two (the
    stalled primary's and the departure sweep's, §5), never none, and on a
    final for every request that reaches a living worker: the stale copy
    contradicts what the stalled primary released at the cap as a split's
    other copy would;
  - a backlog over the high-water mark, or a backup at its memory ceiling, then
    a kill: a call with no backup is lost as on a non-HA B2BUA;
  - a replication cut between the two owners, healed one second later or
    never, while the proxy reads both alive, and proxies that disagree on a
    live primary (one reads it dead, the other alive, the backup's stream
    still hearing it): no worker is lost, so the no-HA outcome is the uncut
    run, and R2 holds every cell to it, in every tier. An unhealed cut's
    teardown runs past the stale copy's lifetime.

  The parties' verdict is checked in every cell (user ruling). The parties
  are RFC 3261 transactions over UDP: every request but ACK goes again on
  Timer A or E until it is answered, and every final to an INVITE until its
  ACK; a party that plays a broken peer opts out by name. The uncut call must
  succeed. A party honours a 500's Retry-After on a re-INVITE (RFC 3261
  §14.1) and ends a dialog on a 481 or 408 to a request inside it
  (§12.2.1.2). A request left without its final, or a dialog left open,
  fails the cell, except as a row of the window table below declares.

  **Tiers** (user ruling). Each cell is placed in a tier by what it measured,
  strongest first: the tier of the cell is the weakest of any call its
  cluster held.
  - **Guaranteed**: level `applied`; every call was backed and bootstrapped
    at every turn up to the strike (the turn probe reports it at the logged
    sub-point); no outbox entry hit the cap (a release because the backup
    left, or one the harness's own hold of an applied sub-point caused, is
    no cap hit); the transaction layer of the node the kill struck sent at
    its bound, before the strike, no ACK or CANCEL's answers it held for a
    turn of a call it still held (the probe reports it, by node and call; a
    surviving node's loses nothing); the test
    tampered with no replication stream or replica, and delayed none past
    90 % of the cap's round trip (R1's precondition); the incident is a kill,
    or proxies that disagree on a live primary. The cell is perfect: no row
    opens but `W-kill-second-refusal`, which no shape of the sweep fires,
    every party goal is met, the evidence rule (§4) ends no call, the CDR count is §5's, and each party's transcript and the CDR
    disposition equal the uncut run's (`sweep::uncut`) but for R1's closed
    exceptions below. A call whose caller heard no 100 Trying at the kill is
    no accepted call: it is held to R6, a bare 5xx or a timeout no longer
    than the detection window (`sweep::new_call`). A re-INVITE a proxy refuses after the kill can still end
    the call through the copy, §4's trigger 3 and no shape of the sweep
    (`on_the_copy_a_refused_reinvites_ack_ends_the_call_cleanly`).
  - **Degraded**: level `applied`, any other case: every row below opens.
  - **Off**: level `off`: Degraded's rows, and the off-only rows a user
    ruling adds.

  **The guarantee** is the rules R1-R6 of `docs/guide/ha.md` (user ruling).
  It holds R1's closed list of exceptions. The uncut comparison folds these,
  each within its bound, and those that need a lost primary only after one:
  - a caller may take one 100 Trying more per change of the node serving her
    INVITE: a node that took her undecided call over, or back, sends one as
    it asks the routing decision again (ADR-0070), unable to tell whether
    the other's left; and a backup that relays her INVITE, initial or
    in-dialog, to the call's primary may have sent its own before the
    primary's (ADR-0047 D1). Each node's server transaction sent one, the
    front proxy is stateless, and her `Proceeding` transaction absorbs it
    (RFC 3261 §17.1.1.2), so in a run where a node asked again (an initial
    INVITE) or relayed, the audit records it as explained by this promise,
    in every tier; a second 100 from one node still gates;
  - an unreliable provisional (an 18x without RFC 3262) is not guaranteed
    across a crash: one a dead node took, or was to relay, is lost, and
    nothing can do better, so a caller may go from silence straight to her
    final. At a kill of the primary the parties read a final reached with
    no provisional before it as rung (`CallCtx::accept_lost_provisionals`);
    the RFC audit is unchanged;
  - a request whose answer is lost with a node is answered on its sender's
    retransmission (RFC 3261 §17): the 200 to a CANCEL and the 487 a dead
    node held come from the node serving the call when the caller repeats
    her CANCEL on Timer E. That is the protocol at work, not a deviation;
  - an outside service sees a request once or twice across a failover: the
    node serving the call next sends again a request whose answer died with
    the other (ADR-0039 decision 5), and nothing on the request tells the
    repeat apart. Seen once is not promised. The same holds for a SIP peer:
    a request whose answer died with the worker is sent again, once; a
    third copy differs;
  - one CDR, or two of one `incarnation` (§5); a CDR the dead worker had not
    published is lost;
  - the B2BUA's own keepalive may shift when the call changes serving node:
    after a takeover it goes out only with the call's messages until the
    reclaim, and the reclaim restores the schedule, its first probe possibly
    brought earlier (`failover_harness::keepalive_shift`);
  - a CANCEL crossing the answer (RFC 3261 §9.1), seen from either side,
    widened by the detection time of an unannounced kill;
  - a request crossing a BYE may be answered 481 by either side; when the
    BYE was lost with the primary, the request may also be carried out
    before the call ends, and the BYE's retransmission may then draw 481;
  - during an unannounced kill, a service deadline shorter than the takeover
    time may expire; the call ends or continues cleanly;
  - a new call whose decision backend had not answered when its primary was
    lost is refused 503 if it is taken over past its start bound: the backend
    is not asked again (ADR-0070 item 4).

  The guide's list holds four more outcomes of a loss during a setup that no
  shape of the sweep plays, so none is folded. Hand-written cells play each
  with its edge (`accepted_outcomes_of_a_loss`,
  `callers_final_kept_until_it_left`): the 481 to a request crossing an end
  that is no BYE, the 500 to a request a later one overtook, the BYE with no
  ACK to a callee who answers as he is cancelled, and a second refusal
  (`W-kill-second-refusal`).

  **The window table** (`failover-harness`, `windows`). Every deviation an
  incident may cause is one row: an RFC-rule window, a dialog-verdict waiver,
  a party outcome, a clean-end goal drop or a CDR count. A row names the
  strongest tier it opens in (it is open in every weaker one), its
  incidents and sub-points, what it covers, its scope and its predicate; a predicate that differs by tier is a row of its own. A test
  never picks a window: it strikes an incident and is given that incident's
  rows; its measured tier decides which of the rows that fired it accepts.
  Each accepted finding names its row, and of two rows that could take a
  finding the first in table order takes it. Each row names an upstream
  witness cell, which must fire it. A hand-written test whose fault no
  incident names yet keeps its windows under transitional rows (`T-…`) until
  the sweep gains the incident. The rows, each with the id the table
  carries:
  - `W-clean-end`: once the incident strikes, the system under test may end
    the call cleanly at any instant (§1): a party it ends cleanly, a non-2xx
    to her INVITE, a BYE she answers 200, a NOTIFY ending her subscription
    (`Subscription-State: terminated`), drops her remaining goals, and a
    caller so ended ends the call cleanly, which the verdict says. Every
    incident but a split.
  - a split, healed or not, and a stall past the cap then a kill (user
    ruling): what two acting copies, or a stale copy and what the stalled
    primary released at the cap, send:
    `W-split-ended-dialog`, the stale copy's requests into a dialog the other
    copy ended, each closed by the 481 it draws;
    `W-split-cancel-answered`, one copy's CANCEL of an INVITE the other copy
    saw answered, and its repeats after the heal;
    `W-split-non-2xx-after-final`, one copy's non-2xx after the final the
    other copy sent the caller, under whatever To-tag, which she discards,
    and its repeats;
    `W-split-early-bye`, one copy's BYE of a caller dialog it holds early,
    which the other copy answered;
    and, for a split only, `W-split-two-byes`, two BYEs of one dialog at one
    CSeq, and `W-split-cseq`, a CSeq one copy re-uses after the other sent
    it. A primary thawed past `B2BUA_THAW_CATCHUP_MS` (ADR-0045 12), its
    held 2xx copies diverging from the takeover its backup wrote meanwhile,
    is such a split, healed: both copies end the call, two BYEs at one CSeq
    (`thaw_after_a_takeover.rs`, the cell past the catch-up bound). So is a
    whole-process freeze of a primary holding an answer it wrote but never
    replicated: the backup answers the caller from its older copy, the two
    answers diverge, and §7's meeting ends the call at the thaw;
  - `W-split-outcome`: a split, healed or not, is judged on leaks, cleanup
    and the CDR count only, never on the parties' verdict (user ruling);
    `W-cdr-split`: a split that never heals leaves none to two CDRs;
    `W-cdr-two`: a healed split, or a stall then a kill, one or two;
  - `W-stall-outcome`: a stall then a kill is judged like a split (user
    ruling), every request that reaches a living worker drawing its final
    there, a transaction the dead primary took being its own; a stalled copy
    answering an UPDATE 500 with Retry-After, its INVITE unanswered, is RFC
    3311 §5.2;
  - `W-stall-cancel-reason`, a stall (user ruling): a copy's repeat of a
    CANCEL that differs from the dead owner's only in its Reason header
    field; every other difference keeps the finding;
  - `W-stall-cseq`, a stall (user ruling): a copy's requests at the CSeqs the
    dead owner sent on the dialog during the stall, each closed by the 481 it
    draws;
  - `W-unbacked-lost`, a call with no backup killed with its primary (user
    ruling): every dialog, the caller's included, may be left to its
    endpoint's own timers; a final is still owed for every request that
    reaches a living worker, a transaction the dead primary took being its
    own, its repeats included wherever they land. A re-INVITE of such a call
    that drew only the dead primary's 100 is a non-HA death.
    `W-cdr-unbacked`: it leaves one CDR or none;
  - `W-kill-cancel-answered`, a kill (user ruling): a copy's one CANCEL of a
    callee's INVITE the dead owner saw finally answered, 2xx or not; the
    callee answers it and keeps what its final left it, a dialog its own
    timers end or none;
  - `W-clean-end-481`, a kill of the primary inside the replication window, a
    stall then a kill and a call with no backup (user ruling): the §4 clean
    end's BYE, or terminating NOTIFY, into a dialog the other owner already
    ended, closed by its 481, once per dialog. A kill at an applied sub-point
    past which the primary wrote nothing opens no such window; a healed
    split's is `W-split-ended-dialog`;
  - `W-off-crossing-relayed`, off only, a kill of the primary once a BYE's
    turn left it: the request crossing that BYE reaches the copy, which never
    learnt the end, and is relayed into the dialog the BYE ended, closed by
    the 481 it draws, once per dialog;
  - `W-kill-teardown-lost`, a kill of the primary before the backup holds the
    turn's write with its effects left, a logged or left sub-point under
    `off` or past the cap, a logged or applied one under `applied` (user
    ruling): a dialog left to its endpoint's own timer when the write of a
    teardown the node began was not applied at the kill; a quiet call of a
    departed primary stays reactive (§5);
  - `W-kill-effects-lost`, such a kill at a turn taken on something no peer
    repeats, a response, a timer (user ruling): the turn's effects are lost
    with the node, the parties wait for them in vain, and every dialog, early
    or confirmed, is left to its endpoint's own timers. A turn taken on a
    request is not in this window: under `applied` the message that stops its
    sender repeating it waits for the write (§3); nor is one taken on an
    outside service's answer: the backup's record still awaits it, and the
    copy sends the request again (ADR-0039 decision 5), so no answer a backup
    holds the request of is lost with the node;
  - `W-off-answer-lost`, off only: a kill of the primary after a turn's
    request to an outside service left and before the backup applied the
    turn's write (user ruling): the answer returns to the dead node and is
    lost, a consequence of not waiting for the write; the parties wait for
    its outcome in vain, never for the teardown, every dialog is ended
    cleanly or left to its endpoint's own timer, and every request that
    reaches a living worker still draws its final there;
  - `W-off-reboot-two-servers`, off only, a restart of the primary (user
    ruling): the restarted primary reclaims a call while the backup's takeover
    copy dials a leg whose write has not reached it. The reclaim write does
    not contain that write, so the copy plays on. When the copy takes that
    leg's answer before the primary is routable, both serve the call at once;
    their writes diverge and each node ends the call cleanly (§7), its BYE
    into a dialog the other already ended closed by its 481, once per dialog,
    the two BYEs of the dialog from two workers. Otherwise the answer reaches
    the primary (§8). No upstream shape restarts the primary while a copy is
    dialling, so the row has no witness;
  - `W-kill-cseq`, a kill inside the replication window: a copy re-uses a
    CSeq the dead primary sent before the backup applied the write, at most
    one rejected request per dialog; the call still ends or continues
    cleanly. A call with no backup is inside the window for its whole life:
    the node answering a response no node holds (§4) re-uses a CSeq the same
    way. A kill at an applied sub-point is inside the window only when the
    primary already wrote a later turn;
  - `W-stale-resend-cseq` and `W-stale-resend-cseq-reuse`, a
    kill of the primary or a stall past the cap then a kill, where the copy's
    record is behind the wire, under `off`, or past the cap (user ruling),
    in a run where a node sent a request again (a turn mark says so): the
    copy sends again a request the call awaited an answer to (ADR-0039
    decision 5) though the dead primary had already acted on that answer, and
    acts on its own: a request at a CSeq below one the dead
    primary sent on the dialog, or at ones it already sent;
  - `W-stale-resend-reinvite`, the same incidents and record: the copy's
    re-INVITE while one the dead primary sent on the dialog awaits its ACK (a
    second transfer over the first), whatever the copy acted on, an answer it
    asked again or a party's repeated 2xx. Every pending INVITE left another
    node than the re-INVITE did: two of one node keep the finding;
  - `W-stale-notify-after-terminated`, a kill of the primary or a stall past
    the cap then a kill, where the copy's record is behind the wire, under
    `off`, or past the cap: the copy runs again the transfer the dead primary
    had finished, and its NOTIFY goes on the subscription the dead primary's
    NOTIFY had ended (RFC 6665 §4.2.2); the peer answers it 481. In a
    split that never heals, the copy that never hears the target's answer
    reports 408, and whichever copy reports second does so on a subscription
    the other ended. A NOTIFY of
    a node that itself ended the subscription, or whose own NOTIFY drew that
    481, keeps the finding;
  - `W-off-stale-reask`, off only, a kill of the primary or a stall past the
    cap then a kill, in a run where a node asked a routing decision again (a
    turn mark says so): the copy's
    record lacks the routing decision the dead primary had acted on, so it
    asks the decision again (ADR-0047 D4) and dials the callee a second time;
    that second leg's 2xx crossing the CANCEL the copy sends it;
  - `W-off-possibly-confirmed-bye`, off only, the same incidents: a 2xx of a
    leg the copy never dialled has it refuse the caller (§4), hold her dialog
    possibly confirmed, since the dead primary may have answered her, and BYE
    it at 64·T1, asking no decision again; the primary that takes the call back
    meanwhile sends that BYE. The copy refused the INVITE another node had
    served before it, 64·T1 before the BYE or more: any other BYE of an early
    dialog keeps the finding;
  - `W-kill-second-refusal`, a kill of the primary, in every tier: the
    refusal the copy holds for a caller who cancelled her setup and whom the
    dead primary had refused with another status. A caller who sent no CANCEL
    or whom any 2xx answered, a re-INVITE and a provisional keep the finding;
  - `W-stale-after-final`, a kill of the primary, a stall past the cap then
    a kill, and a split, healed or not, in the Degraded tier: a copy's
    provisional or non-2xx after the final the other owner sent the caller,
    its record behind the wire, the latest provisional its seed re-sends, a
    reliable one its ladder repeats, a refusal of a call it holds unanswered
    which her completed INVITE discards (RFC 3261 §17.1.1.2);
  - `W-kill-rseq`, a kill inside the replication window, and a split that
    heals (user ruling): a copy's reliable provisional under the dialog's
    derived tag whose RSeq cannot continue the sequence the dead primary sent
    (RFC 3262 §4), once per dialog; the call still ends cleanly;
  - `W-kill-non-2xx-after-2xx`, a kill inside the replication window (user
    ruling, where no 2xx the copy could build would repeat the dead primary's
    byte for byte): a copy's non-2xx to a caller's INVITE the dead primary
    answered 2xx, that 2xx taken by her first, in flight at the kill or
    before it; she discards the non-2xx (RFC 6026 §8.4) and owes it no ACK.
    The 2xx's writer had answered the INVITE before the kill: a node's own
    non-2xx after its own 2xx keeps the finding.

  One deviation is outside the table, since no incident alone causes it: a
  call pinned to a config generation its other owner does not hold (ADR-0076
  §6) is ended cleanly, not continued, in every tier, Guaranteed included, as
  `W-clean-end` ends a call, and counted
  (`b2bua_config_generation_missing_total`). It opens only where the embedder
  broke its precondition: a generation installed on every node before it is
  current on any, and kept while a call may pin it (`docs/guide/ha.md`, What
  you must provide). The generation scenarios of `failover-harness` witness
  it.

  A split that never heals is not supposed to last: it cuts a representative
  few shapes (the re-INVITE, the REFER), whose cells check the worst case, no
  leaked resource (the call ends on every side, full cleanup, the limiter
  released). A consumer adds shapes through the plug-in base (ADR-0049) and
  nothing else; its sweep uses the same table and tiers, declares no row and
  checks no witness. A consumer shape that needs HA code of its own is a
  defect of this layer.
- **A ratchet.** A cell that fails before its correction lands is listed with
  the change that owns it and its cause, and so is a Guaranteed cell that
  fires a row; each test's count of Guaranteed cells is listed too and must
  not fall (a rise is recorded). A new failure fails the test, so does a
  listed cell that passes. Each change flips the tests that pin the residual
  it removes (`new_call_replication_window.rs`, `lost_round_rules.rs`, …) in
  the same commit. The list only shrinks and is empty when §2–§12 have
  landed.

### 12. A request the worker originates names its leg

The worker's own Via carries a via-extension (§20.42): the leg, the request's
Request-URI (in a dialog the remote target, the two apart on a strict route,
§12.2.1.1), on an in-dialog INVITE its Route past the first hop, and whether it
carried a session offer, signed by the worker with
the cluster key over the decoded `cr`, `lg` and `ci` of the Via, its branch and
the request's method, bounded in size and encoded as a token, so any owner
that holds no request record of a dialled INVITE, or no client transaction of
it, can CANCEL it or ACK its non-2xx from the callee's response (§9.1,
§17.1.1.3), and ACK and BYE its 2xx,
with the answer an offer the 2xx makes is owed (§13.2.2.4, RFC 3264 §4). That ACK
goes where the INVITE went (§17.1.1.2) on any proxy instance
(`a_final_and_an_ack_on_the_other_instance_reach_the_hop` and its two siblings). A Route past the bound
is left out and the rest still stated: the instance that forwarded the INVITE and
relayed its final still places the ACK, any other sends it to the Request-URI and
the hop repeats its final to Timer H
(`an_ack_stating_no_hop_goes_to_its_request_uri_at_another_instance`). The Via
does not state the front proxy's own rows, so the ACK of a refused re-INVITE whose
dialog the worker no longer holds names the proxy by one plain Route on a callee's
leg, by none on the caller's, and keeps the later hops. That departs from
§17.1.1.3, which wants the INVITE's Route repeated; it is accepted, since the ACK
reaches the hop the INVITE took. A
response for a call no node holds draws nothing without an extension that
verifies. An extension whose signature fails is ignored; a worker with no
cluster key states none and trusts none, and a worker with replication on
refuses to start without the key (fail closed). The deployment provides the
key as a Secret it keeps; nothing draws it at render time.

### 13. Harness verbs

`failover-harness` has: placement of a call on a named primary and backup (it
picks a Call-ID that lands there); steering of a party's next request or of its
responses to a named role, carried out through real causes (health, kill,
partition), never by bypassing the proxy; turn points with their three
sub-points, so an incident arms at turn k; and views named by role (primary,
backup, copy). Under `applied` with no cap hit the sub-points run `Logged →
Applied → Left`; under `off`, or past the cap, `Logged → Left → Applied`.
`Left` is reached when the turn's last outbox entry left, possibly after later
turns were taken: it carries the version the turn logged and names the turn
by it, as `Applied` does, and says why the entry left. A cap release while the
harness holds an applied sub-point of the call is the harness's own doing.

### 14. A leg states one Contact

A leg's Contact is allocated once, when the leg is created, and stored in the
call record: every message of the leg that states a Contact states that one,
whichever copy sends it, so a takeover never moves the peer's remote target
and a copy's repeat of a response the other owner sent states the same
Contact.
Behind the proxy the Contact names the proxy's peer-facing address; a
standalone worker's names the worker. The worker's mode is explicit, and a
worker whose parameters do not match its mode refuses to start. The Via keeps
naming the node that sends.

## Considered and rejected

- **Wait for the backup with no cap** before an effect leaves. A lost or slow
  peer would stall every call; §3 waits at most the cap, and only for a live,
  bootstrapped backup.
- **A `sent` level**, releasing an entry once its write left for the backup.
  It was discussed and is not part of §3.
- **Drop a write when the queue is full.** A dropped confirm makes §4 end an
  established call at the next kill. §3 keeps one entry per call and gives new
  calls no backup instead.
- **Refuse new calls on replication backlog.** A non-HA call is better than a
  refused one.
- **Repair by inference** on the copy. Each inference is per state and per
  method. §4 constructs the end from the evidence and repairs nothing.
- **A per-axis fold, or a lifecycle winner after a split.** The lifecycle order
  is partial and undefined on concurrent writes. §7 decides by containment and
  uses the lifecycle rank only to pick the base of an ending.
- **An ordered epoch.** The worker generation is wall-clock derived and can step
  backward (`repl/changelog.rs:366-386`); "refuse the elder" would fence the
  live node.
- **The proxy refusing a worker's own request when it routes the call
  elsewhere.** It would close the duplicate-CSeq window of a split, but a health
  flap would refuse a healthy worker's keepalive or BYE, and the two proxy
  replicas can disagree. §8 declares the window instead.
- **A word list over every crate.** "fold", "seed", "incarnation", "epoch",
  "backup" carry non-HA meanings in the blind crates. §11 makes the boundary a
  dependency rule.
- **Exactly-once CDR.** No design without consensus delivers it across a split.
- **A returned worker holding a call's messages until its copy met the
  backup's takeover copy.** A stand-down writes nothing, so the hold needs a
  new replicated fact, and a copy that plays on (ADR-0047 D7) keeps it for a
  transaction's lifetime. It would not cover the caller's ACK either, which
  the proxy routes to the backup while it reads the worker `Unknown`. §8's
  parking makes the meeting precede routability instead.
- **A takeover copy keeping the call while an INVITE it dialled awaits its
  final, or the returned worker stepping back for it.** The caller's leg names
  the worker, so the caller's messages and the callee's reach two nodes, each
  acting on its own half of the call. Every leg naming the call's primary
  leaves one owner (§8).
- **The proxy routing a response to a takeover copy's transaction, or keeping
  a returned worker's calls on the backup until it declares its reclaim
  met.** The proxy holds no call state, its replicas flip apart, a backup
  write between the declaration and the flip still diverges, and neither
  covers the caller's ACK.

## Consequences

- A call whose write was lost at a kill, or whose copies diverged across a
  split, ends cleanly. With replication sent on write the window is the
  transport delay; at a few hundred state-changing turns a second, it is under
  one call per kill.
- Under `applied`, every effect a turn sends waits for the backup, by at most
  the cap; under `off`, none does.
- Under a replication backlog or a backup at its memory ceiling, new calls run
  without HA; the gauge shows how many.
- The call record, `Dialog` and the SDK change shape; no compatibility is kept.
- No rule file knows about takeover; a new
  in-dialog method or service gets HA by a row in the method table and a shape in
  the catalogue.
- The CDR writer's overload buffer is outside this decision; the sweep reads
  CDRs from the in-memory writer.

## Implementation order

Each step lands on its own with the ratchet green; a step that changes the SDK
lands with the consumer's pointer bump.

1. Harness verbs with sub-points (§13), the sweep and its ratchet (§11), on
   today's code.
2. Worker identity (§6); anchors (§9). Independent of each other.
3. The replication write path (§3).
4. The request record, in four changes:
   a. the Via cookie on every method and the one routing rule (§8);
   b. non-INVITE request records and their seeds (§2);
   c. the INVITE fields folded into the request record (§2);
   d. the subscription record, with the consumer's queue deleted.
5. The via-extension (§12), the evidence rule (§4) and the CDR of §5.
6. Containment with the state stamp in the store envelope (§7).
7. The timer scope and the seam (§10).
8. The blind/aware boundary and the word net (§11).
