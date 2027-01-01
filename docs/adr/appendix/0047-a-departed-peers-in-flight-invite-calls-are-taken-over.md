# Appendix: A departed peer's in-flight INVITE calls are taken over

Decision part: [ADR-0047](../0047-a-departed-peers-in-flight-invite-calls-are-taken-over.md).

## Amendment record

- ADR-0055 amends D5 and its residuals (the lost round becomes the evidence rule of any
  method, ADR-0055 §3, §4), adds that a removed process superseded by its replacement
  authors nothing (ADR-0055 §6), extends D2's sweep to a departed primary's `Terminating`
  calls and discharges those with nothing left to serve (ADR-0055 §5), and makes D7's
  stand-down read containment, the lifecycle order its gates read ranking only the base
  of a diverged call's end (ADR-0055 §7).
- ADR-0022 X1 gives D4's re-ask a setup budget of its own.
- ADR-0070 has the caller's 100 leave behind the creation write or after the decision is
  asked (D3), and holds D4's re-ask to the start bound counted from the INVITE's receipt.
- ADR-0050 §3 makes a proxy's dead verdict a second trigger (D1); the sweep's takeover
  half runs on either trigger, its discharge half and the refusal of an undecided call on
  a departure only (D2); it adds the residual of a death the peers are not told of.
- ADR-0039 decision 5 has D2's sweep take over a call with an in-dialog request in
  flight, and an `Active` call that awaits the answer to a request sent off its turn,
  which the copy sends again. An ending call needs no answer.
- D1: a dead verdict acts once this node's replication stream from the peer is down; a
  write of another generation refutes a verdict and stops its sweep. D2: the takeover half then takes every such call over at once. D4: an
  undecided call's decision is asked again, on a verdict too, and a copy written over by
  its returning primary applies no answer (D7).
- D2 and D8: a dead verdict that acted releases the limiter key of every ended call of
  the peer here, and a copy that ends a call while its primary reads dead releases the
  key at its end. The CDR still waits for the departure or the reconcile.
- ADR-0055 §5 has D8's deferred end of a peer that reads dead and not ready at the
  replica's TTL discharged by the reap, with its CDR.
- D1: a readiness flip is no verdict, and an answer naming another incarnation of a
  worker read `Alive` is one; a peer leaving the membership is parked only once its
  death is confirmed; a message a proxy routes here takes its call over only once
  confirmed, and is relayed to the primary while this node hears it.

## Owner

`crates/b2bua/src/repl/supervisor.rs` (the departure signal),
`router/dead_verdict.rs` (a proxy's dead verdict),
`repl/self_endpoint.rs` (leaving the slice), `router/departure.rs` (the sweep),
`router/quiesced.rs` (the self-release turn), `router/undecided.rs` (the undecided
call), `router/initial_turn.rs` (the creation write, the decision a node that left
the slice does not apply), `crates/b2bua-core/src/rules/evidence.rs` and
`crates/b2bua-core/src/rules/actions/evidence.rs` (the lost round, ADR-0055 §4's evidence rule), `sip-message`'s
`generate_ack_for_non_2xx_in_dialog`, `crates/b2bua/src/router/reclaim/bulk.rs` (the reclaim write),
`repl/puller/apply.rs` and `repl/router_sink.rs` (an applied primary write handed up),
`router/stand_down.rs` (the stand-down), `store/takeover.rs` (the takeover marks),
`repl/store/admission.rs` (the write a version orders), `store/containment.rs` and
`router/reclaim/meeting.rs` (two copies meeting, ADR-0055 §7), `router/reclaim/ending.rs`
(the other owner's ending met here), `call`'s
`helpers/lifecycle.rs` (the lifecycle order), `sip-txn`'s `layer/relinquish.rs`,
`repl/departed.rs`, `router/commit.rs` and `router/departure.rs` (the discharge of a departed primary's call), `router/dropped_on_delete.rs` (the drop of a live copy on the backup's delete).

## Context

The stateless front proxy relays a worker's 100 Trying (RFC 3261 §16.11, ADR-0022
X4). A caller that heard it is `Proceeding`: it runs no Timer B and sends nothing
more until a final (§17.1.1.2). With reactive-only takeover (ADR-0014 D1), a
backup makes a call live only when a message for it arrives. When the node serving a
call dies and nothing arrives, the caller never gets a final. Four windows:

- **W1 — a new call, its routing decision in flight.** The call was first written
  to its backup by the turn that applied the decision, so a death between the 100
  and that write left no replica at all.
- **W1b — a routed call, the callee silent** (no answer, a 100 alone, a 180 and then
  nothing). The call's deadlines and the callee's INVITE transaction lived on the
  dead node only; the callee's responses, the only messages that could reach the
  backup, never came.
- **W2b — a re-INVITE round in the replica, the callee silent.** Same: nothing
  triggers the takeover.
- **W2 — a re-INVITE round not yet in the replica.** The callee's final fails over
  on the proxy's Via cookie to the survivor, which holds no transaction for it:
  nothing took the final, the copy released itself, and each retransmission of a
  2xx (§13.3.1.4) took the call over again, never ACKed.

## Decision

### D1. A peer that leaves the membership set is announced once

A peer whose ordinal left the membership while its flows ran is first leaving
(`PeerLink::Leaving`): a confirmation of its death runs on this node's Backup flow from
it, as for a verdict below, until it passes; the supervisor then parks the peer and in
that same step sends the router `PeerDeparted(ordinal)` — once per real stop: never on a
periodic reconcile of a peer already parked, never for a condition flip of a peer still
in the set, never on this node's own shutdown (`repl/departure_signal_tests.rs`). A
return to the set calls the confirmation off. A pod force-deleted while its process
runs is so heard until it stops, and taken over then (`repl/supervisor/departure.rs`).

A front proxy's **dead verdict** on a peer is the second trigger (ADR-0050 §3): the
signed `X-Worker-Dead` notice an out-of-dialog OPTIONS carries, taken once per verdict.
The proxy reads a death the membership does not show (ADR-0031 case 3a) when the reply
window of the `HEALTH_THRESHOLD`-th probe the peer leaves unanswered ends:
`(HEALTH_THRESHOLD − 1) × HEALTH_INTERVAL_MS + HEALTH_TIMEOUT_MS` after the first one was
sent, which leaves within one interval of the death, so 2.6 to 3.6 s after it by default
(`probe_dead_verdict.rs`). The default window, 1.6 s, holds the three copies Timer E
sends of a probe (at 0, 0.5 and 1.5 s) and the answer to the last one. From then on it routes the peer's traffic to its backups, so
the backups act on that verdict rather than wait for the endpoint to leave the slice. A
notice naming this node is ignored (`router/dead_verdict/tests.rs`;
`read_dead_primary_taken_over.rs`).

A readiness flip is no verdict: it moves placement and the backup draw only, and the
probe goes on reading the worker. A process restarted in place whose new incarnation
answers before the miss threshold is told dead as the probe reads the other incarnation
in its answer: the old process's verdict first, then the new answer applies (ADR-0050
§3). Two proxies' verdicts on one death are two verdicts, the later one joining a
confirmation still waiting or else sweeping again and taking over nothing more.

A message a proxy routes here for a call whose primary this node does not read dead is a
verdict told by its routing (`router/one_owner.rs`). While the Backup flow hears the
primary (a frame within `HEARD_WITHIN` of running time) and no confirmation
waits, the message is the primary's: it is relayed to the primary's SIP address
unchanged, its source carried in an envelope signed with the cluster key and opened by
the named worker alone, so the primary reads it as received from that source (RFC 3261
§18.2.1, RFC 3581) and answers along its top Via; a relayed message is never relayed
again, and the server transaction it opened here is relinquished unanswered
(`crate::relay`). Otherwise it is held, up to `HELD_MAX` per worker, while the flow is
asked to confirm, and taken in again once confirmed or relayed once refuted. The backup's
server transaction may have sent a 100 before relaying; the caller's second 100, the
primary's, is explained by a promise of ADR-0055 §11
(`cancel_and_retransmission_follow_a_live_hop.rs`). A peer
leaving the membership set is heard as a member while its stream speaks, so its routed
messages are relayed at once (`routed_request_while_the_primary_leaves.rs`). A frame
reporting a router last-turn age past its bound refutes nothing (`Open::Stuck`), and the
flow's silence counts only time this node was running (ADR-0045 11). A call this node
already took over is served here. A message relayed in the window between a silent
death and its confirmation is lost; the party's retransmission is served
(`routed_request_while_the_stream_hears_the_primary.rs`,
`routed_answer_queued_behind_a_frozen_pair.rs`; the cells of a two-plane partition, where
the flow confirms a live primary dead, use `two_plane.rs`).

The backup confirms the verdict by itself, on its own Backup flow from that peer (user
ruling). With the stream open, it waits for the stream's end, which the pullers' idle
bound (ADR-0045) brings at most that long after the peer's last frame. With the stream
down or reconnecting at the verdict, or ended since with no frame from the peer, its
puller makes one connect at once, skipping the backoff and starting afresh a connect in
flight, bounded by the connect bound (`B2BUA_REPL_CONNECT_TIMEOUT_MS`): a connect
refused, as when the peer's process died, or run out, as when its host answers nothing,
confirms the verdict; a connect the peer takes opens a stream whose end with no frame
confirms it. A frame from the peer after the verdict, on a stream that lives or on the
one that reconnects, or a stream open past the idle bound, speaks for a live peer the
proxy misread, and the verdict takes nothing over. That frame must carry the incarnation
generation the flow last heard before the verdict: a frame of another generation comes
from a process that restarted in place, the incarnation the verdict named is gone, and
the verdict is confirmed (`repl/verdict_confirmation_tests.rs`); the copies it makes stand
down on the restarted process's reclaim write (D7;
`death_on_a_live_node.rs`, the cell returning during the confirmation).
A write of another generation refutes the verdict: that process holds its calls again,
and a copy made after its reclaim write would meet no write to stand down on
(the cell reclaiming inside the backoff). For the same reason the sweep of a verdict so
confirmed stops at the first write of a later generation than it named, read before each
copy, a frame being heard before it is applied: the copies it made stand down, the calls it
did not reach are the process's (`sweep_meets_the_reclaim_write.rs`, the sweep's duration
its axis; an older generation's write stops nothing, its cell of a restart that dies
before it writes). A restarted process
the flow already streams from at the verdict is that generation, and its own reclaim
takes its calls back (the cell returning before the verdict)
(`b2bua_dead_verdicts_unconfirmed_total`, one wait per peer however many verdicts;
`verdict_meets_a_down_stream.rs`, the backoff, connect and cut cells). Two independent
signals must agree, so a flap, a partition between the proxy and a live peer, or a
second proxy that alone lost the peer never moves its calls: a notice from any proxy
holding the cluster key is advisory (`verdict_meets_a_down_stream.rs`, the standby
cell). A crashed process on a live node refuses the connect at once
(`read_dead_primary_taken_over.rs`); a node lost whole is confirmed by the connect's
bound (the unanswering-host cell there).

### D2. The departure sweep takes over the calls with an INVITE in flight

The
router starts a task of its own over the departed peer's backup partition — never the
router loop's, which serves its own calls meanwhile — tracked by the dispatcher, so a
crash of the node stops it (`router/departure/tests.rs`). It
reads the bodies one at a time, yielding as it goes, and for every call that names an
INVITE transaction in flight — exactly the calls a materialisation would seed — or an
in-dialog request in flight but the keepalive (a relay, a request of its own or one it
holds), or, `Active`, awaits the answer to a request it sent off its turn, whose task died
with the peer (ADR-0039 decision 5), takes the call lock and materialises the call as a takeover
at once: its timers re-arm at their
replicated deadlines, its INVITE transactions are rebuilt, the self-release watch is
armed. A call whose lock another task holds waits for it in its own subtask, and the
sweep goes on with the next call (`router/departure/held_locks_tests.rs`). A call already
live here is left as it is. A call with nothing in flight is
not touched: it stays reactive, for the reason ADR-0014 D1 removed the eager takeover
(re-arming every quiet dialog at once is a stale-CSeq storm). A ringing call so taken
over ends at its replicated no-answer deadline, as the dead node would have ended it,
unless the node returns first (D7)
(`failover-harness/tests/it/ringing_call_taken_over_on_departure.rs`); a callee with no
provisional on record keeps his whole ringing time, from the 18x his re-sent INVITE draws or the
later one (`unrung_callee_after_a_loss.rs`);
a replicated re-INVITE round gives up at its INVITE bound
(`reinvite_round_gives_up_after_takeover.rs`, the departure cell), a round answered
2xx and awaiting its ACK is a transaction too — the copy resumes the 2xx's ladder,
which nobody else repeats once the caller heard a 100 (RFC 3261 §13.3.1.4;
`reinvite_server_side_at_the_takeover.rs`, the departure cell) — and a message that
arrives afterwards finds the copy live (`reinvite_answer_failover.rs`, the departure
cell). A takeover copy's self-release is a turn of its own call's queue, so the turns
of the messages that cleared its last transactions run first (ADR-0010 X2) and none of
them takes the call over again (`reinvite_round_not_yet_replicated.rs`); a copy with
no transaction left is shed before a timer of its own runs, so a deadline its primary
keeps — the give-up of a 2xx ladder the primary's copy discharged — is not kept twice
(`answer_lost_with_primary_no_answer.rs`, the cell where the ACK reaches the reclaimed
copy first).

The sweep has two halves. The **takeover half** (the calls above, an undecided one
included, D4) runs on either trigger. The **discharge half** (D8's discharge of an
ended Element and of a `Terminating` call with nothing left to serve, ADR-0055 §5) runs
on a departure only: a peer read dead may live behind a partition and discharge those
calls itself (user ruling). A copy taken over on a verdict that ends while its peer is still a member
defers its CDR (ADR-0020 X3), and the departure's sweep discharges it. The limiter half
of the discharge runs on the verdict too (D8). A call already
live here when the departure's sweep runs is left as it is. A primary that comes back
from the partition meets the copies through D3's forward guard, D7's stand-down and
ADR-0055 §7's containment, as it meets a reactive takeover.

### D3. A new call is written to its backup at its birth

The INVITE's turn flushes
the call it creates, when the call has a backup, before the decision is asked for;
the decision turn's write supersedes it — `(1,0)` then `(2,0)`, a forward
write the backup applies — and a fast decision's two writes fold into one changelog
entry, as every write of one call does (`repl/tests.rs`,
`update_compacts_and_moves_counter_forward`). The replica lands one stream hop after
the caller's 100, before the decision answers (`new_call_replication_window.rs`).

### D4. An undecided call materialised with no message has its decision asked again

A call the departure sweep or a confirmed dead verdict takes over, or that its own node
reclaims after a restart (the bulk reclaim and the straggler reclaim), carries no
message to serve. One still waiting on its first routing decision — live, the caller
unanswered, no decision applied, no attempt, no leg dialled — has that decision asked
again on a turn of the call's own (user ruling): the initial consult runs on the
materialised call, its caller's INVITE rebuilt from the record, and the caller is
answered through the INVITE server transaction the materialisation seeded. The
re-ask has a setup budget of its own from its notice (ADR-0022 X1), and a start bound
counted from the INVITE's receipt the record states (`Call::received_at`, ADR-0070): a
re-ask that starts past it asks nothing and refuses the caller the bare 503, as the node
cannot tell whether her 100 left. The
backend may be asked twice and the callee dialled twice; the backend is stateless
(ADR-0055 §1). One owner acts on the answer (D7): a takeover copy whose primary wrote
the call since the copy was made — a returning primary's reclaim, which asks the
decision itself — asks nothing, and applies no answer that returns after that write.
A call whose caller CANCELed the setup during its consult (`Call::setup_cancelled`,
written by the consulting turn before her CANCEL's answers leave, ADR-0055 §3) ends
under her cancel with nothing on the wire (`setup_cancelled_during_its_decision.rs`,
a kill at each sub-point after the CANCEL). When the caller's INVITE branch is
already another call's transaction on this node — its retransmission placed here as a
call of its own — the undecided call ends with nothing on the wire; when the
transaction layer cannot be asked, nothing is settled. A node whose endpoint left the
slice asks nothing and refuses the caller 503, with no Retry-After (D6)
(`undecided_call_settled_on_departure.rs`, `router/departure/tests.rs`).

### D5. A final for a round the record lost is acknowledged and ends the call

An
INVITE final on a confirmed dialog whose CSeq is above the last the record sent on that
dialog, with no relay pending for it, answers a round the record lost
(`evidence-final`, ADR-0055 §4). The dialog's sequence is raised to the round's first, so no later
request reuses a number the peer saw (§12.2.1.1), and the round becomes the dialog's
INVITE transaction. A 2xx is ACKed end to end, an offer it makes answered with every
stream rejected (RFC 3264 §6), the ACK retained so a repeat is re-ACKed (§13.2.2.4); a
non-2xx is ACKed hop by hop on the response's own branch, built from the dialog's
remote target and route set where the INVITE went (§17.1.1.3), the ACK retained too so
a repeat is re-ACKed (`re-ack-evidence`, §17.1.1.2). Then the call ends with a BYE on
every leg. Once the call is ended, a later copy of the final finds a terminal record
and takes nothing over: one takeover per lost round
(`reinvite_round_not_yet_replicated.rs`, `b2bua-core/tests/it/evidence_rules.rs`). The
failure rule for a dialled leg matches only a leg still dialling: a non-2xx on a
confirmed leg is never read as the leg failing.

### D6. A node that left the slice applies no decision

A decision that returns to a
node whose own endpoint left the slice (ADR-0031 D6: the latch moves on to `absent` when
a `terminating` endpoint then leaves) is not applied: the callee is never dialled for
a call its backups took over. The node refuses the caller 503, with no Retry-After, on
the transaction it holds — its backup may hold no replica to answer from
(`undecided_call_settled_on_departure.rs`, the no-replica cell and the
replacement-decision cell). A node still in the slice — draining in ADR-0031 case 1 —
applies its decisions.

### D7. A returning primary takes its swept calls back

A node that reclaims one of
its own calls with an INVITE in flight, or one its backup wrote as the call's acting
owner (its `b` past zero), in the bulk reclaim or a straggler reclaim, writes it once:
one `p` increment, recording that the node serves the call again. A copy taken over on
a verdict or by a message stays resident while its transactions last, timers armed,
after the call went quiet, so the write reaches it too
(`swept_call_primary_returns.rs`, the node-down cell). A quiet call the backup never
wrote has no copy and is not written, so the reclaim of a large partition stays
write-free for it. On the backup that write is a forward flush. Applied to the Element of a call the
backup serves as a takeover copy, on the stream's tail or inside a bootstrap scan of
the returned node, it is handed to the router with its body; so is an applied forward
delete of the call, with the incarnation it names. The puller reads the router's live
takeover marks first, so no other call's write reaches the router. The router queues
the copy's **stand-down** as a turn of the call's own queue, so a message already
queued for the copy is served first (ADR-0010 X2). Under the per-call lock the copy
stands down when:

- the primary's body is the same call and **covers every write the copy made**: its
  `b` is at or past the copy's live `b`, the copy stands ahead of it on no re-INVITE
  round (`call::helpers::round_ahead`), and it holds every request whose final only the
  copy sees: each round the copy relayed itself and holds open (an answered round's final
  is taken and its ACK follows the route set), as the
  same transaction or behind a later one (`call::helpers::holds_rounds_of`, read from
  the transactions, never from a sequence a refusal raised), and each other request the
  copy relayed itself, as the same relay (`call::helpers::holds_relays_of`;
  `PendingRequest::relayed_by` names the relaying node). A relay the copy holds as the
  primary's own returns its final to the primary and pins nothing. Nor does the copy's
  own keepalive probe, once the primary's body reached its CSeq and holds no other
  request there (ADR-0055 §8). Nor does a leg's
  dialling INVITE the copy sent, awaiting its final or not: its cookie names the
  call's primary (ADR-0055 §8), so once the proxy reads the primary alive the
  INVITE's responses reach the primary, which takes the INVITE's client transaction
  over from its record — seeded as every materialisation seeds a dialled INVITE
  with no final, or at the meeting that takes the copy's write carrying the dial,
  which the primary then writes once so the copy stands down — and takes its
  provisionals and final, ACKs a non-2xx, ACKs or
  BYEs a 2xx and CANCELs it as the call decides
  (`reclaim_takes_the_copys_dialled_invite.rs`). A final that reaches the copy
  while the primary is not routable is the copy's: the primary that takes the
  copy's write carrying it writes the call once, the copy stands down on that
  write, and a 2xx taken that way goes on along the copy's §13.3.1.4 ladder,
  never sent again at once. One increment
  of a copy's `b` is one write this node made as the call's acting backup; a quiet
  turn, a fold or an adopted version moves nothing. A primary reaches a `b` only by
  reading the copy's write that carries it — applied or folded into its record, or
  refused (a body behind its record, or one with no lifecycle progress its record
  lacks) and its counter adopted (ADR-0031 D3). A refused request is in no record but
  the copy's, and its final follows the copy's Via (RFC 3261 §18.2.2), so the copy
  plays on with it until its final (`round_the_primary_never_read.rs`,
  `relay_the_primary_never_read.rs`, `ending_crossing_a_round.rs`;
  `router/stand_down/tests.rs`). A copy that wrote
  nothing is covered by any write of its primary. The returning node's recovery pulls
  the copy's writes before it reclaims, so its reclaim write covers them; it makes that
  write before it is routable, its calls parked until then (ADR-0055 §8). A copy's write,
  its ending included, that lands after the reclaim read the body refuses the reclaim
  write (`store/own_record.rs`), which then asks for the turn that meets it; or
- the primary deleted the call (the same incarnation, or one the delete does not name),
  and the copy holds no request, its keepalive probe apart, whose final only it sees.

The rule is read at the turn, not at the apply: the copy may have written again in
between. Standing down releases the copy local-only: its timers are cancelled, nothing
is written, no CDR (ADR-0020 X3). Its transactions are **relinquished**, deleted with
nothing sent, rather than orphaned (ADR-0034). They are images of the primary's own,
so an orphan's ACK and BYE would end the dialog the primary holds, and every request
the copy sent carries the route cookie naming the primary: the responses to a leg's
dialling INVITE reach the primary once the proxy reads it alive, and any other
response follows its Via to the backup, which relays it to the primary it hears
(`stood_down_round.rs`: a copy taken over behind a two-plane partition stands down in
the middle of a re-INVITE round it relayed; the callee's 200 is relayed and the round
completes). Any
other copy plays on and self-releases at quiescence, and a refused flush folds as
before (ADR-0031 D3). A CANCEL the primary's copy records on a leg's dialling INVITE
the copy sent leaves the primary, which holds that INVITE's client transaction
(RFC 3261 §9.1); a copy that plays on sends none
(`reclaim_takes_the_copys_dialled_invite.rs`, the transfer-target cells). A
non-2xx final to a leg's dialling INVITE that reaches the primary while it
holds no client transaction of it — the copies of a split each dialled and
ended their own — is ACKed there from its via-extension (ADR-0055 §12;
`router/unheld_final_tests.rs`).

One owner acts on an outside service's answer. A copy awaiting the answer to a request
the primary's reclaim write awaits too is covered by that write on that request: it stands down, an answer reaching
it afterwards takes nothing over (ADR-0039 decision 5), and the primary alone acts on
the answer, the backend possibly asked twice. A primary that takes the copy's write
carrying a dialled INVITE's final the copy took sends again each request that write
awaits and its own record did not: the copy stands down on the primary's write, and
the primary is the one owner of those answers (`reclaim_takes_the_copys_consult.rs`).
A copy that wrote the call behind the read of a primary restarted in place meets no
reclaim write that covers it: it plays on beside the armed primary until the primary's
next write, and each acts on the answer to its own request (ADR-0055 §7).

**An unanswered teardown never ends an answered call.** Both replication gates order
two bodies of one call the same way (`call::helpers::lifecycle_behind`): the answer
ranks first, so an answered body is never behind an unanswered one however far toward
its end the unanswered one went, and between bodies alike on the answer the one less
far toward its end is behind; between bodies alike on both, the one holding unfinished a
re-INVITE round the other saw end, or lacking one the other opened (ADR-0031, "a
re-INVITE round is a third chain").

- **Reverse.** A backup's `p` may be one it adopted without the body that carried it,
  so the live-map fold of a reverse flush takes the vector's verdict (`p` unchanged,
  `b` advanced) only for a body not behind the primary's and not marked as adopted
  (ADR-0031, "an adopted counter is not the body it counts"); any other body folds
  through its lifecycle or round progress alone (`router/reclaim/tests.rs`,
  `adopted_counter_reverse_fold.rs`).
- **Forward.** While the vector is split, a forward `Put` behind the Element is a
  branch and is refused (ADR-0031 D3); an answered body is not behind an Element
  holding a copy's ending of a call it never saw answered, so the authority's answer
  replaces that Element. At the Element's own `(p,b)` — the authority adopted the
  copy's `b` when it refused the copy's ending and republished its own call at that
  version — the frame is no re-delivery: it applies, and the Element heals
  (`swept_call_answered_inside_the_lag.rs`, the cut-stream cell and the node-dies
  cell). The refusal stays where it is owed: a backup that answered a call its
  primary never saw answered keeps its answered Element against the primary's
  unanswered teardown (`forward_flush_never_regresses_backup_progress.rs`), and one
  that answered and then ended the call keeps its ending against the primary's
  earlier answer (`repl/puller/tests.rs`, the split-Element cell).
- **Adoption.** A backup's write of a version it adopted never lands over the same
  call held at that version or past it: the primary may have refused the copy's
  write, adopted its `b` and republished its own call at that version first, and
  the Element keeps it (`router/reclaim/tests.rs`,
  `a_backups_adoption_never_overwrites_the_primarys_body_at_the_adopted_version`).

The cells are in `swept_call_primary_returns.rs`. The callee stays silent and the
returned primary alone CANCELs it, ACKs its 487 and refuses the caller 480. The callee
answers at the returned node. The reclaim reaches the backup inside a bootstrap scan.
The copy wrote before the return and stands down on the covering reclaim; then the
callee answers, stays silent, or refuses, or the caller CANCELs at the returned node:
one final, one node ending it. The callee refuses at the node, which deletes the call
before the backup reads anything of it: the copy stands down on the delete. Two
guards: the callee answers at the backup while the node is down, or before it is
routable. In `answer_lost_with_primary_no_answer.rs`, the cell where the ACK reaches
the reclaimed copy first, a 2xx reaches the backup after the stand-down.

### D8. A call whose primary has departed is discharged by its backup, once

A
primary is departed for a node that pulled it, then parked it when it left the
membership set (D1), until it rejoins. A takeover copy that reaches `Terminated` while
the call's primary is departed discharges the call as a primary does: it writes the
CDR, releases the limiter key and deletes the call, the delete propagating as any
write of the copy. There is no primary to defer to, and after a scale-down none
returns. A copy whose primary is still a member, or was never seen, defers as ADR-0020
X3 states (`router/departure/tests.rs`; `repl/departed_tests.rs` pins which peers have
departed; `outbound_invite_after_the_departure.rs`, the scale-down cell of
`undecided_call_settled_on_departure.rs` and the transparent matrix's `stay_dead`
cells measure the discharge).

The departure sweep (D2) discharges, the same way and once, every ended Element of
the departed peer: a copy here ended the call and deferred it while the peer was a
member, and the peer left without reconciling it
(`deferred_end_of_a_departed_primary.rs`, its limiter cell counting the release).

**The limiter key of a deferred end leaves at the verdict, its CDR at the departure** (or
at the replica's TTL, below).
A peer reads dead here from a dead verdict that acted (D1) until a frame from it
arrives, or until this node's Backup puller from it is another run than the one the
verdict was confirmed on: the peer left the set and came back, or its endpoint was bound
anew (a pod recreated under a new UID), and the new run has read nothing of the process that
holds the ordinal now (`dead_verdict::primary_read_dead`). The verdict's sweep releases the limiter key every ended call of the peer owes
(an ended Element, a `Terminating` call with nothing left to serve), and a copy that
ends a call while its primary reads dead releases the key at its end, with the wire.
Neither writes the CDR: on a misread that would be a second record (user ruling). The
release is keyed by the call (ADR-0040 decisions 1 and 3): the key is minted once per
call, a release drops that key's set only and fences it for one lease, so the
departure's, the reclaim's or the reap's release of the same call frees nothing more.
A live primary behind a partition that confirms the misread still holds its copy of the
ended call: its refreshes meet the fence for one lease, then re-register the set until
its reconcile of the copy's end writes the one CDR and releases the key. No other
call's hold is taken; the ended call counts again at most from the fence's lapse to
that reconcile, as it counted throughout before the verdict released it
(`limiter_release_at_the_verdict.rs`; its unconfirmed cell releases nothing).

**A deferred end of a peer lost whole is discharged at the replica's TTL.** A node lost
whole leaves its pod object, so its endpoint reads not ready and it never departs. When
the replica of an ended Element reaches its TTL while its peer still reads dead here (no
frame from it from the verdict to the reap) and its endpoint reads not ready at the
reap's instant, the reap discharges it as the departure sweep does: its CDR written,
nothing sent, its key released again for nothing (`replica_of_a_lost_member.rs`, the
cell of a call ended during the loss). Either condition alone leaves the eviction, CDR
lost (see Residuals): a peer heard since its verdict, or reading ready, may still
reconcile the end. The reap reads the same two conditions for a quiet call's replica
(ADR-0055 §5; the cells there of a primary that reads ready, of one heard after its
verdict, and of one replaced before the TTL).

A node of the departed ordinal that applies the backup's delete on its reclaim stream
while it holds the call live — the departed process itself, still running (ADR-0031
case 3b), or a replacement that reclaimed the call before the backup saw it rejoin —
drops that live copy local-only: timers cancelled, transactions relinquished, nothing
sent, no CDR (`router/dropped_on_delete.rs`). Only a delete naming the live call's
incarnation drops it, and only a backup's delete rides up as the notice; a primary's
forward delete keeps its D7 meaning (`discharged_call_dropped_by_its_primary.rs`, both
cells; `router/dropped_on_delete/tests.rs`; `repl/puller/tests.rs`). The reap of a
peer read dead sends no such delete for a replacement the backup lists, which starts
another puller run; a primary restarted in its pod is a residual (see Residuals). A node that
rejoins after the delete finds the call deleted and reclaims nothing of it (the
transparent matrix's `*__bye_*__kill__reboot*` cells;
`fault_primitives.rs::crash_stops_every_frame_and_datagram_from_the_node`). Each way
the call has one CDR.

## Residuals

- **A death no proxy reads dead stays reactive.** A proxy with no cluster key tells no
  verdict: a message takes the call over (`inflight_resend.rs`, `prack_takeover.rs`, each
  on a proxy that tells no verdict; `death_on_a_live_node.rs`, the no-key
  cell). An undecided call there is taken over by a message (the CANCEL cell of
  `undecided_call_settled_on_departure.rs`), and a restarted node asks its own
  undecided calls' decisions again on its reclaim (the restart cell there). A process
  the proxy never read `Alive` draws no verdict: one that dies again after it reclaimed
  its calls, its copies stood down, and before it answered a probe `200`, leaves them to a
  message or the departure (`death_on_a_live_node.rs`, the cell of a second
  death before the proxy read it alive). One that answered first, its endpoint ready or
  not, is read dead by the probe (`no_worker_reads_ready.rs`, the crash loop cell).
- **A primary read dead while it lives.** A flap or a partition between the proxy and
  the primary alone takes nothing over, the stream open or reconnecting: the backup
  relays what the proxy routes to it, and nothing is dialled, asked or relayed twice (`cancel_and_retransmission_follow_a_live_hop.rs`, the
  cells that tell the verdict; `live_primary_read_dead.rs`, a flap;
  `verdict_meets_a_down_stream.rs`). A verdict that meets a partition between the two
  workers too, the backup's connect refused or unanswered, takes over the calls with
  work in flight while the primary may still serve them, so the callee may get the
  dialled INVITE twice and an outside service the request twice
  (`read_dead_primary_taken_over.rs`, the silent-host cell, confirmed by its partition).
- **A sweep stopped by a write, then a second death.** The sweep stops at the restarted
  process's first write; if that process dies after it, the calls past the stop are left to
  a message, a later verdict, the next restart's reclaim or the departure.
- **A confirmation that read no generation.** A connect that fails on a puller with no frame
  heard yet names none (`generation: None`), so nothing stops that sweep: a reclaim write
  landing during it can still reach a copy read after it.
- **A peer that goes silent** is confirmed once its stream is left at the pullers'
  idle bound (2 s after its last frame, `B2BUA_REPL_IDLE_TIMEOUT_MS`; ADR-0045) and the
  one connect fails: at once when the path to it refuses connects
  (`read_dead_primary_taken_over.rs`, the silent-host cell), one connect bound later
  when its host answers nothing (`B2BUA_REPL_CONNECT_TIMEOUT_MS`, 2 s;
  `verdict_meets_a_down_stream.rs`, the unanswering-host cell). The connect resolves the
  peer's address first, within the lookup bound (`B2BUA_REPL_LOOKUP_TIMEOUT_MS`, 2 s),
  and a process frozen behind a kernel that still takes the connect sends no frame, its
  stream left at the idle bound again (`repl/verdict_confirmation_tests.rs`). The idle
  bound is below the shortest verdict (checked at render), so a node lost whole has its
  stream left before the verdict and is taken over at most lookup + connect after it,
  4 s by default. A frozen process whose kernel takes the puller's reconnects may have a
  stream open at the verdict: idle + lookup + connect + idle, 8 s. A live peer whose stream stalls
  longer than the idle bound is pulled again from its watermark.
- **A refuted verdict is spent until the worker answers.** The proxy tells one notice per
  health change; a primary read dead that sends one frame on the backup's reconnect
  and then dies, answering no probe in between, is not taken over proactively. Its calls
  are taken over by a message (the reactive path), at a later verdict on another health
  change (`live_primary_read_dead.rs`, the second verdict), or at its departure.
  A stalled loop goes the first way: the probe's verdict is refuted on its heartbeats, the
  flip of its endpoint comes while the proxy reads it dead and tells nothing, whichever side
  of the flip the process exits on (ADR-0033 §4); its restart's reclaim serves its calls
  (`stalled_worker_exits.rs`).
- **A split healing on both planes at once.** The partitioned primary's ladders (its
  480's Timer G repeats, its CANCEL) reach the parties until its own pull reconnects
  and it learns the takeover; the parties draw 481s and hop-ACKs. Judged as a split:
  leaks, cleanup and the CDR count (`forward_flush_never_regresses_backup_progress.rs`,
  the cells healing after the copy shed; its live Put cell heals the SIP plane once both
  workers pulled each other again).
- **The creation write lands one stream hop after the 100.** A death inside that
  hop leaves no replica (`new_call_replication_window.rs` measures it).
- **A route applied before its write replicated.** A node that dies after dialling
  the callee and before the routed call reached its backup leaves the backup an
  undecided call: the backup asks the decision again and dials the callee a second
  time, while the INVITE the dead node sent rings on, CANCELled by no one
  (`undecided_call_settled_on_departure.rs`, the route-not-replicated cell).
- **The caller's re-INVITE of a lost round gets no final.** Its transaction existed
  only on the dead node (§17.1.3); the BYE ends its dialog instead
  (`reinvite_round_not_yet_replicated.rs`). Answering it would need the 100 held on
  a synchronous replication, which ADR-0014 rejects.
- **A removed node superseded by its replacement.** A removed node whose ordinal is
  bound to its replacement answers nothing, nor writes a CDR (ADR-0055 §6,
  `undecided_call_settled_on_departure.rs`, the replacement-decision cell).
- **A returning primary's reclaim inside the copy's decision.** At `applied`, the
  copy's re-asked answer can apply in the one replication hop between the returning
  primary's reclaim write and its arrival at the copy; both nodes then dial the
  callee, and the responses to the copy's INVITE reach the primary (D7, ADR-0055
  §8), which holds no transaction of it. A non-2xx is ACKed there from its
  via-extension (ADR-0055 §12). A 2xx on a leg the primary's record lacks is
  evidence (ADR-0055 §4): it is ACKed and BYEd from its via-extension and the
  call ends (`router/evidence_gate_tests.rs`). A 2xx on a leg id the
  primary's own dial holds, under tags that name no dialog of it, is ACKed
  and its dialog BYEd from its via-extension, and the call goes on
  (`router/unheld_final_tests.rs`).
- **A returning node's answer inside the replication lag of the deadline.** The
  copy's ring deadline fires before the returned node's reclaim and answer reach the
  backup: the copy CANCELs the callee after its answer and refuses the caller 480
  after its 200, repeated to Timer H (`swept_call_answered_inside_the_lag.rs`).
- **A retransmission placed as a call of its own.** The departed call it duplicates is
  settled off the wire but still discharged, with a CDR, by the backup (D8)
  (`undecided_call_settled_on_departure.rs`, the retransmission cell).
- **A primary that neither returns nor leaves the set loses the CDRs its backup
  deferred to it, unless the reap finds it read dead here and not ready.** A copy that
  ends a call while its primary is a member defers (ADR-0020 X3); with no departure the
  sweep never runs, and the ended Element of a primary that reads ready at the reap, was
  heard since its verdict, or was read dead by no verdict here is reaped past its TTL,
  CDR lost (`call_terminate_on_backup.rs`, C4 and C5).
- **A primary alive and cut from its backup from its verdict to the reap, its endpoint
  not ready at the reap's instant,** is taken for lost whole: the reap writes a second
  CDR for a deferred end the primary may have reconciled, and at the heal the backup's
  propagated delete drops whatever the primary still holds live
  (`router/dropped_on_delete.rs`).
- **A primary restarted in its pod, same UID and address, not ready while it starts.**
  Its Backup puller here is the same run, so its verdict stands until the reconnected
  stream reads its first frame. A call its reclaim makes live, whose replica here
  reaches its TTL in that window (a reconnect: backoff and connect, a few seconds), is
  discharged by the reap with a CDR, and the delete drops the live copy there
  (`router/dropped_on_delete.rs`); the call's next request gets 481. No cell. A pod
  recreated under a new UID, or a return to the set, starts another run, which clears
  the verdict (`replica_of_a_lost_member.rs`, the cell of a primary replaced before the
  TTL).
- **A primary that reconciled a deferred end and departed before its delete landed.**
  The primary wrote the CDR and sent its delete; the departure parks both of the
  backup's flows at once, so the delete never lands, and the sweep discharges the
  Element again: two CDRs. The window runs from the copy's flush to the park, about two
  replication polls. A departed primary still running keeps pulling the backup, so it
  can reconcile a deferral after the sweep ran, with the same outcome. The Element
  keeps no trace of the primary's discharge once the delete is cut, so the backup
  cannot tell the two apart; reading the peer's last applied position instead trades
  the duplicate for a lost CDR
  (`deferred_end_of_a_departed_primary.rs`, the reconciled-then-departed cell).
- **Flush bodies are not bounded by bytes.** A forward write applied to a live takeover
  copy and a refused forward or reverse flush ride up with their record body: through
  the router's command channel, then into the call's turn queue as a notice carrying a
  copy of the body. Neither bounds bytes, and a call's queue always takes an internal
  event. Each body is at most one record (`B2BUA_CAP_RECORD_BYTES`), one per forward
  write on a takeover copy, so a router or a call whose turns run slower than the
  primary writes holds one record per write queued. A refused copy a puller holds until
  its batch is read whole is one per call the store holds; the readmission gate holds
  every refused reverse flush that arrives while the endpoint does not read ready.
