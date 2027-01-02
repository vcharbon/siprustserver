# HA / chaos acceptance: what is a SUT bug and what is not

Triage guide for failover, chaos and endurance failures, and the HA design
invariants a fix must keep. The authority is
[ADR-0055](../adr/0055-services-are-ha-blind.md) §11; this page says where it
is enforced and how to read a failure against it.

## What an incident may cost

The guarantee is the six rules R1 to R6 of
[guide/ha.md](../guide/ha.md#the-guarantee). ADR-0055 §11 states, per
incident, what a call may be left with: the CDR count, what the parties may be
left waiting for, and the **declared windows**, the only RFC deviations an
incident may cause outside R1. Nothing else is accepted. The incidents are a
primary killed (announced to the peers, unannounced, or rebooted to reclaim
its calls), a backup killed, a split (healed or not), a replication stall then
a kill, a call with no backup then a kill, a replication cut (healed or not),
and proxies that disagree on a live primary.

Read a failure in this order:

1. **Which incident, which turn point, which sync level.** A sweep cell is named
   `<shape>/<level>/<incident>/t<k>-<point>` ([harness-layers](harness-layers.md#the-failover-sweep)).
   The sweep runs every cell at both sync levels, `applied` and `off`; a
   hand-written test runs at the level `B2BUA_REPL_SYNC` names (`applied`
   when unset) or the one it sets (`with_sync_level`). Under `applied` a turn's sub-points run `logged →
   applied → left`, so a kill at `applied` finds the write at the backup and
   none of the turn's effects on the wire; under `off`, or past the cap, they
   run `logged → left → applied` (ADR-0055 §3, §13). The turn's `Left` mark
   says why its entry left: applied, capped, at once, or its backup lost.
   A hand-written failover test states its incident in its module doc.
2. **Inside a row of the window table for that incident, open in the cell's
   tier?** Then it is accepted under the row's id, and the cell still asserts
   the outcome: no leak, full cleanup, the CDR count. The table is
   `failover-harness`'s `windows` module, one row per §11 bullet (`W-…`); a
   test strikes its incident (`FailoverHarness::strike`) and is given its
   rows. Its tier is measured: a kill, or proxies that disagree, striking a
   call backed at every turn with no cap hit, no held message the killed
   node sent at its bound before the kill, and no replication delay past
   90 % of the cap's round trip, at `applied`, is Guaranteed and opens no
   row but `W-kill-second-refusal`; any other cell at `applied` is Degraded,
   and every cell at `off` is Off. The sweep cuts no point in a narrow window: between two sends of one
   turn's effects, less than 1 ms apart with no turn starting between them,
   which leave together. `just sweep-report` counts the rows and tiers of the
   last sweep.
3. **Does the cell equal the uncut run?** A Guaranteed cell, and every cell
   of an incident that loses no worker (a replication cut, proxies that
   disagree), is compared with the same shape run with no incident
   (`sweep::uncut`): each party's transcript and the CDR disposition, with
   R1's exceptions folded, each bounded, and only after a lost primary
   for those that need one. The B2BUA's keepalive shift (exception 6) is read
   alike by the uncut comparison and the transparency oracle
   (`failover_harness::keepalive_shift`). A call whose caller heard no 100
   Trying at the kill is held to R6 instead (`sweep::new_call`).
4. **Is anything left behind?** Every failover run ends with the R3 teardown
   (`FailoverHarness::tear_down`): the limiter at zero once the calls are
   over, no set freed by its lease while a surviving copy knew the call
   ended, then, past the copy lifetime, nothing of any call on any worker.
5. **Anything else: find the case**
   ([guide/ha.md](../guide/ha.md#the-guarantee), "What is a defect").
   - One worker lost, R1's preconditions holding: a SUT defect, unless R1's
     exceptions list it. It is never weighed against no HA.
   - One worker lost outside them (beside a partition, a stall or a latency
     past R1's bound, or at sync `off`), or faults that lose no worker: a SUT
     defect when it ends worse than the same faults with no HA, R2's
     exceptions aside. Otherwise a limit of the design, which a sweep cell
     accepts by a row of the window table, through an amendment of
     ADR-0055 §11.
   - Two workers lost: the calls they shared are lost, a limit of the design.
   - What R3 forbids: a SUT defect in every case.

   A call that ends cleanly once the incident struck is a pass outside the
   Guaranteed tier (ADR-0055 §1, §4); a request
   left without its final, a dialog left open outside a lost call, a leak, or
   a CDR count outside §5 is not. A deviation no window covers is never given
   a new window, nor a departure from the uncut run a new exception, without
   an amendment of ADR-0055 §11.

On a real cluster the HA tooling attributes every impact to the incident
window it fell in and judges it against that window's budget (`tooling/hakit`,
[ADR-0049](../adr/0049-the-ha-tooling-is-a-pluggable-base.md) §3.5). An impact
outside every window is a finding.

## Known non-SUT artifact: host clock skew (endurance on a VM host)

A failed-over call whose copy fires an in-dialog keepalive OPTIONS about one
keepalive interval early (at T+10 s on a 300 s cadence, racing the failed-over
re-INVITE that triggered the takeover) is a host clock-step artifact. Each pod
anchors wall time once at start (`sip_clock::Clock::system`). When the shared
host clock steps (post-sleep drift corrected by a stepping timesyncd), pods
anchored on either side of the step diverge for good. Its symptom is
`reinvite/unexpected "got OPTIONS expected 200"`.

The SUT bounds the residual; it does not fix the host:

- **Anchors (ADR-0055 §9).** A replication `Data` frame carries
  `origin_now_ms`; the receiver keeps `skew_offset_ms`, composed across every
  hop, and a local write resets it. Every read of a copy re-anchors its
  instants once (`router::restore_hygiene::reanchor`, 1 s deadband), then
  `forget_keepalive_probes` drops the keepalive probes the copy holds and
  `sanitize_restored_timers` caps the keepalives. The `clock_wall_divergence_ms` gauge, and a warn on its rising
  edge past 500 ms, show the skew. Accuracy only: containment (§7) stays the
  correctness mechanism.
- **Infra.** Keep the host awake for whole endurance runs and use slewing
  chrony, not stepping timesyncd. `deploy/k8s/lib/host-checks.sh` `check_clock`
  warns on a WSL host.

The paused-clock harness reproduces a fixed inter-node skew
(`with_worker_clock_offset`; `failover.rs::skew_ahead_backup_no_immediate_options_at_takeover`
is the endurance twin). It cannot reproduce a host clock stepping mid-run.

## Design invariants: never reintroduce

A fix for one fault is played against a partition with both owners alive, a
slow or CPU-starved backup, and the Kubernetes API down before it is written.
The fixes refused for good are in
[guide/ha.md](../guide/ha.md#what-no-design-can-do).

- **No time-based settle or handback.** Two copies of a call are reconciled by
  containment (ADR-0055 §7), never by a timer or a settle window. A takeover
  copy is shed when the transactions it serves clear (the transaction layer's
  `CallQuiesced`, `router::quiesced::self_release_turn`) or stands down on a
  write of its primary that contains it (`router::stand_down`), never on a
  clock.
- **Keepalive smoothing lives in the bulk reclaim**
  (`router::reclaim::bulk::Arming` passes `Smoothing` to
  `sanitize_restored_timers`), never in the timer driver (ADR-0014, "Keepalive
  smoothing under the two-stream model"). Performance only: no correctness
  role, no timing assumption.
- **A discharge of a body already terminal mints no final**
  ([ADR-0022 X5](../adr/0022-initial-invite-final-response-guarantee.md)): it
  enforces with `UnansweredCaller::Leave` and sends the caller only what the
  worker composed and may not have sent (ADR-0055 §3). Only a live-serving
  funnel answers an unanswered caller (`Answer`): a final minted here would
  serve her twice.
- **Pristine reboot.** A restarted node, a backup included, comes back with
  zero live calls before reclaim; the failover harness hard-asserts it.
- **Only the paced sweep evicts expired replica bodies**
  (`router::reap_expired_replicas`, the node's `replica_reap` step). No read
  evicts one: a body evicted out of band loses its limiter release, its lost-CDR
  count or the CDR of a ghost call (ADR-0055 §5).

## References

- [ADR-0055](../adr/0055-services-are-ha-blind.md) §11: the per-incident
  acceptance and the declared windows; §5 the CDR counts; §9 the anchors
- [harness-layers.md](harness-layers.md): the failover sweep, its turn points
  and the ratchet
- [ADR-0022](../adr/0022-initial-invite-final-response-guarantee.md) X5: the
  final-response guarantee and its HA split
- [ADR-0049](../adr/0049-the-ha-tooling-is-a-pluggable-base.md) §3.5: incident
  windows and impact budgets on a real cluster
- `deploy/k8s/lib/host-checks.sh`: `check_clock` and the other pre-run checks
