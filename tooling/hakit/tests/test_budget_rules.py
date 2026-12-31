"""The base content keeps the spike rule (ADR-0049 §2.11): a refusal (503) is
budgeted only in the window of an incident that models a loop or a flood,
never for a spike or any fault; also in the window of a front proxy cut off
its workers or a plane (ADR-0056 §3), of a worker without the CPU its load
needs (ADR-0050 §9), and of a worker crash, the fast failure the HA
guarantee's R6 gives a new call whose primary died before its backup held it
(docs/guide/ha.md). Over TCP and TLS, also where a front proxy is lost: a call
to a peer that has no connection back yet is refused at once (ADR-0090)."""

from __future__ import annotations

from rundir import CONTENT

from hakit.schedule import plan

# The base's incidents that model catastrophic load.
FLOODS = {"abuse"}
# The base's incidents that cut a front proxy off its workers or a plane: a
# proxy reading no worker alive answers the bare 503 until its node's routes
# are withdrawn (ADR-0056 §3).
CUTS = {"cut_proxy_workers", "blip_proxy_workers", "cut_external_plane", "backend_outage"}
# The base's events that leave a worker without the CPU its load needs,
# `cpu_starve` alone or under a spike: it refuses new calls with the bare 503
# (ADR-0050 §9).
STARVED = {"cpu_starve", "spike"}
# The base's incidents that crash a worker: its backup answers a bare 503 to
# a retransmitted new INVITE it holds no record of (R6).
CRASHES = {"kill_worker", "kill_worker_held", "force_delete"}
# The base's incidents that lose a front proxy, with the connections it holds.
PROXIES_LOST = {"kill_proxy", "proxy_rollout", "node_stop"}


def test_a_503_is_budgeted_only_for_a_loop_a_flood_or_a_crash() -> None:
    for profile in CONTENT.profiles.values():
        for ev in plan(profile, CONTENT.incidents):
            budget = CONTENT.budgets[ev.spec.budget]
            allowances = budget.setup_failed + budget.unexpected_ending
            incidents = set(ev.spec.incidents)
            if any(a.code == 503 for a in allowances):
                refuses = incidents <= FLOODS | CUTS | CRASHES or ("cpu_starve" in incidents and incidents <= STARVED)
                refuses = refuses or (budget.quiet is not None and incidents <= PROXIES_LOST)
                assert refuses, f"{profile.name} {ev.event_id}: budget {budget.name} allows a 503"
