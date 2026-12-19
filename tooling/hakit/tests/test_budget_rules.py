"""The base content keeps the spike rule (ADR-0049 §2.11): an overload refusal
(503) is budgeted only in the window of an incident that models a loop or a
flood, never for a spike or any fault; a 503 with a Retry-After also in the
window of a front proxy cut off its workers or a plane (ADR-0056 §3), and of
a worker without the CPU its load needs (ADR-0050 §9); a bare 503 also in the
window of a worker crash, the fast failure the HA guarantee's R6 gives a new
call whose primary died before its backup held it (docs/guide/ha.md)."""

from __future__ import annotations

from rundir import CONTENT

from hakit.schedule import plan

# The base's incidents that model catastrophic load.
FLOODS = {"abuse"}
# The base's incidents that cut a front proxy off its workers or a plane: a
# proxy reading no worker alive answers 503 with a Retry-After until its
# node's routes are withdrawn (ADR-0056 §3).
CUTS = {"cut_proxy_workers", "cut_external_plane", "backend_outage"}
# The base's events that leave a worker without the CPU its load needs,
# `cpu_starve` alone or under a spike: it refuses new calls with a 503 and a
# Retry-After (ADR-0050 §9).
STARVED = {"cpu_starve", "spike"}
# The base's incidents that crash a worker: its backup answers a bare 503 to
# a retransmitted new INVITE it holds no record of (R6).
CRASHES = {"kill_worker", "kill_worker_held", "force_delete"}


def test_a_503_is_budgeted_only_for_a_loop_a_flood_or_a_crash() -> None:
    for profile in CONTENT.profiles.values():
        for ev in plan(profile, CONTENT.incidents):
            budget = CONTENT.budgets[ev.spec.budget]
            allowances = budget.setup_failed + budget.unexpected_ending
            incidents = set(ev.spec.incidents)
            if any(a.code == 503 and a.retry_after is not True for a in allowances):
                assert incidents <= FLOODS | CRASHES, f"{profile.name} {ev.event_id}: budget {budget.name} allows a 503"
            if any(a.code == 503 and a.retry_after is not False for a in allowances):
                refuses = incidents <= FLOODS | CUTS or ("cpu_starve" in incidents and incidents <= STARVED)
                assert refuses, f"{profile.name} {ev.event_id}: budget {budget.name} allows a 503"
