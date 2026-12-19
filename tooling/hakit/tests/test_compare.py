"""`hakit compare`: an incident's loss per class, in seconds of each run's
offered rate per window; the HA run losing more in a class is a finding."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from hakit.executor import FakeExecutor
from hakit.jsonval import Json
from hakit.readers.cli import COMPARE_EXIT, run
from hakit.readers.compare import compare, side


def verdict(run: str, cps: float, windows: list[tuple[str, list[tuple[str, float]]]]) -> Json:
    return {
        "run": run,
        "streams": [{"stream": "a", "start": "run", "cps": cps / 2}, {"stream": "b", "start": "run", "cps": cps / 2},
                    {"stream": "x", "start": "incident", "cps": 100}],
        "windows": [
            {"event": f"{k:03d}-{inc}", "incidents": [inc], "impacts": [{"class": c, "count": n} for c, n in rows]}
            for k, (inc, rows) in enumerate(windows, 1)
        ],
        "in_dialog": [],
    }  # fmt: skip


HA = verdict("ha", 200, [
    ("kill_worker", [("setup_failed", 100), ("recovery", 9), ("established", 0)]),
    ("kill_worker", [("setup_failed", 300), ("cdr_mismatch", 20)]),
    ("pod_kill", [("call_cut", 999)]),
])  # fmt: skip
BASE = verdict("base", 32, [("kill_worker", [("setup_failed", 64), ("call_cut", 96)])])


def test_each_class_is_read_per_window_in_seconds_of_the_offered_rate() -> None:
    ha = side(HA, "kill_worker")
    assert (ha.windows, ha.cps) == (2, 200)
    assert ha.seconds == {"setup_failed": 1.0, "cdr_mismatch": 0.05}
    assert side(BASE, "kill_worker").seconds == {"setup_failed": 2.0, "call_cut": 3.0}


def test_an_in_dialog_impact_no_budget_took_counts_for_the_window_it_may_belong_to() -> None:
    v = {**HA, "in_dialog": [
        {"class": "call_cut", "candidate_windows": ["002-kill_worker", "003-pod_kill"]},
        {"class": "call_cut", "candidate_windows": ["003-pod_kill"]},
    ]}  # fmt: skip
    assert side(v, "kill_worker").seconds["call_cut"] == 1 / 200 / 2


def test_a_class_the_ha_run_loses_more_of_is_a_finding() -> None:
    lines, worse = compare(side(HA, "kill_worker"), side(BASE, "kill_worker"))
    assert worse == 1
    assert "| cdr_mismatch | 0.050 | 0.000 | no — FINDING |" in lines
    assert "| setup_failed | 1.000 | 2.000 | yes |" in lines


def test_a_run_without_a_window_of_the_incident_is_unread(tmp_path: Path) -> None:
    for name, v in (("ha", HA), ("base", BASE)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "verdict.json").write_text(json.dumps(v))

    args = argparse.Namespace(ha_run=tmp_path / "ha", baseline_run=tmp_path / "base", incident="force_delete")
    assert run("compare", args, {}, FakeExecutor([])) == COMPARE_EXIT
    args.incident = "kill_worker"
    assert run("compare", args, {}, FakeExecutor([])) == 1
