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


def verdict(run: str, cps: float, windows: list[tuple[str, list[tuple[str, float] | tuple[str, float, bool]]]]) -> Json:
    """Rows `(class, count)` are findings; `(class, count, False)` allowed."""
    return {
        "run": run,
        "streams": [{"stream": "a", "start": "run", "cps": cps / 2}, {"stream": "b", "start": "run", "cps": cps / 2},
                    {"stream": "x", "start": "incident", "cps": 100}],
        "windows": [
            {"event": f"{k:03d}-{inc}", "incidents": [inc],
             "impacts": [{"class": r[0], "count": r[1], "finding": r[2] if len(r) > 2 else True} for r in rows]}
            for k, (inc, rows) in enumerate(windows, 1)
        ],
        "in_dialog": [],
    }  # fmt: skip


HA = verdict("ha", 200, [
    ("kill_worker", [("setup_failed", 100), ("recovery", 9), ("established", 0)]),
    ("kill_worker", [("setup_failed", 300), ("cdr_mismatch", 20), ("final_late", 40, False)]),
    ("pod_kill", [("call_cut", 999)]),
])  # fmt: skip
BASE = verdict("base", 32, [("kill_worker", [("setup_failed", 64), ("call_cut", 96)])])


def test_each_class_is_read_per_window_in_seconds_of_the_offered_rate() -> None:
    ha = side(HA, "kill_worker")
    assert (ha.windows, ha.cps) == (2, 200)
    assert ha.seconds == {"setup_failed": 1.0, "cdr_mismatch": 0.05, "final_late": 0.1}
    assert side(BASE, "kill_worker").seconds == {"setup_failed": 2.0, "call_cut": 3.0}


def test_the_ha_side_leaves_out_the_allowed_rows_of_r1s_exceptions() -> None:
    """A final answered on a retransmission is R1's exception 3, no loss;
    a CDR mismatch past its allowance is a loss all the same."""
    assert side(HA, "kill_worker", ha=True).seconds == {"setup_failed": 1.0, "cdr_mismatch": 0.05}


def test_each_side_reads_per_share_of_the_struck_worker() -> None:
    """One of three HA workers struck loses a third of the calls a cell of
    two loses for the same loss per struck call."""
    assert side(HA, "kill_worker", share=1 / 4).seconds["setup_failed"] == 4.0
    lines, worse = compare(side(HA, "kill_worker", share=1 / 4, ha=True), side(BASE, "kill_worker", share=1 / 2))
    assert "| setup_failed | 4.000 | 4.000 | yes |" in lines
    assert worse == 1  # cdr_mismatch


def test_an_in_dialog_impact_no_budget_took_counts_for_the_window_it_may_belong_to() -> None:
    v = {**HA, "in_dialog": [
        {"class": "call_cut", "call_id": "a", "candidate_windows": ["002-kill_worker", "003-pod_kill"]},
        {"class": "call_cut", "call_id": "b", "candidate_windows": ["003-pod_kill"]},
    ]}  # fmt: skip
    assert side(v, "kill_worker").seconds["call_cut"] == 1 / 200 / 2


def test_a_call_with_several_in_dialog_impacts_counts_once_under_its_worst_class() -> None:
    v = {**HA, "in_dialog": [
        {"class": "protocol_anomaly", "call_id": "a", "candidate_windows": ["002-kill_worker"]},
        {"class": "dialog_request_failed", "call_id": "a", "candidate_windows": ["002-kill_worker"]},
        {"class": "call_cut", "call_id": "a", "candidate_windows": ["003-pod_kill"]},
    ]}  # fmt: skip
    seconds = side(v, "kill_worker").seconds
    assert (seconds["call_cut"], "dialog_request_failed" in seconds, "protocol_anomaly" in seconds) == (1 / 200 / 2, False, False)


def test_a_class_the_ha_run_loses_more_of_is_a_finding() -> None:
    lines, worse = compare(side(HA, "kill_worker", ha=True), side(BASE, "kill_worker"))
    assert worse == 1
    assert "| cdr_mismatch | 0.050 | 0.000 | no — FINDING |" in lines
    assert "| setup_failed | 1.000 | 2.000 | yes |" in lines


def with_priority(v: Json, *priority: bool) -> Json:
    """`v` whose `run` streams, in order, are priority streams or not."""
    rows = [{"stream": s, "start": "run", "priority": p} for s, p in zip(("a", "b"), priority, strict=True)]
    return {**v, "unanswered": {"groups": [], "streams": rows}}


def test_a_side_with_no_rate_of_a_stream_kind_the_other_has_is_said_unmatched() -> None:
    """A class only one kind of call can take (an overload refusal the brake
    spares priority calls) cannot match against a side that offered none of
    that kind: the table says so under its rows."""
    ha, base = with_priority(HA, True, False), with_priority(BASE, True, True)
    lines, _ = compare(side(ha, "kill_worker", ha=True), side(base, "kill_worker"))
    assert lines[-1] == (
        "unmatched: baseline `base` offered no non-priority stream, HA `ha` did; "
        "a class only non-priority calls take reads 0 on the baseline's side"
    )
    lines, _ = compare(side(ha, "kill_worker", ha=True), side(with_priority(BASE, False, True), "kill_worker"))
    assert not any(ln.startswith("unmatched") for ln in lines)


def with_shapes(v: Json, *shapes: str) -> Json:
    """`v` whose `run` streams, in order, have the shapes given."""
    rows = [{"stream": s, "start": "run", "cps": 1, "shape": sh} for s, sh in zip(("a", "b"), shapes, strict=True)]
    return {**v, "streams": rows}


def test_a_shape_only_one_side_offered_is_said_unmatched() -> None:
    ha, base = with_shapes(HA, "plain", "transfer"), with_shapes(BASE, "plain", "plain_priority")
    lines, _ = compare(side(ha, "kill_worker", ha=True), side(base, "kill_worker"))
    assert lines[-2:] == [
        "unmatched: baseline `base` offered no stream of shape `transfer`, HA `ha` did; "
        "a class only those calls take reads 0 on the baseline's side",
        "unmatched: HA `ha` offered no stream of shape `plain_priority`, the baseline `base` did; "
        "a class only those calls take reads 0 on the HA's side",
    ]
    lines, _ = compare(side(ha, "kill_worker", ha=True), side(with_shapes(BASE, "transfer", "plain"), "kill_worker"))
    assert not any(ln.startswith("unmatched") for ln in lines)


def test_a_run_without_a_window_of_the_incident_is_unread(tmp_path: Path) -> None:
    for name, v in (("ha", HA), ("base", BASE)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "verdict.json").write_text(json.dumps(v))

    args = argparse.Namespace(
        ha_run=tmp_path / "ha", baseline_run=tmp_path / "base", incident="force_delete", ha_share=1.0, baseline_share=1.0
    )
    assert run("compare", args, {}, FakeExecutor([])) == COMPARE_EXIT
    args.incident = "kill_worker"
    assert run("compare", args, {}, FakeExecutor([])) == 1
