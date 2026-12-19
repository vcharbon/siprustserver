"""The end of the run: once every trace outlived its reap, each gauge of the
profile's `end_check` reads 0 on every pod; a pod holding more is a finding,
unless the gauge exempts the pods the run's windows targeted."""

from __future__ import annotations

import json
from pathlib import Path

from kit import T0, record
from rundir import CONTENT, SCHEMAS, kill, run_dir

from hakit import jsonval as jv
from hakit.end_check import collect, faulted_pods, query
from hakit.executor import FakeExecutor, HttpResult
from hakit.jsonval import Json
from hakit.profile import EndCheck, ZeroGauge
from hakit.summary import render
from hakit.verdict import compute
from hakit.vm import VictoriaMetrics

AT = T0 + 100_000
END: Json = {
    "wait_s": 600,
    "zero": [{"metric": "sut_active_calls"}, {"metric": "sut_limiter_calls", "exempt_faulted": True}],
}


def ended(tmp_path: Path, gauges: list[Json], targets: str = "") -> Json:
    d = run_dir(tmp_path, [record("ok", AT + 1_000)], calls=1, events=kill(1, AT), profile={"end_check": END})
    if targets:
        t = d / "events" / "001-kill_worker" / "kill_worker"
        t.mkdir(parents=True)
        (t / "targets").write_text(targets)
    (d / "end-check.json").write_text(json.dumps({"read_at_ms": T0 + 900_000, "gauges": gauges}))
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    return v


def test_every_pod_at_zero_passes(tmp_path: Path) -> None:
    v = ended(
        tmp_path,
        [
            {"metric": "sut_active_calls", "exempt_faulted": False, "pods": {"w-0": 0.0, "w-1": 0.0}},
            {"metric": "sut_limiter_calls", "exempt_faulted": True, "pods": {"lim-0": 0.0}},
        ],
    )
    assert (v["status"], jv.obj(v, "end_check")["findings"]) == ("pass", 0)
    assert "- `sut_active_calls`: 0 on every pod" in render(v)


def test_a_pod_still_holding_a_call_is_a_finding(tmp_path: Path) -> None:
    v = ended(tmp_path, [{"metric": "sut_active_calls", "exempt_faulted": False, "pods": {"w-0": 0.0, "w-1": 2.0}}])
    (g,) = jv.objs(jv.obj(v, "end_check"), "gauges")
    assert g["held"] == [{"pod": "w-1", "value": 2.0, "exempt": False}]
    assert v["status"] == "fail"
    assert "- end of the run: `sut_active_calls`: w-1 2 — FINDING" in render(v)


def test_a_faulted_pod_is_exempt_only_where_its_gauge_says_so(tmp_path: Path) -> None:
    gauges: list[Json] = [
        {"metric": "sut_limiter_calls", "exempt_faulted": True, "pods": {"lim-0": 1.0}},
        {"metric": "sut_active_calls", "exempt_faulted": False, "pods": {"lim-0": 1.0}},
    ]
    v = ended(tmp_path, gauges, targets="lim-0 uid-1 node-a\n")
    first, second = jv.objs(jv.obj(v, "end_check"), "gauges")
    assert (first["finding"], second["finding"]) == (False, True)
    assert "lim-0 1 (faulted, exempt)" in render(v)


def test_a_gauge_with_no_series_or_unread_proves_nothing_and_is_a_finding(tmp_path: Path) -> None:
    v = ended(
        tmp_path,
        [
            {"metric": "sut_active_calls", "exempt_faulted": False, "pods": {}},
            {"metric": "sut_limiter_calls", "exempt_faulted": True, "error": "VictoriaMetrics did not answer"},
        ],
    )
    assert jv.obj(v, "end_check")["findings"] == 2


def test_collect_reads_each_gauges_last_sample_per_pod(tmp_path: Path) -> None:
    urls: list[str] = []

    def rule(call: object) -> HttpResult | None:
        url = getattr(call, "url", "")
        if "/api/v1/query" not in url:
            return None
        urls.append(url)
        return HttpResult(200, '{"data":{"result":[{"metric":{"pod":"w-0"},"value":[0,"0"]}]}}')

    spec = EndCheck(600, [ZeroGauge("sut_active_calls")])
    collect(spec, VictoriaMetrics(FakeExecutor([rule]), "http://vm"), tmp_path, 1_000_000)
    doc = json.loads((tmp_path / "end-check.json").read_text())
    assert doc == {
        "read_at_ms": 1_000_000,
        "gauges": [{"metric": "sut_active_calls", "exempt_faulted": False, "pods": {"w-0": 0.0}}],
    }
    assert query("sut_active_calls") == "max by (pod) (last_over_time(sut_active_calls[120s]))"
    assert len(urls) == 1


def test_the_faulted_pods_are_every_target_of_every_incident(tmp_path: Path) -> None:
    for ev, inc, pod in [("001-a", "kill_worker", "w-1"), ("002-b", "net_delay", "w-0")]:
        (tmp_path / "events" / ev / inc).mkdir(parents=True)
        (tmp_path / "events" / ev / inc / "targets").write_text(f"{pod} uid node\n")
    assert faulted_pods(tmp_path) == {"w-0", "w-1"}


def test_the_profile_schema_takes_the_end_check() -> None:
    raw = {**CONTENT.profiles["kill-worker-smoke"].raw, "end_check": END}
    assert SCHEMAS.errors("profile.v1", raw) == []
    assert SCHEMAS.errors("profile.v1", {**raw, "end_check": {"wait_s": 1, "zero": []}}) != []
