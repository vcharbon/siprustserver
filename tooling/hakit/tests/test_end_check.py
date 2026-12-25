"""The end of the run: once every trace outlived its reap, each gauge of the
profile's `end_check` reads 0 on every pod its selector names; a pod holding
more, or reporting nothing, is a finding, unless the gauge exempts a pod
faulted just before the read."""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path

from kit import T0, record
from rundir import CONTENT, SCHEMAS, kill, run_dir

from hakit import jsonval as jv
from hakit.end_check import collect, healed_at
from hakit.executor import Call, FakeExecutor, HttpResult, ProcResult
from hakit.jsonval import Json
from hakit.lab import lab_from_env
from hakit.profile import EndCheck, ZeroGauge
from hakit.summary import render
from hakit.verdict import compute
from hakit.vm import VictoriaMetrics

AT = T0 + 100_000
HEALED = AT + 5_000  # the kill's last phase
END: Json = {
    "wait_s": 600,
    "zero": [
        {"metric": "sut_active_calls", "pods": "app=w"},
        {"metric": "sut_limiter_calls", "pods": "app=lim", "exempt_faulted_s": 250},
    ],
}


def gauge(metric: str, pods: dict[str, float], expected: list[str] | None = None, exempt_s: float | None = None) -> Json:
    g: Json = {"metric": metric, "selector": "app=x", "pods": pods, "expected": sorted(pods) if expected is None else expected}
    if exempt_s is not None:
        g["exempt_faulted_s"] = exempt_s
    return g


def ended(tmp_path: Path, gauges: list[Json], targets: str = "", read_at_ms: int = T0 + 900_000) -> Json:
    d = run_dir(tmp_path, [record("ok", AT + 1_000)], calls=1, events=kill(1, AT), profile={"end_check": END})
    if targets:
        t = d / "events" / "001-kill_worker" / "kill_worker"
        t.mkdir(parents=True)
        (t / "targets").write_text(targets)
    (d / "end-check.json").write_text(json.dumps({"read_at_ms": read_at_ms, "gauges": gauges}))
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    return v


def test_every_pod_at_zero_passes(tmp_path: Path) -> None:
    v = ended(tmp_path, [gauge("sut_active_calls", {"w-0": 0.0, "w-1": 0.0}), gauge("sut_limiter_calls", {"lim-0": 0.0}, exempt_s=250)])
    assert (v["status"], jv.obj(v, "end_check")["findings"]) == ("pass", 0)
    assert "- `sut_active_calls`: 0 on every pod" in render(v)


def test_a_pod_still_holding_a_call_is_a_finding(tmp_path: Path) -> None:
    v = ended(tmp_path, [gauge("sut_active_calls", {"w-0": 0.0, "w-1": 2.0})])
    (g,) = jv.objs(jv.obj(v, "end_check"), "gauges")
    assert g["held"] == [{"pod": "w-1", "value": 2.0, "exempt": False}]
    assert v["status"] == "fail"
    assert "- end of the run: `sut_active_calls`: w-1 2 — FINDING" in render(v)


def test_a_pod_faulted_just_before_the_read_is_exempt_where_its_gauge_says_so(tmp_path: Path) -> None:
    gauges = [gauge("sut_limiter_calls", {"lim-0": 1.0}, exempt_s=250), gauge("sut_active_calls", {"lim-0": 1.0})]
    v = ended(tmp_path, gauges, targets="lim-0 uid-1 node-a\n", read_at_ms=HEALED + 200_000)
    first, second = jv.objs(jv.obj(v, "end_check"), "gauges")
    assert (first["finding"], second["finding"]) == (False, True)
    assert "lim-0 1 (faulted, exempt)" in render(v)


def test_a_pod_faulted_long_before_the_read_and_still_holding_is_a_finding(tmp_path: Path) -> None:
    """Its lease and its repair are long over: what it holds is a leak."""
    v = ended(tmp_path, [gauge("sut_limiter_calls", {"lim-0": 1.0}, exempt_s=250)], "lim-0 uid-1 node-a\n", HEALED + 3 * 3_600_000)
    (g,) = jv.objs(jv.obj(v, "end_check"), "gauges")
    assert (g["held"], g["finding"]) == ([{"pod": "lim-0", "value": 1.0, "exempt": False}], True)


def test_a_pod_never_faulted_is_never_exempt(tmp_path: Path) -> None:
    v = ended(tmp_path, [gauge("sut_limiter_calls", {"lim-1": 1.0}, exempt_s=250)], "lim-0 uid-1 node-a\n", HEALED + 1_000)
    assert jv.obj(v, "end_check")["findings"] == 1


def test_a_pod_of_the_selector_with_no_series_is_a_finding(tmp_path: Path) -> None:
    """A worker that stopped reporting proves nothing at 0 on the others."""
    v = ended(tmp_path, [gauge("sut_active_calls", {"w-0": 0.0}, expected=["w-0", "w-1"])])
    (g,) = jv.objs(jv.obj(v, "end_check"), "gauges")
    assert (g["absent"], g["finding"], v["status"]) == (["w-1"], True, "fail")


def test_a_gauge_with_no_series_or_unread_proves_nothing_and_is_a_finding(tmp_path: Path) -> None:
    unread: Json = {"metric": "sut_limiter_calls", "selector": "app=lim", "error": "VictoriaMetrics did not answer"}
    v = ended(tmp_path, [gauge("sut_active_calls", {}, expected=[]), unread])
    assert jv.obj(v, "end_check")["findings"] == 2


def pods_of(selector: str) -> list[str]:
    return {"app=w": ["w-0", "w-1"], "app=lim": ["lim-0"]}[selector]


def lab_rule(call: Call) -> ProcResult | HttpResult | None:
    """The API server lists each selector's pods; VictoriaMetrics answers
    each gauge's last sample at the asked instant, on w-0 alone."""
    if call.kind == "run" and call.argv[:1] == ["kubectl"]:
        selector = call.argv[call.argv.index("-l") + 1]
        items = [{"metadata": {"name": p}} for p in pods_of(selector)]
        return ProcResult(0, json.dumps({"items": items}), "")
    if call.kind == "http" and "/api/v1/query" in call.url:
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(call.url).query)
        assert float(q["time"][0]) == 1000, "read at the instant asked"
        return HttpResult(200, '{"data":{"result":[{"metric":{"pod":"w-0"},"value":[0,"3"]}]}}')
    return None


def test_collect_keeps_each_gauge_per_pod_and_the_pods_expected(tmp_path: Path) -> None:
    ex = FakeExecutor([lab_rule])
    spec = EndCheck(600, [ZeroGauge("sut_active_calls", "app=w"), ZeroGauge("sut_limiter_calls", "app=lim", 250)])
    collect(spec, VictoriaMetrics(ex, "http://vm"), lab_from_env({}), ex, tmp_path, 1_000_000)
    doc = json.loads((tmp_path / "end-check.json").read_text())
    assert doc["read_at_ms"] == 1_000_000
    assert [(g["metric"], g["pods"], g["expected"], g.get("exempt_faulted_s")) for g in doc["gauges"]] == [
        ("sut_active_calls", {"w-0": 3.0}, ["w-0", "w-1"], None),
        ("sut_limiter_calls", {"w-0": 3.0}, ["lim-0"], 250),
    ]


def test_a_pod_is_faulted_until_the_last_phase_of_the_incident_that_targeted_it(tmp_path: Path) -> None:
    d = run_dir(tmp_path, [record("ok", AT + 1_000)], calls=1, events=[*kill(1, AT), *kill(2, AT + 600_000)])
    for ev, pod in [("001-kill_worker", "w-1"), ("002-kill_worker", "w-0")]:
        (d / "events" / ev / "kill_worker").mkdir(parents=True)
        (d / "events" / ev / "kill_worker" / "targets").write_text(f"{pod} uid node\n")
    assert healed_at(d) == {"w-1": HEALED, "w-0": HEALED + 600_000}


def test_the_profile_schema_takes_the_end_check() -> None:
    raw = {**CONTENT.profiles["kill-worker-smoke"].raw, "end_check": END}
    assert SCHEMAS.errors("profile.v1", raw) == []
    assert SCHEMAS.errors("profile.v1", {**raw, "end_check": {"wait_s": 1, "zero": []}}) != []
    assert SCHEMAS.errors("profile.v1", {**raw, "end_check": {"wait_s": 1, "zero": [{"metric": "sut_active_calls"}]}}) != []
