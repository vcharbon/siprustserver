"""The tier of a window at its strike: read over the lookback up to the last
inject, Degraded when a read rose past its bound, a finding only where the
event requires Guaranteed."""

from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import Path

from kit import T0, record
from rundir import CONTENT, SCHEMAS, kill, run_dir

from hakit import jsonval as jv
from hakit.executor import FakeExecutor, HttpResult
from hakit.jsonval import Json
from hakit.model import parse_budget
from hakit.profile import parse_profile
from hakit.summary import render
from hakit.tiers import collect
from hakit.verdict import compute
from hakit.vm import VictoriaMetrics
from hakit.windows import build_windows

AT = T0 + 100_000
TIER: Json = {
    "lookback_s": 60,
    "reads": [
        {"metric": "sut_round_trip_seconds", "read": "p99", "degraded_above": 0.05},
        {"metric": "sut_unbacked", "read": "max", "degraded_above": 0, "lookback_s": 185},
        {"metric": "sut_shed_total", "read": "increase"},
    ],
}
MEASURED: Json = {"schema": "budget.v1", "name": "measured", "description": "d", "tier": "measured"}


def reads(rtt: float, unbacked: float, rtt_pods: Json | None = None) -> list[Json]:
    return [
        {"metric": "sut_round_trip_seconds", "read": "p99", "pods": rtt_pods if rtt_pods is not None else {"w-0": rtt}},
        {"metric": "sut_unbacked", "read": "max", "pods": {"w-0": unbacked, "w-1": 0.0}},
        {"metric": "sut_shed_total", "read": "increase", "pods": {"w-0": 3.0}},
    ]


def judged(tmp_path: Path, kept: list[Json], required: bool) -> Json:
    d = run_dir(
        tmp_path,
        [record("ok", AT + 1_000)],
        calls=1,
        events=kill(1, AT, budget="measured"),
        profile={"generator_stall_ms": 3_600_000, "tier": TIER},
        budgets=[MEASURED],
    )
    doc = {"001-kill_worker": {"strike_ms": AT, "reads": kept, "required": required}}
    (d / "tiers.json").write_text(json.dumps(doc))
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    return v


def test_every_read_within_its_bound_labels_the_window_guaranteed(tmp_path: Path) -> None:
    v = judged(tmp_path, reads(0.045, 0.0), required=True)
    (w,) = jv.objs(v, "windows")
    tier = jv.obj(w, "tier")
    assert (tier["label"], tier["degraded_by"], v["status"]) == ("guaranteed", [], "pass")
    assert ": **guaranteed**\n- read `sut_round_trip_seconds` (p99): w-0 0.045" in render(v)


def test_a_p99_past_its_bound_or_an_unbacked_call_labels_it_degraded(tmp_path: Path) -> None:
    v = judged(tmp_path, reads(0.12, 2.0), required=False)
    (w,) = jv.objs(v, "windows")
    tier = jv.obj(w, "tier")
    assert tier["label"] == "degraded"
    assert tier["degraded_by"] == ["p99 sut_round_trip_seconds", "max sut_unbacked"]
    assert v["status"] == "pass", "a label alone is no finding"


def test_a_degraded_window_whose_event_requires_guaranteed_is_a_finding(tmp_path: Path) -> None:
    v = judged(tmp_path, reads(0.07, 0.0), required=True)
    (w,) = jv.objs(v, "windows")
    assert [r for r in jv.objs(w, "impacts") if r["class"] == "tier"] == [
        {"class": "tier", "reason": "degraded", "count": 1, "allowed": 0, "finding": True}
    ]
    assert v["status"] == "fail"


def test_a_read_with_no_observation_leaves_the_window_unread_and_a_required_one_fails(tmp_path: Path) -> None:
    v = judged(tmp_path, reads(0.0, 0.0, rtt_pods={}), required=True)
    (w,) = jv.objs(v, "windows")
    assert jv.obj(w, "tier")["label"] == "unread"
    assert v["status"] == "fail"


def test_collect_reads_up_to_the_last_inject_of_a_measured_window(tmp_path: Path) -> None:
    times: list[str] = []

    def rule(call: object) -> HttpResult | None:
        url = getattr(call, "url", "")
        if "/api/v1/query" not in url:
            return None
        times.append(url)
        if "histogram_quantile" in url:
            return HttpResult(200, '{"data":{"result":[{"metric":{"pod":"w-0"},"value":[0,"NaN"]}]}}')
        return HttpResult(200, '{"data":{"result":[{"metric":{"pod":"w-0"},"value":[0,"1"]}]}}')

    d = run_dir(tmp_path, [record("ok", AT + 1_000)], calls=1, events=kill(1, AT), profile={"tier": TIER})
    profile = parse_profile(json.loads((d / "profile.json").read_text()))
    windows = build_windows([json.loads(ln) for ln in (d / "events.jsonl").read_text().splitlines()])
    assert windows[0].strike() == AT
    budgets = {"worker-kill": parse_budget(MEASURED | {"name": "worker-kill"})}
    collect(profile, windows, budgets, set(), VictoriaMetrics(FakeExecutor([rule]), "http://vm"), d)
    doc = json.loads((d / "tiers.json").read_text())
    kept = doc["001-kill_worker"]
    assert (kept["strike_ms"], kept["required"]) == (AT, False)
    assert [r["pods"] for r in kept["reads"]] == [{}, {"w-0": 1.0}, {"w-0": 1.0}], "a NaN quantile is no observation"
    assert [r["lookback_s"] for r in kept["reads"]] == [60, 185, 60], "a read's own span, else the tier's"
    spans = [re.findall(r"\[(\d+)s\]", urllib.parse.unquote_plus(u)) for u in times]
    assert spans == [["60"], ["185"], ["60"]]
    assert all(f"time={AT / 1000:g}" in u or f"time={AT / 1000}" in u for u in times)


def test_a_window_neither_measured_nor_required_is_not_read(tmp_path: Path) -> None:
    d = run_dir(tmp_path, [record("ok", AT + 1_000)], calls=1, events=kill(1, AT), profile={"tier": TIER})
    profile = parse_profile(json.loads((d / "profile.json").read_text()))
    windows = build_windows([json.loads(ln) for ln in (d / "events.jsonl").read_text().splitlines()])
    plain = {"worker-kill": parse_budget({"schema": "budget.v1", "name": "worker-kill", "description": "d"})}
    collect(profile, windows, plain, set(), VictoriaMetrics(FakeExecutor([]), "http://vm"), d)
    assert json.loads((d / "tiers.json").read_text()) == {}


def test_the_profile_and_budget_schemas_take_the_tier() -> None:
    raw = {**CONTENT.profiles["kill-worker-smoke"].raw, "tier": TIER}
    assert SCHEMAS.errors("profile.v1", raw) == []
    assert SCHEMAS.errors("profile.v1", {**raw, "tier": {**TIER, "reads": [{"metric": "m", "read": "p99", "x": 1}]}}) != []
    assert SCHEMAS.errors("budget.v1", MEASURED) == []
