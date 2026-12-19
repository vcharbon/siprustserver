"""The run's end check (docs/guide/ha.md, R3: nothing is left behind).

Once the load drained, every call has ended; past the longest a trace may
outlive its call (a copy's lifetime) and the reap that removes it, the
system under test must hold nothing: each gauge of the profile's
`end_check.zero` reads 0 on every pod. The runner waits `wait_s` after the
drain, reads each gauge per pod from VictoriaMetrics and keeps the reading
in `end-check.json`; the verdict judges it. A pod above 0 is a finding,
unless its gauge exempts the pods a window of the run targeted (a component
that repairs its own fault, reported only); a gauge with no series is a
finding too, since nothing was proven.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import jsonval as jv
from .jsonval import Json, as_obj
from .profile import EndCheck
from .vm import QueryFailed, VictoriaMetrics

FILE = "end-check.json"
# The span a gauge's last sample is looked for in: a scrape interval and
# VictoriaMetrics' latency offset, with room.
LAST_SAMPLE_S = 120


def query(metric: str) -> str:
    return f"max by (pod) (last_over_time({metric}[{LAST_SAMPLE_S}s]))"


def collect(spec: EndCheck, vm: VictoriaMetrics, run_dir: Path, at_ms: int) -> None:
    """Writes `end-check.json`: each gauge per pod at `at_ms`."""
    gauges: list[Json] = []
    for z in spec.zero:
        row: Json = {"metric": z.metric, "exempt_faulted": z.exempt_faulted}
        try:
            row["pods"] = vm.by_label(query(z.metric), "pod", at_ms / 1000)
        except QueryFailed as e:
            row["error"] = str(e)[:200]
        gauges.append(row)
    (run_dir / FILE).write_text(json.dumps({"read_at_ms": at_ms, "gauges": gauges}, indent=2, sort_keys=True) + "\n")


def faulted_pods(run_dir: Path) -> set[str]:
    """Every pod an incident of the run picked as its target (its `targets`
    file under `events/<event>/<incident>/`, one `name uid node` line each)."""
    out: set[str] = set()
    for p in (run_dir / "events").glob("*/*/targets"):
        out |= {line.split()[0] for line in p.read_text().splitlines() if line.strip()}
    return out


def judged(run_dir: Path) -> Json | None:
    """The verdict's `end_check`; None when the run kept no reading."""
    p = run_dir / FILE
    if not p.is_file():
        return None
    doc = as_obj(json.loads(p.read_text()))
    faulted = faulted_pods(run_dir)
    out: list[Json] = []
    for g in jv.objs(doc, "gauges"):
        pods = {k: jv.number(jv.obj(g, "pods"), k) for k in jv.obj(g, "pods")}
        exempting = jv.boolean(g, "exempt_faulted")
        held = [
            {"pod": pod, "value": v, "exempt": exempting and pod in faulted} for pod, v in sorted(pods.items()) if v > 0
        ]
        row: Json = {"metric": jv.string(g, "metric"), "pods": pods, "held": held}
        if "error" in g:
            row["error"] = jv.string(g, "error")
        row["finding"] = "error" in g or not pods or any(not h["exempt"] for h in held)
        out.append(row)
    return {
        "read_at_ms": jv.number(doc, "read_at_ms"),
        "gauges": out,
        "findings": sum(1 for r in out if r["finding"] is True),
    }
