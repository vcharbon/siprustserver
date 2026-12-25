"""The run's end check (docs/guide/ha.md, R3: nothing is left behind).

Once the load drained, every call has ended; past the longest a trace may
outlive its call (a copy's lifetime) and the reap that removes it, the
system under test must hold nothing: each gauge of the profile's
`end_check.zero` reads 0 on every pod its selector names. The runner waits
`wait_s` after the drain, lists the selector's pods from the API server,
reads each gauge per pod from VictoriaMetrics and keeps both in
`end-check.json`; the verdict judges them. A pod above 0 is a finding,
unless its gauge exempts a pod an incident targeted and healed within
`exempt_faulted_s` before the read (a component still repairing its own
fault, reported only). A listed pod with no series of the gauge is a finding
too, since nothing was proven for it.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import jsonval as jv
from .executor import Executor
from .jsonval import Json, as_obj
from .lab import Lab
from .profile import EndCheck
from .vm import QueryFailed, VictoriaMetrics

FILE = "end-check.json"
# The span a gauge's last sample is looked for in: a scrape interval and
# VictoriaMetrics' latency offset, with room.
LAST_SAMPLE_S = 120


def query(metric: str) -> str:
    return f"max by (pod) (last_over_time({metric}[{LAST_SAMPLE_S}s]))"


def expected_pods(selector: str, lab: Lab, executor: Executor) -> list[str] | str:
    """The names of the pods `selector` names now, or why they could not be listed."""
    argv = ["kubectl", "--context", lab.kube_context, "-n", lab.namespace, "get", "pods", "-l", selector, "-o", "json"]
    res = executor.run(argv, timeout_s=30)
    if res.rc != 0:
        return f"pods {selector!r}: {res.stderr.strip()[:200]}"
    try:
        items = jv.objs(jv.as_obj(json.loads(res.stdout)), "items")
        return sorted(jv.string(jv.obj(i, "metadata"), "name") for i in items)
    except (ValueError, jv.ShapeError) as e:
        return f"pods {selector!r}: the API server's answer is no list: {e}"


def collect(spec: EndCheck, vm: VictoriaMetrics, lab: Lab, executor: Executor, run_dir: Path, at_ms: int) -> None:
    """Writes `end-check.json`: each gauge per pod at `at_ms`, and the pods
    its selector names."""
    gauges: list[Json] = []
    for z in spec.zero:
        row: Json = {"metric": z.metric, "selector": z.pods}
        if z.exempt_faulted_s is not None:
            row["exempt_faulted_s"] = z.exempt_faulted_s
        expected = expected_pods(z.pods, lab, executor)
        try:
            row["pods"] = vm.by_label(query(z.metric), "pod", at_ms / 1000)
        except QueryFailed as e:
            row["error"] = str(e)[:200]
        if isinstance(expected, str):
            row["error"] = expected
        else:
            row["expected"] = expected
        gauges.append(row)
    (run_dir / FILE).write_text(json.dumps({"read_at_ms": at_ms, "gauges": gauges}, indent=2, sort_keys=True) + "\n")


def healed_at(run_dir: Path) -> dict[str, int]:
    """Each pod an incident of the run targeted (its `targets` file under
    `events/<event>/<incident>/`, one `name uid node` line each), with the
    last phase of that incident: when its fault was healed."""
    last: dict[tuple[str, str], int] = {}
    events = run_dir / "events.jsonl"
    lines = events.read_text().splitlines() if events.is_file() else []
    for line in lines:
        e = as_obj(json.loads(line))
        if e.get("kind") == "phase":
            k = (jv.string(e, "event"), jv.string(e, "step"))
            last[k] = max(last.get(k, 0), int(jv.number(e, "at_ms")))
    out: dict[str, int] = {}
    for p in (run_dir / "events").glob("*/*/targets"):
        at = last.get((p.parent.parent.name, p.parent.name), 0)
        for pod in (line.split()[0] for line in p.read_text().splitlines() if line.strip()):
            out[pod] = max(out.get(pod, 0), at)
    return out


def judged(run_dir: Path) -> Json | None:
    """The verdict's `end_check`; None when the run kept no reading."""
    p = run_dir / FILE
    if not p.is_file():
        return None
    doc = as_obj(json.loads(p.read_text()))
    read_at = jv.number(doc, "read_at_ms")
    faulted = healed_at(run_dir)
    out: list[Json] = []
    for g in jv.objs(doc, "gauges"):
        pods = {k: jv.number(jv.obj(g, "pods"), k) for k in jv.opt_obj(g, "pods") or {}}
        exempt_s = jv.opt_number(g, "exempt_faulted_s")

        def exempt(pod: str) -> bool:
            return exempt_s is not None and pod in faulted and read_at - faulted[pod] <= exempt_s * 1000  # noqa: B023

        held = [{"pod": pod, "value": v, "exempt": exempt(pod)} for pod, v in sorted(pods.items()) if v > 0]
        absent = sorted(set(jv.strings(g, "expected")) - set(pods)) if "expected" in g else []
        row: Json = {"metric": jv.string(g, "metric"), "pods": pods, "held": held, "absent": absent}
        if "error" in g:
            row["error"] = jv.string(g, "error")
        row["finding"] = "error" in g or not pods or bool(absent) or any(not h["exempt"] for h in held)
        out.append(row)
    return {
        "read_at_ms": read_at,
        "gauges": out,
        "findings": sum(1 for r in out if r["finding"] is True),
    }
