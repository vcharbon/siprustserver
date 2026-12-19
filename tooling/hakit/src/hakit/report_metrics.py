"""The profile's `report_metrics`: series of the system under test read per window.

A reading for the run's report, never a judgement: read once from
VictoriaMetrics after the drain, kept in `report-metrics.json` of the run
directory, so a verdict recomputed later still shows it. Each is summed (a
counter's `increase`), maxed (a gauge's `max`) or a histogram's quantile of
its buckets' increase (`p50`, `p99`) per pod over the window, one scrape
past its close so a value written at the end is in. A read that fails is
kept as its error.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

from . import jsonval as jv
from .jsonval import Json, as_obj
from .profile import Profile, ReportMetric
from .vm import QueryFailed, VictoriaMetrics
from .windows import Window

FILE = "report-metrics.json"
SCRAPE_PAD_S = 30


QUANTILES = {"p50": 0.5, "p99": 0.99}


def buckets(metric: str) -> str:
    """A histogram's bucket series: `name{sel}` -> `name_bucket{sel}`."""
    name, brace, rest = metric.partition("{")
    return f"{name}_bucket{brace}{rest}"


def query(m: ReportMetric, span_s: int) -> str:
    if m.read == "increase":
        return f"sum by (pod) (increase({m.metric}[{span_s}s]))"
    if m.read in QUANTILES:
        q = QUANTILES[m.read]
        return f"histogram_quantile({q:g}, sum by (pod, le) (increase({buckets(m.metric)}[{span_s}s])))"
    return f"max by (pod) (max_over_time({m.metric}[{span_s}s]))"


def read_at(vm: VictoriaMetrics, m: ReportMetric, span_s: int, at_s: float) -> Json:
    """One read of `m` over the `span_s` seconds up to `at_s`, per pod; a pod
    whose quantile has no observation (NaN) is left out."""
    row: Json = {"metric": m.metric, "read": m.read}
    try:
        pods = vm.by_label(query(m, span_s), "pod", at_s)
        row["pods"] = {p: v for p, v in pods.items() if not math.isnan(v)}
    except QueryFailed as e:
        row["error"] = str(e)[:200]
    return row


def _read(vm: VictoriaMetrics, m: ReportMetric, w: Window) -> Json:
    span_s = math.ceil((w.closed_at_ms - w.opened_at_ms) / 1000) + SCRAPE_PAD_S
    return read_at(vm, m, span_s, (w.closed_at_ms / 1000) + SCRAPE_PAD_S)


def collect(profile: Profile, windows: list[Window], vm: VictoriaMetrics, run_dir: Path) -> None:
    """Writes `report-metrics.json` when the profile names any series."""
    if not profile.report_metrics:
        return
    doc = {w.event: [_read(vm, m, w) for m in profile.report_metrics] for w in windows}
    (run_dir / FILE).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")


def kept(run_dir: Path) -> dict[str, list[Json]]:
    """The rows `collect` kept, by window; empty when it kept none."""
    p = run_dir / FILE
    if not p.is_file():
        return {}
    doc = as_obj(json.loads(p.read_text()))
    return {event: jv.objs(doc, event) for event in doc}
