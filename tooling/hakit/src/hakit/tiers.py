"""The tier of a window at its strike: Guaranteed or Degraded (docs/guide/ha.md,
the three tiers).

R1 holds for a worker's loss whose calls were in the Guaranteed tier when it
struck: every replication round trip in time, every call backed since its
start. The profile's `tier` names the series that tell, each read per pod
over its own `lookback_s` (the tier's by default) up to the strike
(`Window.strike`): a counter of calls left unbacked or shed over the longest
call's life, since a call born unbacked is outside R1 for all of it; the
round trip's quantile over a span of its own. A read past its
`degraded_above` makes the window Degraded. The runner reads them from
VictoriaMetrics after the drain and keeps them in `tiers.json`, so a verdict
recomputed later judges the same readings. The label is a reading: the
window's budget judges it either way, but where its event states
`require_tier`, anything but Guaranteed is a finding.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

from . import jsonval as jv
from .jsonval import Json, as_obj
from .model import Budget
from .profile import Profile, TierSpec
from .report_metrics import read_at
from .vm import VictoriaMetrics
from .windows import Window

FILE = "tiers.json"
GUARANTEED, DEGRADED, UNREAD = "guaranteed", "degraded", "unread"


def collect(
    profile: Profile,
    windows: list[Window],
    budgets: dict[str, Budget],
    required: set[str],
    vm: VictoriaMetrics,
    run_dir: Path,
) -> None:
    """Writes `tiers.json`: the reads of every window a budget measures or
    whose event, by id in `required`, must be Guaranteed."""
    spec = profile.tier
    if spec is None:
        return
    doc: Json = {}
    for w in windows:
        b = budgets.get(w.budget)
        strike = w.strike()
        measured = (b is not None and b.tier_measured) or w.event in required
        if not measured or strike is None:
            continue
        reads: list[Json] = []
        for m in spec.reads:
            span_s = math.ceil(m.lookback_s if m.lookback_s is not None else spec.lookback_s)
            reads.append({**read_at(vm, m, span_s, strike / 1000), "lookback_s": span_s})
        doc[w.event] = {"strike_ms": strike, "reads": reads, "required": w.event in required}
    (run_dir / FILE).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")


def kept(run_dir: Path) -> dict[str, Json]:
    """The readings `collect` kept, by window; empty when it kept none."""
    p = run_dir / FILE
    if not p.is_file():
        return {}
    doc = as_obj(json.loads(p.read_text()))
    return {event: jv.as_obj(doc[event], event) for event in doc}


def label(spec: TierSpec, kept_reads: Json) -> Json:
    """The window's `tier`: each read with its threshold, the reads that rose
    past it, and the label they give."""
    reads: list[Json] = []
    degraded_by: list[str] = []
    unread = False
    for m, row in zip(spec.reads, jv.objs(kept_reads, "reads"), strict=True):
        out = dict(row)
        if m.degraded_above is not None:
            out["degraded_above"] = m.degraded_above
            pods = jv.obj(row, "pods")
            if "error" in row or not pods:
                unread = True
            elif any(jv.number(pods, p) > m.degraded_above for p in pods):
                degraded_by.append(f"{m.read} {m.metric}")
        reads.append(out)
    name = DEGRADED if degraded_by else (UNREAD if unread else GUARANTEED)
    return {
        "label": name,
        "strike_ms": jv.number(kept_reads, "strike_ms"),
        "lookback_s": spec.lookback_s,
        "reads": reads,
        "degraded_by": degraded_by,
        "required": jv.boolean(kept_reads, "required"),
    }


def tier_row(tier: Json) -> Json | None:
    """The `tier` impact of a window that must be Guaranteed and is not."""
    if not tier["required"] or tier["label"] == GUARANTEED:
        return None
    return {"class": "tier", "reason": str(tier["label"]), "count": 1, "allowed": 0, "finding": True}
