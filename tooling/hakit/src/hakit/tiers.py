"""The tier of a window at its strike: Guaranteed or Degraded (docs/guide/ha.md,
the three tiers).

A worker's loss is read against the HA guarantee's R1 only when its calls
were in the Guaranteed tier when it struck: every replication round trip in
time, every call backed. The profile's `tier` names the series that tell
(each read per pod over `lookback_s` up to the strike, the window's last
`inject`) and the value past which a read makes the window Degraded. The
runner reads them from VictoriaMetrics after the drain and keeps them in
`tiers.json`, so a verdict recomputed later judges the same readings; the
verdict labels each window whose budget states `tier: measured`, and a window
whose event states `require_tier` and is not Guaranteed is a finding: its
calls were not in the tier its rule holds.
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


def strike_ms(w: Window) -> int | None:
    """The window's strike: its last incident's inject, the fault the calls
    met under every fault injected before it."""
    injects = [p.at_ms for p in w.phases if p.phase == "inject"]
    return max(injects) if injects else None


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
        strike = strike_ms(w)
        measured = (b is not None and b.tier_measured) or w.event in required
        if not measured or strike is None:
            continue
        span_s = math.ceil(spec.lookback_s)
        reads = [read_at(vm, m, span_s, strike / 1000) for m in spec.reads]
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
