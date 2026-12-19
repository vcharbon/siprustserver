"""`hakit compare`: one incident's impact in two runs, class by class.

A replicated deployment loses no more to a worker's crash than an
unreplicated one (docs/guide/ha.md, what HA buys). The reader takes the
verdicts of two runs, an HA run and its baseline, and for the windows of the
incident named in each sums every impact row per class (allowed or not),
and every in-dialog impact no budget took whose candidate windows name one
of them, in seconds of the run's offered rate (the count over the summed `cps` of its
`run` streams) per window, so runs of different rates and window counts
compare. A class where the HA run loses more than the baseline is a finding;
a run with no window of the incident is unread. A reading for a person, never
a run's verdict.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .. import jsonval as jv
from ..jsonval import Json, as_obj

# Rows of a window that are not impacts of its calls.
NOT_LOSS = {"recovery", "established", "tier", "owner"}


@dataclass(frozen=True)
class Side:
    run: str
    windows: int
    cps: float
    seconds: dict[str, float]


def side(verdict: Json, incident: str) -> Side:
    """The verdict's per-window loss of `incident`, per class, in seconds of
    its offered rate."""
    cps = sum(jv.number(s, "cps") for s in jv.objs(verdict, "streams") if s.get("start") == "run")
    windows = [w for w in jv.objs(verdict, "windows") if incident in jv.strings(w, "incidents")]
    counts: dict[str, float] = defaultdict(float)
    for w in windows:
        for r in jv.objs(w, "impacts"):
            cls = jv.string(r, "class")
            if cls not in NOT_LOSS:
                counts[cls] += jv.number(r, "count")
    events = {jv.string(w, "event") for w in windows}
    for i in jv.objs(verdict, "in_dialog"):
        if events & set(jv.strings(i, "candidate_windows")):
            counts[jv.string(i, "class")] += 1
    per = {c: n / cps / len(windows) for c, n in counts.items()} if windows and cps > 0 else {}
    return Side(jv.string(verdict, "run"), len(windows), cps, per)


def compare(ha: Side, baseline: Side) -> tuple[list[str], int]:
    """A Markdown table of both sides and the number of classes where the HA
    run lost more; -1 when a side has no window."""
    out = [
        f"HA `{ha.run}`: {ha.windows} windows at {ha.cps:g} cps; baseline `{baseline.run}`: "
        f"{baseline.windows} windows at {baseline.cps:g} cps. Seconds of offered rate per window.",
        "",
        "| class | HA | baseline | HA <= baseline |",
        "| --- | --- | --- | --- |",
    ]
    if not ha.windows or not baseline.windows:
        return [*out[:1], "", "unread: a run has no window of the incident"], -1
    worse = 0
    for cls in sorted(set(ha.seconds) | set(baseline.seconds)):
        a, b = ha.seconds.get(cls, 0.0), baseline.seconds.get(cls, 0.0)
        ok = a <= b
        worse += 0 if ok else 1
        out.append(f"| {cls} | {a:.3f} | {b:.3f} | {'yes' if ok else 'no — FINDING'} |")
    if len(out) == 4:
        out.append("| (none) | 0 | 0 | yes |")
    return out, worse


def read_verdict(run_dir: Path) -> Json:
    return as_obj(json.loads((run_dir / "verdict.json").read_text()))
