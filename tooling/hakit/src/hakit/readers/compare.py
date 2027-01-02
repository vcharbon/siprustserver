"""`hakit compare`: one incident's impact in two runs, class by class.

A replicated deployment loses no more to a worker's crash than an
unreplicated one (docs/guide/ha.md, what HA buys). The reader takes the
verdicts of two runs, an HA run and its baseline, and for the windows of the
incident named in each sums every impact row per class (allowed or not),
and every call with an in-dialog impact no budget took whose candidate
windows name one of them, once under its worst class, in seconds of the run's offered rate (the count over the summed `cps` of its
`run` streams) per window, over the share of the traffic the struck worker
carried (one of three workers, a cell of two), so runs of different rates,
window counts and pool sizes compare. On the HA side, a row its budget
allowed of a class R1's exceptions cover (`R1_EXCEPTIONS`: a CDR lost
unpublished or ended on a retransmission, a final answered on one) is no
loss: the guarantee names it. A class where the HA run loses more than the
baseline is a finding; a run with no window of the incident is unread. A
stream kind, priority or not, and a stream shape, that one side offered and
the other did not are said under the table: a class only those calls take
cannot match. A reading for a person, never a run's verdict.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .. import jsonval as jv
from ..jsonval import Json, as_obj
from ..judge import worst_per_call

# Rows of a window that are not impacts of its calls.
NOT_LOSS = {"recovery", "established", "tier", "owner", "ringing_lost"}
# Classes whose allowed rows on the HA side are R1's named exceptions.
R1_EXCEPTIONS = {"cdr_mismatch", "final_late"}


@dataclass(frozen=True)
class Side:
    run: str
    windows: int
    cps: float
    share: float
    seconds: dict[str, float]
    # Whether its `run` streams hold priority streams, others, or both.
    priority_kinds: frozenset[bool] = frozenset()
    # The shapes of its `run` streams.
    shapes: frozenset[str] = frozenset()


def priority_kinds(verdict: Json) -> frozenset[bool]:
    """The kinds of the verdict's `run` streams: True for a priority stream,
    False for any other (`unanswered.streams`)."""
    rows = jv.objs(jv.obj(verdict, "unanswered"), "streams") if "unanswered" in verdict else []
    return frozenset(bool(r.get("priority")) for r in rows if r.get("start") == "run")


def side(verdict: Json, incident: str, share: float = 1.0, ha: bool = False) -> Side:
    """The verdict's per-window loss of `incident`, per class, in seconds of
    its offered rate over `share`, the struck worker's part of the traffic;
    `ha` leaves out the allowed rows of R1's exceptions."""
    kinds = priority_kinds(verdict)
    cps = sum(jv.number(s, "cps") for s in jv.objs(verdict, "streams") if s.get("start") == "run")
    windows = [w for w in jv.objs(verdict, "windows") if incident in jv.strings(w, "incidents")]
    counts: dict[str, float] = defaultdict(float)
    for w in windows:
        for r in jv.objs(w, "impacts"):
            cls = jv.string(r, "class")
            excepted = ha and cls in R1_EXCEPTIONS and r.get("finding") is False
            if cls not in NOT_LOSS and not excepted:
                counts[cls] += jv.number(r, "count")
    events = {jv.string(w, "event") for w in windows}
    for i in worst_per_call(jv.objs(verdict, "in_dialog")):
        if events & set(jv.strings(i, "candidate_windows")):
            counts[jv.string(i, "class")] += 1
    per = {c: n / cps / len(windows) / share for c, n in counts.items()} if windows and cps > 0 else {}
    shapes = frozenset(jv.string(s, "shape") for s in jv.objs(verdict, "streams") if s.get("start") == "run" and "shape" in s)
    return Side(jv.string(verdict, "run"), len(windows), cps, share, per, kinds, shapes)


def unmatched(ha: Side, baseline: Side) -> list[str]:
    """One line per stream kind (priority or not), then per side the shapes,
    only one side offered: a class only those calls take cannot match
    against the other side's 0."""
    sides = ((baseline, ha, "baseline", "HA"), (ha, baseline, "HA", "the baseline"))
    out: list[str] = []
    for kind, name in ((True, "priority"), (False, "non-priority")):
        for lacks, has, label, other in sides:
            if kind in has.priority_kinds and kind not in lacks.priority_kinds:
                out.append(
                    f"unmatched: {label} `{lacks.run}` offered no {name} stream, {other} `{has.run}` did; "
                    f"a class only {name} calls take reads 0 on the {label}'s side"
                )
    for lacks, has, label, other in sides:
        missing = ", ".join(f"`{s}`" for s in sorted(has.shapes - lacks.shapes))
        if missing:
            out.append(
                f"unmatched: {label} `{lacks.run}` offered no stream of shape {missing}, {other} `{has.run}` did; "
                f"a class only those calls take reads 0 on the {label}'s side"
            )
    return out


def compare(ha: Side, baseline: Side) -> tuple[list[str], int]:
    """A Markdown table of both sides and the number of classes where the HA
    run lost more, then a line per stream kind one side offered and the
    other did not (`unmatched`); -1 when a side has no window."""
    out = [
        f"HA `{ha.run}`: {ha.windows} windows at {ha.cps:g} cps, struck share {ha.share:g}; baseline `{baseline.run}`: "
        f"{baseline.windows} windows at {baseline.cps:g} cps, struck share {baseline.share:g}. "
        "Seconds of the struck share's offered rate per window.",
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
    notes = unmatched(ha, baseline)
    return [*out, *([""] + notes if notes else [])], worse


def read_verdict(run_dir: Path) -> Json:
    return as_obj(json.loads((run_dir / "verdict.json").read_text()))
