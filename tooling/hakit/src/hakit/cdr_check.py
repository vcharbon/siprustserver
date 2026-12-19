"""The CDR side of a verdict (ADR-0049 §3.8): the export's completeness, then the join.

The collector leaves `cdrs.jsonl` and `cdrs-collect.json` (whether every CDR
the workers wrote was consumed before the cut, the counts, the payloads the
consumer could not read). What makes the CDR measurement doubtful is a
`class_failed` integrity finding: an export cut with CDRs still owed (whose
missing CDRs are then not charged), unreadable payloads or observations, and no
observation at all while answered calls exist. The CDRs of a firing stopped
with `abandon` join the firing instead of records (`cdr_firings`). A second
CDR of a call's incarnation joins nothing: it is listed in the verdict's
`cdr_pairs`, never charged.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from . import jsonval as jv
from .cdr_firings import abandoned_firings, firing_impacts, split
from .cdrjoin import deduped, join
from .classify import Impact
from .jsonval import Json, as_obj
from .profile import Profile
from .reconcile import integrity
from .schemas import SchemaSet
from .jsonl import read_jsonl


def _failed(detail: str) -> Json:
    return integrity("class_failed", f"cdr_mismatch: {detail}")


def _owed(collect: Json) -> str:
    """The counts of an export cut with CDRs still owed: a written count that is
    a lower bound reads "at least", and the broker's queue is named when it held
    CDRs or, behind a lower bound, could not be read."""
    written, observed, queued = (jv.opt_number(collect, k) for k in ("written", "observed", "queued"))
    lower_bound = jv.boolean(collect, "written_lossy")
    w = "unread" if written is None else f"{'at least ' if lower_bound else ''}{written:g}"
    o = "unread" if observed is None else f"{observed:g}"
    counts = f"{w} written, {o} distinct observed"
    if queued:
        return f"{counts}, {queued:g} queued at the broker"
    if queued is None and lower_bound:
        return f"{counts}, the broker's queue unread"
    return counts


@dataclass(frozen=True)
class CdrSide:
    """The CDR side of a verdict: the mismatches, the integrity findings, and
    the Call-IDs of each second CDR of an incarnation, a reading only."""

    impacts: list[Impact] = field(default_factory=lambda: [])
    found: list[Json] = field(default_factory=lambda: [])
    pairs: list[str] = field(default_factory=lambda: [])


def cdr_impacts_of(run_dir: Path, profile: Profile, records: list[Json], schemas: SchemaSet) -> CdrSide:
    if not profile.cdr_join:
        return CdrSide()
    p, cp = run_dir / "cdrs.jsonl", run_dir / "cdrs-collect.json"
    if not p.is_file() or not cp.is_file():
        return CdrSide(found=[_failed("the run directory holds no CDR export")])
    collect = as_obj(json.loads(cp.read_text()))
    found: list[Json] = []
    complete = jv.boolean(collect, "complete")
    if not complete:
        found.append(_failed(f"the export was cut with CDRs still owed: {_owed(collect)}"))
    unread = jv.opt_number(collect, "unread") or 0
    if unread:
        found.append(_failed(f"the consumer could not read {unread:g} CDR payloads"))
    valid: list[Json] = []
    bad = 0
    for line in read_jsonl(p):
        if schemas.errors("cdr-observation.v1", line):
            bad += 1
        else:
            valid.append(line)
    if bad:
        found.append(_failed(f"{bad} observations break cdr-observation.v1"))
    run = jv.string(as_obj(json.loads((run_dir / "run-meta.json").read_text())), "run")
    firings = abandoned_firings(run_dir, run)
    kept, repeats = deduped(valid)
    pairs = [jv.string(c, "call_id") for c in repeats]
    good, of_firings = split(kept, firings)
    answered = sum(1 for r in records if jv.opt_number(r, "answered_at_ms") is not None)
    if not good and answered:
        found.append(_failed(f"no CDR observation for {answered} answered calls; is the consumer shipping?"))
        return CdrSide(found=found, pairs=pairs)
    required = profile.cdr_required
    out = join(records, good, charge_missing=complete, required=lambda r: any(m.matches(r) for m in required))
    for f in firings:
        out += firing_impacts(f, of_firings.get(f.mark, []), complete)
        if f.calls is None:
            found.append(_failed(f"the abandoned firing {f.mark} holds no count taken at its hold: its calls are uncounted"))
    return CdrSide(out, found, pairs)
