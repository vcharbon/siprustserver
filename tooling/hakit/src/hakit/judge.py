"""Window attribution and budget evaluation (ADR-0049 §3.2, §3.3, §3.5, §3.8, §3.10).

A budgetable impact belongs to the window that holds its instant, or, for a
setup that ended after the window it was pending in, to that window, and is
charged to the first budget entry that matches it; a key no entry names allows
0. A counted impact (`cdr_mismatch` by kind, a product's class) is charged to
its window's allowance for the class and kind, beside every impact its kind's
per-impact allowances excuse (`excused`, each anchored on the window's strike,
its last inject); a missing CDR whose call ended
just before a window opened, within the sink's in-flight span, belongs to that
window, and a duplicate CDR outside every window to the last one its call met.
Any other counted impact outside every window of a call whose lifetime
overlapped windows takes no budget: it carries those windows, like an
in-dialog impact. One outside every window is `unattributed`.
An in-dialog impact is charged like a failed setup to the latest window whose
strike its call lived through, when every such window allows it
(`in_dialog`), else, with no such window, to the one holding its instant when
that one allows it; any other carries every window whose inject fell inside
the call's lifetime before the impact or that holds the impact's instant
(a count of them reads one per call, `worst_per_call`), and with none it is
`unattributed`. A slow setup measured across a generator stall is no impact:
it is returned apart, with its stall. `silent_after_provisional` and `final_late`
belong to the first window open while the call was pending, naming the fault it
met, not one its wait outlasted; every budget allows the first 0.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from . import jsonval as jv
from .cdrjoin import CDR_MISMATCH, DUPLICATE, MISSING, NO_UNACCEPTED_CDR
from .classify import (
    CALL_CUT,
    CALL_STRANDED,
    DIALOG_REQUEST_FAILED,
    FINAL_LATE,
    PROTOCOL_ANOMALY,
    SETUP_FAILED,
    SETUP_SLOW,
    SILENT_AFTER_PROVISIONAL,
    UNEXPECTED_ENDING,
    Impact,
    SetupLatency,
)
from .jsonval import Json
from .model import NO_BUDGET, Allowance, Budget, CountAllowance, InDialogAllowance
from .stalls import Stall
from .windows import Window, candidate_windows

MAX_CALL_IDS = 50
ALL_CALL_IDS = "all_call_ids"
# The `duplicate` CDRs a window may hold under any budget: fewer than 10 per
# fault are a measure of quality, reported and no finding.
ACCEPTED_DUPLICATES = 9
# The in-dialog classes from the worst; any other class ranks after them,
# `protocol_anomaly` last.
WORST_FIRST = (CALL_CUT, CALL_STRANDED, UNEXPECTED_ENDING, DIALOG_REQUEST_FAILED, CDR_MISMATCH)

type StallOf = Callable[[SetupLatency], Stall | None]
# Whether a window's struck pods include the call's primary: True or False
# where the capture read the call's proxy cookie, None where it did not.
type PrimaryStruck = Callable[[Window, str], bool | None]


def no_owners(_w: Window, _call_id: str) -> bool | None:
    """No cookie read: every call's owner unknown."""
    return None


@dataclass(frozen=True)
class Judged:
    per_window: dict[str, list[Json]]
    in_dialog: list[Json]
    unattributed: list[Json]
    stalled: list[tuple[SetupLatency, Stall]]


def _row(cls: str, stream: str, items: Sequence[Impact | SetupLatency], allowed: float, cps: float) -> Json:
    count = len(items)
    row: Json = {"class": cls}
    if stream:
        row["stream"] = stream
    row |= {
        "count": count,
        "allowed": allowed,
        "finding": count > allowed,
        "call_ids": [i.call_id for i in items if i.call_id][:MAX_CALL_IDS],
        # Every Call-ID, kept apart from the verdict (`impact-calls.jsonl`).
        ALL_CALL_IDS: [i.call_id for i in items if i.call_id],
    }
    if cps > 0:
        row["seconds"] = round(count / cps, 3)
    return row


def _keyed(
    cls: str, impacts: list[Impact], entries: list[Allowance], cps: dict[str, float], outage_s: float = 0.0
) -> list[Json]:
    charged: dict[tuple[int, str], list[Impact]] = defaultdict(list)
    unmatched: dict[tuple[str, int, str, bool], list[Impact]] = defaultdict(list)
    for imp in impacts:
        code, reason = imp.code or 0, imp.reason or ""
        idx = next((i for i, e in enumerate(entries) if e.matches(imp.stream, code, reason, imp.retry_after)), None)
        if idx is None:
            unmatched[(imp.stream, code, reason, imp.retry_after)].append(imp)
        else:
            charged[(idx, imp.stream)].append(imp)
    rows: list[Json] = []
    for (idx, stream), items in sorted(charged.items()):
        e = entries[idx]
        rate = cps.get(stream, 0.0)
        row = {**_row(cls, stream, items, e.allowed(rate, outage_s), rate), "code": e.code, "reason": e.reason}
        rows.append(row)
    for (stream, code, reason, retry_after), items in sorted(unmatched.items()):
        rate = cps.get(stream, 0.0)
        row = {**_row(cls, stream, items, 0, rate), "code": code, "reason": reason}
        if retry_after:
            row["retry_after"] = True
        rows.append(row)
    return rows


def _final_late_rows(stream: str, items: list[Impact], budget: Budget, cps: float) -> list[Json]:
    """A stream's late finals: those within the allowance's lateness against
    its count, then, with reason `late past <max_late_s> s`, those later,
    allowed none."""
    a = budget.final_late
    within = [i for i in items if a.within(i.excess_ms)]
    past = [i for i in items if not a.within(i.excess_ms)]
    rows = [_row(FINAL_LATE, stream, within, a.allowed(cps), cps)] if within else []
    if past:
        rows.append({**_row(FINAL_LATE, stream, past, 0, cps), "reason": f"late past {a.max_late_s:g} s"})
    return rows


def _charged_in_dialog(w: Window | None, imp: Impact, budgets: dict[str, Budget]) -> bool:
    """Whether the window holding an in-dialog impact names it in its `in_dialog` allowances."""
    if w is None:
        return False
    return any(e.matches(imp.stream, imp.cls, imp.detail or "") for e in budget_of(w, budgets).in_dialog)


def _charging(windows: list[Window], imp: Impact, budgets: dict[str, Budget]) -> Window | None:
    """The window an in-dialog impact is charged to: the latest whose strike
    its call lived through before it, when every such window's `in_dialog`
    allowances name it; with no such window, the first holding its instant,
    when that window's allowances name it."""
    struck = [w for w in windows if w.lived_through_strike(imp.started_at_ms, imp.at_ms)]
    if struck:
        return struck[-1] if all(_charged_in_dialog(w, imp, budgets) for w in struck) else None
    holder = _holding(windows, imp.at_ms)
    return holder if _charged_in_dialog(holder, imp, budgets) else None


def in_dialog_window(windows: list[Window], imp: Impact, budgets: dict[str, Budget]) -> Window | None:
    """The one window an in-dialog impact sits in, `windows` in opening order:
    the one it is charged to, else the latest-opened of its candidate windows,
    else None (it is unattributed)."""
    charged = _charging(windows, imp, budgets)
    if charged is not None:
        return charged
    found = candidate_windows(windows, imp.started_at_ms, imp.at_ms)
    return found[-1] if found else None


def _severity(cls: str) -> int:
    if cls in WORST_FIRST:
        return WORST_FIRST.index(cls)
    return len(WORST_FIRST) + (1 if cls == PROTOCOL_ANOMALY else 0)


def worst_per_call(entries: Sequence[Json]) -> list[Json]:
    """The verdict's in-dialog entries one per call, as a count of them reads
    them: the entry of the call's worst class (`WORST_FIRST`), naming every
    window any entry of the call names, in the calls' first order."""
    by_call: dict[str, list[Json]] = {}
    for e in entries:
        by_call.setdefault(jv.string(e, "call_id"), []).append(e)
    out: list[Json] = []
    for mine in by_call.values():
        worst = min(mine, key=lambda e: _severity(jv.string(e, "class")))
        named = list(dict.fromkeys(ev for e in mine for ev in jv.strings(e, "candidate_windows")))
        out.append({**worst, "candidate_windows": named})
    return out


def _in_dialog_rows(impacts: list[Impact], entries: list[InDialogAllowance], cps: dict[str, float]) -> list[Json]:
    charged: dict[tuple[int, str], list[Impact]] = defaultdict(list)
    for imp in impacts:
        idx = next(i for i, e in enumerate(entries) if e.matches(imp.stream, imp.cls, imp.detail or ""))
        charged[(idx, imp.stream)].append(imp)
    rows: list[Json] = []
    for (idx, stream), items in sorted(charged.items(), key=lambda kv: (entries[kv[0][0]].cls, kv[0][0], kv[0][1])):
        e = entries[idx]
        rate = cps.get(stream, 0.0)
        rows.append({**_row(e.cls, stream, items, e.allowed(rate), rate), "reason": e.detail})
    return rows


def outage_s(w: Window) -> float:
    """The window's outage in seconds: its first `inject` to its last `recovered`
    (to its last `healed` without one); 0 when it has neither."""
    start = w.first("inject")
    end = w.last("recovered") or w.last("healed")
    if start is None or end is None:
        return 0.0
    return max(0.0, (end - start) / 1000.0)


def unpublished_span(w: Window, in_flight_ms: float) -> tuple[float, float] | None:
    """The span a missing CDR's call ended in when the worker a window lost
    held it unpublished: the sink's in-flight span before the strike (the
    last inject, the loss itself, not a fault that set its stage), up to the
    strike's `injected`; None for a window never injected."""
    strike, struck = w.strike(), w.struck()
    if strike is None or struck is None:
        return None
    return strike - in_flight_ms, float(struck)


def unaccepted_span(w: Window, a: CountAllowance) -> tuple[float, float] | None:
    """The span a refusal of a call its primary never wrote falls in: from the
    strike to `unaccepted_s` past its `injected` (the loss proven); None
    without either."""
    strike, struck = w.strike(), w.struck()
    if strike is None or struck is None or a.unaccepted_s is None:
        return None
    return float(strike), struck + a.unaccepted_s * 1000


def _within(span: tuple[float, float] | None, at_ms: float) -> bool:
    return span is not None and span[0] <= at_ms <= span[1]


def excused(a: CountAllowance, i: Impact, w: Window, in_flight_ms: float, primary_struck: PrimaryStruck = no_owners) -> bool:
    """Whether a counted impact is within its kind's per-impact allowance: a
    duration within `excess_ms`; a missing CDR of a call ended in the
    `unpublished` span whose primary was not read to be a survivor; one of a
    call refused unheard (`NO_UNACCEPTED_CDR`) in the `unaccepted` span."""
    if a.excess_ms is not None and i.excess_ms <= a.excess_ms:
        return True
    if i.reason != MISSING:
        return False
    if i.detail == NO_UNACCEPTED_CDR and _within(unaccepted_span(w, a), i.at_ms):
        return True
    if not a.unpublished or not _within(unpublished_span(w, in_flight_ms), i.at_ms):
        return False
    return primary_struck(w, i.call_id) is not False


def _counted_allowance(
    budget: Budget,
    cls: str,
    kind: str,
    items: Sequence[Impact],
    run_cps: float,
    outage: float,
    w: Window,
    in_flight_ms: float,
    primary_struck: PrimaryStruck,
) -> float:
    """A counted class's allowance in a window; for a `cdr_mismatch` kind, its
    allowance plus every impact its per-impact allowances excuse, and for
    `duplicate` never under `ACCEPTED_DUPLICATES`."""
    if cls != CDR_MISMATCH:
        return budget.classes.get(cls, 0.0)
    floor = float(ACCEPTED_DUPLICATES) if kind == DUPLICATE else 0.0
    a = budget.cdr_mismatch.get(kind)
    if a is None:
        return floor
    return max(floor, a.allowed(run_cps, outage) + sum(1 for i in items if excused(a, i, w, in_flight_ms, primary_struck)))


def _holding(windows: list[Window], at_ms: float) -> Window | None:
    return next((w for w in windows if w.holds(at_ms)), None)


def _budget_window(windows: list[Window], imp: Impact) -> Window | None:
    """The window a budgetable impact belongs to: the one holding its instant;
    for a setup that failed outside every window (timed out, a late final, a
    treatment's unexpected ending before answer), the first window open while
    it was pending: its INVITE went out into the fault, and its end came after
    the window closed."""
    if imp.cls in (SILENT_AFTER_PROVISIONAL, FINAL_LATE):
        return _first_pending(windows, imp)
    w = _holding(windows, imp.at_ms)
    if w is not None or imp.answered or imp.cls not in (SETUP_FAILED, UNEXPECTED_ENDING):
        return w
    return _first_pending(windows, imp)


def _first_pending(windows: list[Window], imp: Impact) -> Window | None:
    """The first window open while the setup was pending."""
    return next((w for w in windows if w.opened_at_ms <= imp.at_ms and imp.started_at_ms <= w.closed_at_ms), None)


def _counted_window(windows: list[Window], imp: Impact, in_flight_ms: float) -> Window | None:
    """The window a counted impact belongs to: the one holding its instant; for
    a missing CDR outside every window, the first opening within `in_flight_ms`
    after the call's end, since its CDR was still in the sink then; for a
    duplicate one, the last window the call's lifetime overlapped."""
    w = _holding(windows, imp.at_ms)
    if w is not None or imp.cls != CDR_MISMATCH:
        return w
    if imp.reason == DUPLICATE:
        met = [w for w in windows if w.opened_at_ms <= imp.at_ms and imp.started_at_ms <= w.closed_at_ms]
        return max(met, key=lambda w: w.opened_at_ms, default=None)
    if imp.reason != MISSING:
        return None
    return next((w for w in windows if imp.at_ms < w.opened_at_ms <= imp.at_ms + in_flight_ms), None)


def excused_in_window(
    windows: list[Window], budgets: dict[str, Budget], in_flight_ms: float, primary_struck: PrimaryStruck = no_owners
) -> Callable[[Impact], bool]:
    """Whether a counted impact is one its window's per-impact allowance
    excuses (`excused`); one outside every window is not."""

    def check(i: Impact) -> bool:
        w = _counted_window(windows, i, in_flight_ms)
        if w is None or i.cls != CDR_MISMATCH:
            return False
        a = budget_of(w, budgets).cdr_mismatch.get(i.reason or "")
        return a is not None and excused(a, i, w, in_flight_ms, primary_struck)

    return check


def budget_of(w: Window, budgets: dict[str, Budget]) -> Budget:
    if not w.budget:
        return NO_BUDGET
    budget = budgets.get(w.budget)
    if budget is None:
        raise ValueError(f"window {w.event}: budget {w.budget!r} is not in the run directory")
    return budget


def judge(
    windows: list[Window],
    impacts: list[Impact],
    latencies: list[SetupLatency],
    budgets: dict[str, Budget],
    setup_slow_ms: float,
    cps: dict[str, float],
    counted: Sequence[Impact] = (),
    stall_of: StallOf = lambda _lat: None,
    run_cps: float = 0.0,
    cdr_in_flight_ms: float = 0.0,
    primary_struck: PrimaryStruck = no_owners,
) -> Judged:
    """`run_cps` is the summed offered rate of the streams that run for the
    whole load, the rate a counted allowance in seconds reads;
    `cdr_in_flight_ms` how long a CDR stays in the system under test's sink
    after its call ends (the profile's `cdr_in_flight_s`); `primary_struck`
    whether a window struck a call's primary, as its capture read it."""
    in_window: dict[str, list[Impact]] = defaultdict(list)
    dialog_in_window: dict[str, list[Impact]] = defaultdict(list)
    counted_in_window: dict[str, list[Impact]] = defaultdict(list)
    slow_in_window: dict[str, list[SetupLatency]] = defaultdict(list)
    outside: dict[tuple[str, str, int, str, bool], list[Impact | SetupLatency]] = defaultdict(list)
    in_dialog: list[Json] = []
    stalled: list[tuple[SetupLatency, Stall]] = []

    for imp in impacts:
        if imp.setup_lost or imp.cls == FINAL_LATE:
            w = _budget_window(windows, imp)
            if w is None:
                outside[(imp.cls, imp.stream, imp.code or 0, imp.reason or "", imp.retry_after)].append(imp)
            else:
                in_window[w.event].append(imp)
            continue
        holder = _charging(windows, imp, budgets)
        if holder is not None:
            dialog_in_window[holder.event].append(imp)
            continue
        candidates = [w.event for w in candidate_windows(windows, imp.started_at_ms, imp.at_ms)]
        if not candidates:
            outside[(imp.cls, imp.stream, imp.code or 0, imp.reason or "", False)].append(imp)
            continue
        entry: Json = {
            "class": imp.cls,
            "stream": imp.stream,
            "call_id": imp.call_id,
            "at_ms": imp.at_ms,
            "candidate_windows": candidates,
        }
        if imp.detail:
            entry["detail"] = imp.detail
        in_dialog.append(entry)

    for imp in counted:
        w = _counted_window(windows, imp, cdr_in_flight_ms)
        if w is not None:
            counted_in_window[w.event].append(imp)
            continue
        overlapped = [w.event for w in windows if w.opened_at_ms <= imp.at_ms and imp.started_at_ms <= w.closed_at_ms]
        if not overlapped:
            outside[(imp.cls, "", 0, imp.reason or "", False)].append(imp)
            continue
        entry = {"class": imp.cls, "stream": imp.stream, "call_id": imp.call_id, "at_ms": imp.at_ms}
        entry |= {"candidate_windows": overlapped, "reason": imp.reason or ""}
        in_dialog.append({**entry, "detail": imp.detail} if imp.detail else entry)

    for lat in latencies:
        w = _holding(windows, lat.at_ms)
        budget = budget_of(w, budgets) if w is not None else None
        threshold = setup_slow_ms
        if budget is not None and budget.setup_slow.threshold_ms is not None:
            threshold = budget.setup_slow.threshold_ms
        if lat.ms <= threshold:
            continue
        stall = stall_of(lat)
        if stall is not None:
            stalled.append((lat, stall))
        elif w is None:
            outside[(SETUP_SLOW, lat.stream, 0, "", False)].append(lat)
        else:
            slow_in_window[w.event].append(lat)

    per_window: dict[str, list[Json]] = {}
    for w in windows:
        budget = budget_of(w, budgets)
        mine = in_window.get(w.event, [])
        out_s = outage_s(w)
        rows = _keyed(SETUP_FAILED, [i for i in mine if i.cls == SETUP_FAILED], budget.setup_failed, cps, out_s)
        silent: dict[str, list[Impact]] = defaultdict(list)
        late: dict[str, list[Impact]] = defaultdict(list)
        for imp in mine:
            if imp.cls == SILENT_AFTER_PROVISIONAL:
                silent[imp.stream].append(imp)
            elif imp.cls == FINAL_LATE:
                late[imp.stream].append(imp)
        rows += [_row(SILENT_AFTER_PROVISIONAL, s, items, 0, cps.get(s, 0.0)) for s, items in sorted(silent.items())]
        rows += [r for s, items in sorted(late.items()) for r in _final_late_rows(s, items, budget, cps.get(s, 0.0))]
        rows += _keyed(UNEXPECTED_ENDING, [i for i in mine if i.cls == UNEXPECTED_ENDING], budget.unexpected_ending, cps, out_s)
        rows += _in_dialog_rows(dialog_in_window.get(w.event, []), budget.in_dialog, cps)
        by_stream: dict[str, list[SetupLatency]] = defaultdict(list)
        for lat in slow_in_window.get(w.event, []):
            by_stream[lat.stream].append(lat)
        for stream, lats in sorted(by_stream.items()):
            rate = cps.get(stream, 0.0)
            rows.append(_row(SETUP_SLOW, stream, lats, budget.setup_slow.allowed(rate, out_s), rate))
        by_class: dict[tuple[str, str], list[Impact]] = defaultdict(list)
        for imp in counted_in_window.get(w.event, []):
            by_class[(imp.cls, imp.reason or "")].append(imp)
        for (cls, kind), items in sorted(by_class.items()):
            allowed = _counted_allowance(budget, cls, kind, items, run_cps, out_s, w, cdr_in_flight_ms, primary_struck)
            row = _row(cls, "", items, allowed, 0.0)
            if kind:
                row["reason"] = kind
            rows.append(row)
        per_window[w.event] = rows

    unattributed: list[Json] = []
    for (cls, stream, code, reason, retry_after), items in sorted(outside.items()):
        row = _row(cls, stream, items, 0, cps.get(stream, 0.0))
        row["finding"] = True
        if cls in (SETUP_FAILED, UNEXPECTED_ENDING):
            row["code"] = code
        if reason:
            row["reason"] = reason
        if retry_after:
            row["retry_after"] = True
        unattributed.append(row)
    return Judged(per_window=per_window, in_dialog=in_dialog, unattributed=unattributed, stalled=stalled)
