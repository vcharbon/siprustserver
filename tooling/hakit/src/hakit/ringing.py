"""The answered calls whose ringing a killed worker took with it (docs/guide/ha.md,
R1, exception 2): a 180 or 183 its receiver owes no PRACK is not sent again, so the
caller of such a call never hears it.

The row `ringing_lost` of a window whose calls' owners are read (`owners`) and that
killed a worker (`WORKER_KILLS`; no other loss is judged), over the calls whose
primary the window struck:

- `calls`, the population: the calls in setup as the signal left (`killed_at_ms` of
  the step's facts: begun at or before it, no final yet), whatever their ending,
  whose shape rings. The signal kills a little later: a call begun from it to the
  proven death (`dead_at_ms`) is in it when its ringing was lost, which shows that
  the worker had taken it;
- `count`: those of them answered whose caller never heard the ringing;
- `allowed`: `LOST_RINGING_PCT` % of `calls`, `LOST_RINGING_FLOOR` at least; more is
  a finding;
- `unread`: the calls whose owner was not read. They add nothing to `calls`, and a
  ringing lost among them counts.

What a caller hears: where the record counts each side's messages, each of 180 and
183, for a call a callee rang and whose caller sent no PRACK; elsewhere, any
provisional. A shape rings with a status where most of the run's answered calls of
it that met no such kill heard it: one the treatment never relays is not lost.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from . import jsonval as jv
from .jsonval import Json
from .judge import ALL_CALL_IDS, MAX_CALL_IDS, PrimaryStruck
from .windows import Window

RINGING_LOST = "ringing_lost"
WORKER_KILLS = ("kill_worker", "kill_worker_held")
# The load test's limit on the ringing one worker's loss costs: 2 % of the calls in
# setup on it.
LOST_RINGING_PCT = 2
# The fewest lost ringings a window may hold, the 2 % of 150 calls: where the true
# share is 1 %, a window of 50 calls holds more than 3 once in 500, more than 1 once in 11.
LOST_RINGING_FLOOR = 3
RINGING = ("180 (INVITE)", "183 (INVITE)")
ANY_PROVISIONAL = "provisional"

type _Sound = tuple[str, str]


@dataclass
class _Kill:
    """One window's kill: the signal, the proven death, and the calls it may have
    met, those of an unread owner apart."""

    event: str
    at_ms: float
    dead_at_ms: float
    met: list[Json] = field(default_factory=list[Json])
    unread: list[Json] = field(default_factory=list[Json])


def _kill_of(w: Window) -> _Kill | None:
    for incident in WORKER_KILLS:
        facts = jv.opt_obj(w.facts.get(incident, {}), "inject") or {}
        at = jv.opt_number(facts, "killed_at_ms")
        if at is not None:
            return _Kill(w.event, at, jv.number(facts, "dead_at_ms", at))
    return None


def _count(side: Json, label: str, what: str) -> int:
    return int(jv.number(jv.obj(side, label), what)) if label in side else 0


def heard(r: Json) -> dict[str, bool]:
    """Each ringing the call's caller may have heard, and whether she did; none
    where no callee rang, or where she sent a PRACK."""
    if "messages" not in r:
        return {ANY_PROVISIONAL: jv.opt_number(r, "first_provisional_at_ms") is not None}
    messages = jv.obj(r, "messages")
    roles = {jv.string(leg, "role") for leg in jv.objs(r, "legs")} if "legs" in r else set[str]()
    callees = [jv.obj(messages, side) for side in messages if side in roles]
    callers = [jv.obj(messages, side) for side in messages if side not in roles]
    rung = any(_count(c, label, "sent") for c in callees for label in RINGING)
    if not rung or any(_count(c, "PRACK", "sent") for c in callers):
        return {}
    return {label: any(_count(c, label, "received") for c in callers) for label in RINGING}


def _may_have_met(r: Json, kill: _Kill) -> bool:
    """In setup at some instant from the signal to the proven death."""
    ended = jv.opt_number(r, "setup_ended_at_ms")
    return jv.number(r, "started_at_ms") <= kill.dead_at_ms and kill.at_ms < (jv.number(r, "ended_at_ms") if ended is None else ended)


def _answered(r: Json) -> bool:
    return jv.opt_number(r, "answered_at_ms") is not None


def ringing_rows(windows: Iterable[Window], records: Iterable[Json], primary_struck: PrimaryStruck) -> dict[str, Json]:
    """The `ringing_lost` row of each of `windows` that killed a worker, by event."""
    kills = [(w, k) for w in windows if (k := _kill_of(w)) is not None]
    rang: Counter[_Sound] = Counter()
    silent: Counter[_Sound] = Counter()
    for r in records:
        met = [(w, k) for w, k in kills if _may_have_met(r, k)]
        for w, k in met:
            primary = primary_struck(w, jv.string(r, "call_id"))
            if primary is not False:
                (k.unread if primary is None else k.met).append(r)
        if not met and _answered(r):
            for label, was in heard(r).items():
                (rang if was else silent)[(jv.string(r, "shape"), label)] += 1
    rings = {sound for sound, n in rang.items() if n > silent[sound]}
    return {k.event: _row(k, rings) for _, k in kills}


def _row(kill: _Kill, rings: set[_Sound]) -> Json:
    shapes = {shape for shape, _ in rings}

    def lost(r: Json) -> bool:
        shape = jv.string(r, "shape")
        return _answered(r) and any(not was and (shape, label) in rings for label, was in heard(r).items())

    def counted(calls: list[Json]) -> list[Json]:
        return [r for r in calls if jv.string(r, "shape") in shapes and (jv.number(r, "started_at_ms") <= kill.at_ms or lost(r))]

    met, unread = counted(kill.met), counted(kill.unread)
    ids = [jv.string(r, "call_id") for r in met + unread if lost(r)]
    allowed = max(LOST_RINGING_FLOOR, len(met) * LOST_RINGING_PCT // 100)
    return {
        "class": RINGING_LOST,
        "count": len(ids),
        "allowed": allowed,
        "calls": len(met),
        "unread": len(unread),
        "finding": len(ids) > allowed,
        "call_ids": ids[:MAX_CALL_IDS],
        ALL_CALL_IDS: ids,
    }
