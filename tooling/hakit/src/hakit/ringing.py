"""The answered calls whose ringing a lost worker took with it (docs/guide/ha.md,
R1, exception 2): a 180 or 183 sent with no PRACK is not sent again, so the caller
of such a call hears nothing before its answer.

The row `ringing_lost` of a crash window whose calls' owners are read (`owners`),
over the calls in setup at the window's strike (started at or before it, no final
yet) whose primary the window struck:

- `calls`, the population: those of them, whatever their ending, whose shape rings;
- `count`: the answered ones whose caller heard no ringing. Where the record counts
  each side's messages, that is a 180 or 183 a callee sent on a leg that took no
  PRACK and the caller never received; elsewhere, no provisional at all;
- `allowed`: `LOST_RINGING_PCT` % of `calls`, `LOST_RINGING_FLOOR` at least; more is
  a finding;
- `unread`: the calls in setup whose owner was not read. They add nothing to
  `calls`, and a ringing lost among them counts.

A shape rings with a status where most of the run's answered calls of it, in setup
at no such strike, heard that status: one the treatment never relays is not lost.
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
class _Tally:
    population: list[Json] = field(default_factory=list[Json])
    unread: list[Json] = field(default_factory=list[Json])


def _count(side: Json, label: str, what: str) -> int:
    return int(jv.number(jv.obj(side, label), what)) if label in side else 0


def heard(r: Json) -> dict[str, bool]:
    """Each ringing of the call and whether its caller heard it: the 180 and the
    183 a callee's leg with no PRACK sent, or the one provisional a record with no
    message counts tells of."""
    if "messages" not in r:
        return {ANY_PROVISIONAL: jv.opt_number(r, "first_provisional_at_ms") is not None}
    messages = jv.obj(r, "messages")
    roles = {jv.string(leg, "role") for leg in jv.objs(r, "legs")} if "legs" in r else set[str]()
    callees = [jv.obj(messages, side) for side in messages if side in roles]
    callers = [jv.obj(messages, side) for side in messages if side not in roles]
    unpracked = [c for c in callees if not _count(c, "PRACK", "received")]
    return {
        label: any(_count(c, label, "received") for c in callers)
        for label in RINGING
        if any(_count(c, label, "sent") for c in unpracked)
    }


def _in_setup(r: Json, strike: int) -> bool:
    ended = jv.opt_number(r, "setup_ended_at_ms")
    return jv.number(r, "started_at_ms") <= strike < (jv.number(r, "ended_at_ms") if ended is None else ended)


def _answered(r: Json) -> bool:
    return jv.opt_number(r, "answered_at_ms") is not None


def ringing_rows(windows: Iterable[Window], records: Iterable[Json], primary_struck: PrimaryStruck) -> dict[str, Json]:
    """The `ringing_lost` row of each of `windows`, the crash windows, by event."""
    struck = [(w, at, _Tally()) for w in windows if (at := w.strike()) is not None]
    rang: Counter[_Sound] = Counter()
    silent: Counter[_Sound] = Counter()
    for r in records:
        met = [(w, t) for w, at, t in struck if _in_setup(r, at)]
        for w, t in met:
            primary = primary_struck(w, jv.string(r, "call_id"))
            if primary is not False:
                (t.unread if primary is None else t.population).append(r)
        if not met and _answered(r):
            for label, was in heard(r).items():
                (rang if was else silent)[(jv.string(r, "shape"), label)] += 1
    rings = {sound for sound, n in rang.items() if n > silent[sound]}
    shapes = {shape for shape, _ in rings}

    def lost(r: Json) -> bool:
        shape = jv.string(r, "shape")
        return _answered(r) and any(not was and (shape, label) in rings for label, was in heard(r).items())

    return {w.event: _row(t, shapes, [jv.string(r, "call_id") for r in t.population + t.unread if lost(r)]) for w, _, t in struck}


def _row(t: _Tally, shapes: set[str], lost: list[str]) -> Json:
    calls = sum(1 for r in t.population if jv.string(r, "shape") in shapes)
    allowed = max(LOST_RINGING_FLOOR, calls * LOST_RINGING_PCT // 100)
    return {
        "class": RINGING_LOST,
        "count": len(lost),
        "allowed": allowed,
        "calls": calls,
        "unread": sum(1 for r in t.unread if jv.string(r, "shape") in shapes),
        "finding": len(lost) > allowed,
        "call_ids": lost[:MAX_CALL_IDS],
        ALL_CALL_IDS: lost,
    }
