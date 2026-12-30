"""The calls that were silent around a window's loss (budget `quiet`, ADR-0089).

Over TCP and TLS a message on its way as a machine is lost may be lost with it:
a call that sent and took none from `before_ms` before the loss to `after_ms`
after it goes on as if nothing happened, and any other may end. Each silent
call must end with no impact at all from the window's strike to the next
window's, whatever the budget allows the others, and the window must hold at
least `min_calls` of them once the run answered any call before it.

The loss is the strike, from its `inject` to its own `injected` since it lies
between the two (`at: strike`); or each end of a connection of the call's
parties inside the window (`at: connection_end`), the instant a planned stop
has, on the generator's own clock. A party that had no connection back within
`after_ms` of such an end leaves its calls unjudged: what they may expect
supposes peers that connect again at once.
"""

from __future__ import annotations

from collections.abc import Iterable

from . import jsonval as jv
from .established import whole_row
from .jsonval import Json
from .model import QuietRule
from .windows import Window

QUIET = "quiet"
AT_STRIKE = "strike"


def _losses(w: Window, rule: QuietRule, record: Json) -> list[tuple[float, float]]:
    """The spans the loss lies in, for the call of `record`; none when it met
    none, or its party was late to connect again."""
    if rule.at == AT_STRIKE:
        strike, struck = w.strike(), w.struck()
        return [] if strike is None or struck is None else [(strike, struck)]
    ends = [e for e in jv.objs(record, "connections_ended") if w.holds(jv.number(e, "at_ms"))]
    again = [jv.opt_number(e, "again_after_ms") for e in ends]
    if any(a is None or a > rule.after_ms for a in again):
        return []
    return [(jv.number(e, "at_ms"), jv.number(e, "at_ms")) for e in ends]


def _is_silent(rule: QuietRule, record: Json, losses: list[tuple[float, float]]) -> bool:
    """Whether the call was up all through `losses` and their silences, and
    crossed no message in them, which only a record that dates them tells."""
    if "messages_at_ms" not in record:
        return False
    answered, ended = jv.opt_number(record, "answered_at_ms"), jv.number(record, "ended_at_ms")
    spans = [(first - rule.before_ms, last + rule.after_ms) for first, last in losses]
    messages = jv.numbers(record, "messages_at_ms")
    return (
        bool(spans)
        and answered is not None
        and all(answered < since and until < ended for since, until in spans)
        and not any(since <= at <= until for at in messages for since, until in spans)
    )


def quiet_row(
    w: Window, rule: QuietRule, records: Iterable[Json], hurts: Iterable[tuple[str, float]], until_ms: float
) -> Json:
    """The window's `quiet` row, as `established`'s: the silent calls, and
    those of them an impact hurt."""
    strike = w.strike()
    calls: list[str] = []
    answered_before = False
    for r in records:
        answered = jv.opt_number(r, "answered_at_ms")
        answered_before = answered_before or (strike is not None and answered is not None and answered < strike)
        if _is_silent(rule, r, _losses(w, rule, r)):
            calls.append(jv.string(r, "call_id"))
    hurt = {c for c, at in hurts if strike is not None and strike <= at < until_ms}
    return whole_row(QUIET, calls, hurt, rule.min_calls, answered_before)
