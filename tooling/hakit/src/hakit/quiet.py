"""The calls silent around each loss of a window (budget `quiet`, ADR-0089).

Over TCP and TLS a message on its way as a machine is lost may be lost with it:
a call that crossed none from `before_ms` before the loss to `after_ms` after it
goes on as if nothing happened, and any other may end. Each silent call must
end with no impact at all from the window's strike to the next window's,
whatever the budget allows the others, and the window must hold at least
`min_calls` of them once the run answered any call before it.

A window holds up to two kinds of loss, each with its own silence, and a call is
silent around all of them. The `strike` lies between its `inject` and its own
`injected`. A `connection_end` is each end, past the strike's silence, of a
connection of the call's parties: a proxy that stops, or an address a proxy
takes back. Those parties connect again at once, or the calls of one that had
no connection back within `after_ms` go unjudged.
"""

from __future__ import annotations

from collections.abc import Iterable

from . import jsonval as jv
from .established import whole_row
from .jsonval import Json
from .model import QuietRule
from .windows import Window

QUIET = "quiet"


def _silences(w: Window, rule: QuietRule, record: Json, until_ms: float) -> list[tuple[float, float]] | None:
    """The spans the call of `record` must cross no message in; None when it is
    not judged: it met no loss, or a party of it was late to connect again."""
    strike, struck = w.strike(), w.struck()
    if strike is None or struck is None:
        return None
    spans: list[tuple[float, float]] = []
    past: float = strike
    if rule.strike is not None:
        past = struck + rule.strike.after_ms
        spans.append((strike - rule.strike.before_ms, past))
    if (silence := rule.connection_end) is not None:
        for end in jv.objs(record, "connections_ended"):
            at, again = jv.number(end, "at_ms"), jv.opt_number(end, "again_after_ms")
            if not past <= at < until_ms:
                continue
            if again is None or again > silence.after_ms:
                return None
            spans.append((at - silence.before_ms, at + silence.after_ms))
    return spans or None


def _is_silent(record: Json, spans: list[tuple[float, float]]) -> bool:
    """Whether the call was up all through `spans` and crossed no message in
    them, which only a record that dates its messages tells."""
    if "messages_at_ms" not in record:
        return False
    answered, ended = jv.opt_number(record, "answered_at_ms"), jv.number(record, "ended_at_ms")
    messages = jv.numbers(record, "messages_at_ms")
    return (
        answered is not None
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
        spans = _silences(w, rule, r, until_ms)
        if spans is not None and _is_silent(r, spans):
            calls.append(jv.string(r, "call_id"))
    hurt = {c for c, at in hurts if strike is not None and strike <= at < until_ms}
    return whole_row(QUIET, calls, hurt, rule.min_calls, answered_before)
