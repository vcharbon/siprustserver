"""The calls silent around each loss of a window (budget `quiet`, ADR-0089).

Over TCP and TLS a message on its way as a machine is lost may be lost with it:
a call that crossed none from `before_ms` before the loss to `after_ms` after it
goes on as if nothing happened, its next message relayed at most `late_ms` late,
and any other may end. Each silent call must end with no impact at all from the
window's strike to the next window's, whatever the budget allows the others, and
each stream must hold at least `min_calls` of them once it answered any call
before the window.

A window holds up to two kinds of loss, each with its own silence, and a call is
silent around all of them. The `strike` lies between its `inject` and its own
`injected`. A `connection_end` is each end, past the strike's silence, of a
connection of the generator's parties: a proxy that stops, or an address a proxy
takes back. A budget that names it judges only the calls that met such an end,
those of a proxy that held nothing prove nothing. A call still up whose parties
had no connection back in time is not judged but counted in `reconnected_late`:
the guarantee supposes peers that connect again at once, so the run is invalid.

After a worker's loss the silent calls of the workers that stayed count too:
nothing in a record says which worker held a call.

A call the system under test cuts inside the silence was silent until then: the
messages of its cut do not excuse it.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

from . import jsonval as jv
from .established import whole_row
from .jsonval import Json
from .model import QuietRule, Silence
from .reconcile import integrity
from .windows import Window

QUIET = "quiet"
# How long before its end the messages of a cut begin.
CUT_WITHIN_MS = 1_000


@dataclass(frozen=True)
class _Span:
    """A silence asked of a call, around the loss that began at `loss`."""

    loss: float
    since: float
    until: float
    late_ms: float


@dataclass
class _Stream:
    silent: list[str] = field(default_factory=list[str])
    late: set[str] = field(default_factory=set[str])
    reconnected_late: int = 0
    answered_before: bool = False


def _span(silence: Silence, first: float, last: float) -> _Span:
    return _Span(first, first - silence.before_ms, last + silence.after_ms, silence.late_ms)


def _spans(w: Window, rule: QuietRule, record: Json, until_ms: float) -> list[_Span] | None:
    """The silences asked of the call of `record`, none when it met no loss;
    None when a party of it was late to connect again."""
    strike, struck = w.strike(), w.struck()
    if strike is None or struck is None:
        return []
    spans = [] if rule.strike is None else [_span(rule.strike, strike, struck)]
    if (silence := rule.connection_end) is None:
        return spans
    past: float = spans[0].until if spans else strike
    since = max(strike, jv.number(record, "started_at_ms"))
    ends = [e for e in jv.objs(record, "connections_ended") if since <= jv.number(e, "at_ms") < until_ms]
    for end in ends:
        at, again = jv.number(end, "at_ms"), jv.opt_number(end, "again_after_ms")
        owed = at + silence.after_ms
        if at >= past and (jv.number(record, "ended_at_ms") > owed if again is None else at + again > owed):
            return None
        if at + silence.after_ms > past:
            spans.append(_span(silence, at, at))
    return spans if ends else []


def _is_silent(record: Json, spans: list[_Span]) -> bool:
    """Whether the call was up all through `spans` and crossed no message in
    them, both until its cut where the system under test cut it."""
    answered, ended = jv.opt_number(record, "answered_at_ms"), jv.number(record, "ended_at_ms")
    messages = jv.numbers(record, "messages_at_ms")
    asked = any(jv.string(f, "kind") == "dialog_request" for f in jv.objs(record, "failures"))
    if jv.string(record, "ending") == "cut" and not asked:
        messages = [at for at in messages if at < ended - CUT_WITHIN_MS]
        spans = [s for s in spans if s.loss <= ended]
        up = bool(spans)
    else:
        up = all(s.until < ended for s in spans)
    return (
        up
        and answered is not None
        and all(answered < s.since for s in spans)
        and not any(s.since <= at <= s.until for at in messages for s in spans)
    )


def _is_late(record: Json, spans: list[_Span]) -> bool:
    """Whether the call's first message past its silences was relayed later
    than the last of them allows: its next one is that relay, or its answer."""
    last = max(spans, key=lambda s: s.until)
    after = sorted(at for at in jv.numbers(record, "messages_at_ms") if at > last.until)
    return len(after) > 1 and after[1] - after[0] > last.late_ms


def late_reconnections(w: Window, rows: Iterable[Json]) -> list[Json]:
    """The integrity findings of the window's `quiet` rows."""
    return [
        integrity(
            "late_reconnection",
            f"{late} calls not judged: a party had no connection back in time",
            event=w.event,
            stream=jv.string(r, "stream"),
        )
        for r in rows
        if r["class"] == QUIET and (late := jv.opt_int(r, "reconnected_late"))
    ]


def quiet_rows(
    w: Window, rule: QuietRule, records: Iterable[Json], hurts: Iterable[tuple[str, float]], until_ms: float
) -> list[Json]:
    """The window's `quiet` rows, one per stream whose records date their
    messages, as `established`'s: the silent calls, and those of them an impact
    hurt or that were relayed late. With no such stream, one row of no call."""
    strike = w.strike()
    streams: dict[str, _Stream] = defaultdict(_Stream)
    undated = _Stream()
    for r in records:
        dated = "messages_at_ms" in r
        of = streams[jv.string(r, "stream")] if dated else undated
        answered = jv.opt_number(r, "answered_at_ms")
        of.answered_before |= strike is not None and answered is not None and answered < strike
        if not dated:
            continue
        spans = _spans(w, rule, r, until_ms)
        if spans is None:
            of.reconnected_late += 1
        elif spans and _is_silent(r, spans):
            of.silent.append(jv.string(r, "call_id"))
            if _is_late(r, spans):
                of.late.add(jv.string(r, "call_id"))
    hurt = {c for c, at in hurts if strike is not None and strike <= at < until_ms}
    if not streams:
        return [whole_row(QUIET, [], hurt, rule.min_calls, undated.answered_before)]
    return [
        {
            **whole_row(QUIET, of.silent, hurt | of.late, rule.min_calls, of.answered_before),
            "stream": name,
            "late": len(of.late),
            "reconnected_late": of.reconnected_late,
        }
        for name, of in sorted(streams.items())
    ]
