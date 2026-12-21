"""Incident windows rebuilt from a run's `events.jsonl` (ADR-0049 §3.5).

A window opens at its event's first `inject` and closes `settle_s` after its
last `recovered`; `close_on_recovery` moves the close to `settle_s` after the
instant traffic is back when that is later, and to the maximum while it is not
back. An event with a `failed` phase, or one that never recovered, closes at
its maximum (every timeout and the hold, plus `settle_s`) with status
`incident_failed`.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import jsonval as jv
from .jsonval import Json


@dataclass(frozen=True)
class Phase:
    phase: str
    at_ms: int
    step: str


@dataclass
class Window:
    event: str
    source: str
    incidents: list[str]
    budget: str
    status: str
    opened_at_ms: int
    closed_at_ms: int
    phases: list[Phase] = field(default_factory=lambda: [])
    facts: dict[str, Json] = field(default_factory=lambda: {})
    settle_ms: int = 0
    max_close_ms: int = 0

    def holds(self, at_ms: float) -> bool:
        return self.opened_at_ms <= at_ms <= self.closed_at_ms

    def first(self, phase: str) -> int | None:
        return next((p.at_ms for p in self.phases if p.phase == phase), None)

    def last(self, phase: str) -> int | None:
        return max((p.at_ms for p in self.phases if p.phase == phase), default=None)

    def lived_through_inject(self, started_at_ms: float, until_ms: float) -> bool:
        """Whether a call up from `started_at_ms` to `until_ms` met one of the
        window's injects."""
        return any(p.phase == "inject" and started_at_ms <= p.at_ms <= until_ms for p in self.phases)

    def lived_through_strike(self, started_at_ms: float, until_ms: float) -> bool:
        """Whether a call up from `started_at_ms` to `until_ms` met the
        window's strike."""
        strike = self.strike()
        return strike is not None and started_at_ms <= strike <= until_ms

    def strike(self) -> int | None:
        """The window's strike: its last incident's `inject`, the fault its
        calls met under every fault injected before it (a crash after the
        delay that sets its stage); None for a window never injected."""
        return self.last("inject")

    def struck(self) -> int | None:
        """The strike's own `injected` (the fault proven applied), else the
        strike itself."""
        strike = self.strike()
        if strike is None:
            return None
        step = next(p.step for p in self.phases if p.phase == "inject" and p.at_ms == strike)
        done = [p.at_ms for p in self.phases if p.phase == "injected" and p.step == step and p.at_ms >= strike]
        return min(done, default=strike)

    def close_on_recovery(self, back_at_ms: list[float | None], limit_ms: int) -> None:
        """Close `settle_s` after the latest stream's return when it is after the
        probe's; at `limit_ms` (the maximum, or the next window's opening) when a
        stream never came back before it."""
        if self.status != "ok" or not back_at_ms:
            return
        if any(b is None for b in back_at_ms):
            self.closed_at_ms = max(self.closed_at_ms, limit_ms)
            return
        latest = max(b for b in back_at_ms if b is not None)
        self.closed_at_ms = max(self.closed_at_ms, min(limit_ms, int(latest) + self.settle_ms))


def candidate_windows(windows: list[Window], started_at_ms: float, at_ms: float) -> list[Window]:
    """The windows an in-dialog loss at `at_ms` of a call started at
    `started_at_ms` may belong to, in the order given: each with an inject
    the call lived through before the loss (its strike included, for a call
    born after a compound event's first fault), and each holding the loss's
    instant."""
    return [w for w in windows if w.lived_through_inject(started_at_ms, at_ms) or w.holds(at_ms)]


def event_line(
    event: str, source: str, incidents: list[str], budget: str, settle_s: float, max_s: float
) -> Json:
    return {
        "kind": "event",
        "event": event,
        "source": source,
        "incidents": incidents,
        "budget": budget,
        "settle_s": settle_s,
        "max_s": max_s,
    }


def phase_line(event: str, step: str, phase: str, at_ms: int) -> Json:
    return {"kind": "phase", "event": event, "step": step, "phase": phase, "at_ms": at_ms}


def facts_line(event: str, step: str, executable: str, facts: Json) -> Json:
    return {"kind": "facts", "event": event, "step": step, "executable": executable, "facts": facts}


def build_windows(lines: list[Json]) -> list[Window]:
    metas: dict[str, Json] = {}
    phases: dict[str, list[Phase]] = {}
    facts: dict[str, dict[str, Json]] = {}
    for line in lines:
        kind = jv.string(line, "kind")
        ev = jv.string(line, "event")
        if kind == "event":
            metas[ev] = line
        elif kind == "phase":
            phases.setdefault(ev, []).append(
                Phase(jv.string(line, "phase"), int(jv.number(line, "at_ms")), jv.string(line, "step"))
            )
        elif kind == "facts":
            per_step = facts.setdefault(ev, {}).setdefault(jv.string(line, "step"), {})
            per_step[jv.string(line, "executable")] = jv.obj(line, "facts")
    out: list[Window] = []
    for ev, meta in metas.items():
        ps = phases.get(ev, [])
        injects = [p.at_ms for p in ps if p.phase == "inject"]
        if not injects:
            continue
        opened = min(injects)
        settle_ms = int(jv.number(meta, "settle_s") * 1000)
        recovered = [p.at_ms for p in ps if p.phase == "recovered"]
        failed = any(p.phase == "failed" for p in ps)
        incidents = jv.strings(meta, "incidents")
        max_close = opened + int(jv.number(meta, "max_s") * 1000) + settle_ms
        if failed or len(recovered) < len(incidents):
            status = "incident_failed"
            closed = max_close
        else:
            status = "ok"
            closed = max(recovered) + settle_ms
        out.append(
            Window(
                event=ev,
                source=jv.string(meta, "source"),
                incidents=incidents,
                budget=jv.string(meta, "budget"),
                status=status,
                opened_at_ms=opened,
                closed_at_ms=closed,
                phases=ps,
                facts=facts.get(ev, {}),
                settle_ms=settle_ms,
                max_close_ms=max(max_close, closed),
            )
        )
    out.sort(key=lambda w: w.opened_at_ms)
    return out
