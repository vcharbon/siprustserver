"""The planned events of a profile: when each fires, and how long its window may last."""

from __future__ import annotations

from dataclasses import dataclass

from .jsonval import as_obj
from .model import Incident
from .profile import EventSpec, Profile


@dataclass(frozen=True)
class PlannedEvent:
    seq: int
    at_s: float
    spec: EventSpec
    duration_s: float
    expected_s: float
    settle_s: float
    # `m` for a manual event; a scheduled one has none.
    prefix: str = ""

    @property
    def event_id(self) -> str:
        return f"{self.prefix}{self.seq:03d}-{self.spec.label}"

    @property
    def window_end_s(self) -> float:
        """The planned close used by the dry-run overlap check (ADR-0049 §3.7)."""
        return self.at_s + self.expected_s + self.settle_s


def target_of(inc: Incident, spec: EventSpec) -> tuple[str, str | None, str]:
    """The selector, namespace (`None`: the lab's) and pick `inc` fires on in
    an event of `spec`: the event's `target` over the incident's, keyed by
    incident name when the event fires several."""
    raw = spec.target.get(inc.name, {}) if len(spec.incidents) > 1 else spec.target
    over = as_obj(raw)
    base = inc.target
    selector = str(over.get("selector", base.selector if base else ""))
    namespace = over.get("namespace", base.namespace if base else None)
    pick = str(over.get("pick", base.pick if base else "one"))
    return selector, None if namespace is None else str(namespace), pick


def plan_event(
    seq: int, at_s: float, spec: EventSpec, profile: Profile, incidents: dict[str, Incident], prefix: str = ""
) -> PlannedEvent:
    incs = [incidents[n] for n in spec.incidents]
    duration = spec.duration_s if spec.duration_s is not None else max(i.duration_s for i in incs)
    if spec.expected_s is not None:
        expected = spec.expected_s
    elif spec.duration_s is not None:
        expected = duration + 60
    else:
        expected = max(i.expected_s for i in incs)
    if spec.expected_s is None:
        expected += spec.stagger_s * (len(incs) - 1)
    settle = spec.settle_s if spec.settle_s is not None else profile.settle_s
    return PlannedEvent(
        seq=seq, at_s=at_s, spec=spec, duration_s=duration, expected_s=expected, settle_s=settle, prefix=prefix
    )


def plan(profile: Profile, incidents: dict[str, Incident]) -> list[PlannedEvent]:
    """Every scheduled event that fires before the load ends, in time order."""
    sched = profile.schedule
    if sched is None:
        return []
    if sched.at:
        ordered = sorted(sched.at, key=lambda e: e.at_s or 0.0)
        return [
            plan_event(i + 1, e.at_s or 0.0, e, profile, incidents)
            for i, e in enumerate(ordered)
            if (e.at_s or 0.0) < profile.duration_s
        ]
    out: list[PlannedEvent] = []
    t = sched.first_at_s or 0.0
    interval = sched.interval_s or profile.duration_s
    i = 0
    while t < profile.duration_s:
        spec = sched.cycle[i % len(sched.cycle)]
        out.append(plan_event(i + 1, t, spec, profile, incidents))
        i += 1
        t = (sched.first_at_s or 0.0) + i * interval
    return out


def overlaps(events: list[PlannedEvent]) -> list[str]:
    """Pairs of planned windows that overlap: the dry-run refuses them."""
    errs: list[str] = []
    for a, b in zip(events, events[1:]):
        if b.at_s < a.window_end_s:
            errs.append(
                f"event {b.event_id} at {b.at_s:g}s opens before {a.event_id}'s window closes "
                f"({a.at_s:g}s + expected {a.expected_s:g}s + settle {a.settle_s:g}s = {a.window_end_s:g}s)"
            )
    return errs


def crowded(events: list[PlannedEvent], call_life_s: float) -> list[str]:
    """Pairs of planned windows closer than the longest call: a call alive when
    the first closes may still be up when the second opens. Overlapping pairs
    are `overlaps`' to report."""
    errs: list[str] = []
    for a, b in zip(events, events[1:]):
        clear_s = a.window_end_s + call_life_s
        if a.window_end_s <= b.at_s < clear_s:
            errs.append(
                f"event {b.event_id} at {b.at_s:g}s opens {b.at_s - a.window_end_s:g}s after {a.event_id}'s window "
                f"closes at {a.window_end_s:g}s, under the longest call life {call_life_s:g}s: a call may meet both "
                f"(first at {clear_s:g}s, or set schedule.calls_span_windows)"
            )
    return errs
