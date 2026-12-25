"""What a schema cannot express about a profile, checked before anything runs.

References resolve (incidents, budgets, catalogs, shapes, scenarios), event
parameters are set and of their declared type, the timing bounds of ADR-0049
§3.7 hold, the planned windows do not overlap, and the pods faulted one at
a time are never faulted together.
"""

from __future__ import annotations

from .backup_forget import backup_forget_errors
from .content import Content
from .jsonval import as_obj
from . import loadgen
from .limiters import limiter_errors
from .model import Incident
from .one_at_a_time import one_at_a_time_errors
from .recovery import MIN_SAMPLES
from .profile import EventSpec, Profile, Stream
from .schedule import crowded, overlaps, plan
from .scenario_lint import key_defaults, scenario_keys
from .sipp_driver import DRIVER_KEYS, worst_call_s

# The scenario checks its setup deadline once a second: a deadline is noticed up
# to one tick after it passes.
DEADLINE_TICK_S = 1.0

_PY_TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
}


def _typed(value: object, declared: str) -> bool:
    if isinstance(value, bool) and declared != "boolean":
        return False
    return isinstance(value, _PY_TYPES[declared])


def _event_errors(where: str, ev: EventSpec, profile: Profile, content: Content) -> list[str]:
    errs: list[str] = []
    if ev.budget not in content.budgets:
        errs.append(f"{where}: budget {ev.budget!r} is not on the search path")
    incs: list[Incident] = []
    for name in ev.incidents:
        inc = content.incidents.get(name)
        if inc is None:
            errs.append(f"{where}: incident {name!r} is not on the search path")
        else:
            incs.append(inc)
    loads = [i for i in incs if i.kind == "load"]
    if len(loads) > 1:
        errs.append(f"{where}: at most one load incident per event")
    if loads:
        s = profile.stream(ev.stream or "")
        if s is None or s.start != "incident":
            errs.append(f"{where}: load incident {loads[0].name!r} needs `stream` naming a `start: incident` stream")
        elif loads[0].stop == "drain" and _teardown_s(s) > loads[0].timeouts.heal_s:
            errs.append(
                f"{where}: stream {s.name!r} needs up to {_teardown_s(s):g} s to drain, above the "
                f"heal_s {loads[0].timeouts.heal_s:g} of {loads[0].name!r}"
            )
    elif ev.stream is not None and len(incs) == len(ev.incidents):
        errs.append(f"{where}: `stream` {ev.stream!r} is set but the event fires no load incident")
    combined = len(ev.incidents) > 1
    for inc in incs:
        params = as_obj(ev.params.get(inc.name, {})) if combined else ev.params
        if inc.kind == "load":
            continue
        for k, v in params.items():
            decl = inc.params.get(k)
            if decl is None:
                errs.append(f"{where}: incident {inc.name!r} has no parameter {k!r}")
            elif not _typed(v, decl.type):
                errs.append(f"{where}: parameter {k!r} of {inc.name!r} must be of type {decl.type}")
        for k, decl in inc.params.items():
            if decl.default is None and k not in params:
                errs.append(f"{where}: parameter {k!r} of {inc.name!r} has no default and is not set")
    return errs


def _teardown_s(s: Stream, content: Content | None = None) -> float:
    """How long a stream's last call can take after the drain starts: ADR-0049
    §3.7's bound, and the generator's own worst case: for SIPp the base
    scenario's under the scenario's declared keys."""
    bound = max(s.give_up_s, s.ring_s + s.hold_s)
    if s.driver != "sipp":
        return max(bound, loadgen.worst_call_s(s))
    path = None if content is None else content.scenarios.get(s.scenario or "")
    return max(bound, worst_call_s(s, None if path is None else key_defaults(path)))


def call_life_s(profile: Profile) -> float:
    """The longest a call of a `run` stream lives when no fault touches it: its
    setup bound, then its hold. A load incident's own calls belong to its window."""
    return max((s.give_up_s + s.hold_s for s in profile.streams if s.start == "run"), default=0.0)


def _worst_call_s(profile: Profile, content: Content) -> float:
    """The longest a call of a `run` stream may live, its teardown included."""
    teardown = max((_teardown_s(s, content) for s in profile.streams if s.start == "run"), default=0.0)
    return max(call_life_s(profile), teardown)


def _tick_note(deadline: float) -> str:
    return f"is below the longest setup_deadline_s {deadline:g} plus the {DEADLINE_TICK_S:g} s deadline tick"


def _hold_errors(where: str, ev: EventSpec, profile: Profile, content: Content) -> list[str]:
    """A recovery span of the event's budget must hold MIN_SAMPLES calls of every
    stream that runs for the whole load (ADR-0049 §3.6)."""
    budget = content.budgets.get(ev.budget)
    if budget is None:
        return []
    hold = budget.recovery.hold_s
    out: list[str] = []
    for s in profile.streams:
        rate = min([s.cps, *(c for _, c in s.steps if c > 0)])
        calls = int(hold * rate)
        if s.start == "run" and calls < MIN_SAMPLES:
            out.append(
                f"{where}: budget {ev.budget!r} recovery hold_s {hold:g} holds {calls} calls of stream {s.name!r}, under {MIN_SAMPLES}"
            )
    return out


def _stop_mix_errors(where: str, events: list[EventSpec], content: Content) -> list[str]:
    """One `start: incident` stream is stopped one way: its reconciliation
    depends on it (an abandoned stream is not reconciled)."""
    modes: dict[str, set[str]] = {}
    for ev in events:
        for name in ev.incidents:
            inc = content.incidents.get(name)
            if inc is not None and inc.kind == "load" and ev.stream is not None:
                modes.setdefault(ev.stream, set()).add(inc.stop)
    return [
        f"{where}: stream {s!r} is stopped both by drain and by abandon; give each its own stream"
        for s, m in sorted(modes.items())
        if len(m) > 1
    ]


def profile_errors(profile: Profile, content: Content) -> list[str]:
    where = f"profile {profile.name!r}"
    errs: list[str] = []
    for cat in profile.catalogs:
        if cat not in content.catalogs:
            errs.append(f"{where}: catalog {cat!r} is not on the search path")
    names = [s.name for s in profile.streams]
    if len(set(names)) != len(names):
        errs.append(f"{where}: stream names repeat")
    for s in profile.streams:
        shape = content.shapes.get(s.shape)
        if shape is None or shape.catalog not in profile.catalogs:
            errs.append(f"{where}: stream {s.name!r}: shape {s.shape!r} is in none of the profile's catalogs")
        elif not shape.load_safe:
            errs.append(f"{where}: stream {s.name!r}: shape {s.shape!r} is not load_safe")
        if s.driver == "sipp" and (s.scenario or "") not in content.scenarios:
            errs.append(f"{where}: stream {s.name!r}: scenario {s.scenario!r} is not on the search path")
        elif s.driver == "sipp":
            path = content.scenarios[s.scenario or ""]
            missing = sorted(scenario_keys(path) - set(DRIVER_KEYS) - set(key_defaults(path)) - set(s.params))
            if missing:
                errs.append(f"{where}: stream {s.name!r}: scenario {s.scenario!r} reads keys no param sets: {missing}")
        if s.driver == "loadgen":
            errs.extend(f"{where}: stream {s.name!r}: {e}" for e in loadgen.param_errors(s))
        if s.steps and s.start != "run":
            errs.append(f"{where}: stream {s.name!r}: a load incident's stream has no rate steps")
        if s.placement == "pod" and s.driver != "loadgen":
            errs.append(
                f"{where}: stream {s.name!r}: only a loadgen stream runs as a pod; a SIPp UAC's callees answer on the generator network"
            )
    deadline = max((s.setup_deadline_s for s in profile.streams), default=0.0)
    wait = next((s.final_wait_s for s in profile.streams if s.final_wait_s is not None), None)
    if wait is not None and wait < deadline:
        errs.append(f"{where}: final_wait_s {wait:g} is below the longest setup_deadline_s {deadline:g}")
    teardown = max((_teardown_s(s, content) for s in profile.streams), default=0.0)
    if profile.drain_s < teardown:
        errs.append(f"{where}: drain_s {profile.drain_s:g} is below the longest stream teardown {teardown:g}")
    sched = profile.schedule
    events = [] if sched is None else sched.cycle + sched.at
    errs.extend(_stop_mix_errors(where, events, content))
    for i, ev in enumerate(events):
        ew = f"{where} event {i + 1} ({ev.label})"
        errs.extend(_event_errors(ew, ev, profile, content))
        settle = ev.settle_s if ev.settle_s is not None else profile.settle_s
        if settle < deadline + DEADLINE_TICK_S:
            errs.append(f"{ew}: settle_s {settle:g} {_tick_note(deadline)}")
        errs.extend(_hold_errors(ew, ev, profile, content))
    if profile.settle_s < deadline + DEADLINE_TICK_S:
        errs.append(f"{where}: settle_s {profile.settle_s:g} {_tick_note(deadline)}")
    for name, entry in profile.defaults.items():
        if name not in content.incidents:
            errs.append(f"{where}: defaults name incident {name!r}, which is not on the search path")
        b = entry.get("budget")
        if isinstance(b, str) and b not in content.budgets:
            errs.append(f"{where}: defaults.{name}: budget {b!r} is not on the search path")
    errs.extend(limiter_errors(where, profile))
    if not errs:
        planned = plan(profile, content.incidents)
        errs.extend(f"{where}: {e}" for e in overlaps(planned))
        if sched is not None and sched.calls_span_windows is None:
            errs.extend(f"{where}: {e}" for e in crowded(planned, call_life_s(profile)))
        errs.extend(one_at_a_time_errors(where, profile, planned, content.incidents))
        errs.extend(backup_forget_errors(where, profile, planned, content.incidents, _worst_call_s(profile, content)))
    return errs


def all_profile_errors(content: Content) -> list[str]:
    errs: list[str] = []
    for p in content.profiles.values():
        errs.extend(profile_errors(p, content))
    return errs
