"""Calls born with no backup during a long absence (`backup_forget`).

Peers stop naming a pod of the selector as a call's backup once it has been
gone `after_s`. An event whose incident holds its target away
(`holds_target_away`) may keep the pod gone until its recovery bound
(`at_s + expected_s`); when that span passes `after_s`, a call born on a peer
meanwhile has no backup for its life, and a later loss of its pod would lose
it as a double fault. So no event aimed at the selector fires before the
holding event's recovery bound plus the longest call life, its teardown
included. A profile that schedules a holding event on a selector must state
the selector here. Selectors match as requirement sets, as in
`one_at_a_time`: an event aimed at the same pods through another selector (a
pod name, a node of `node_selector`) is not judged.
"""

from __future__ import annotations

from .model import Incident
from .one_at_a_time import normalised
from .profile import BackupForget, Profile
from .schedule import PlannedEvent, target_of


def _selectors(ev: PlannedEvent, incidents: dict[str, Incident], holding: bool) -> set[tuple[str, ...]]:
    """The selectors `ev` aims at, only its holding incidents' when `holding`."""
    out: set[tuple[str, ...]] = set()
    for name in ev.spec.incidents:
        inc = incidents.get(name)
        if inc is None or (holding and not inc.holds_target_away):
            continue
        out.add(normalised(target_of(inc, ev.spec)[0]))
    return out


def backup_forget_errors(
    where: str, profile: Profile, events: list[PlannedEvent], incidents: dict[str, Incident], call_life_s: float
) -> list[str]:
    """The planned events that could lose a call born with no backup, and the
    holding events whose selector the profile does not state."""
    specs: dict[tuple[str, ...], BackupForget] = {normalised(s.selector): s for s in profile.backup_forget}
    errs: list[str] = []
    for held in events:
        for sel in sorted(_selectors(held, incidents, holding=True)):
            spec = specs.get(sel)
            if spec is None:
                errs.append(
                    f"{where}: event {held.event_id} holds a pod of {','.join(sel)!r} away: state its "
                    "backup_forget (how long the peers keep naming a gone pod as a backup)"
                )
                continue
            if held.expected_s <= spec.after_s:
                continue
            clear_s = held.at_s + held.expected_s + call_life_s
            for later in events:
                if held.at_s < later.at_s < clear_s and sel in _selectors(later, incidents, holding=False):
                    errs.append(
                        f"{where}: backup_forget {spec.selector!r}: event {later.event_id} at {later.at_s:g}s is "
                        f"aimed at it while a call born with no backup during {held.event_id}'s absence may live "
                        f"({held.at_s:g}s + expected {held.expected_s:g}s + longest call life {call_life_s:g}s "
                        f"= {clear_s:g}s): losing that call's pod is a double fault"
                    )
    return errs
