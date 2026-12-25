"""Calls born with no backup during a long absence (`backup_forget`): after
an event that holds a pod away past `after_s`, no event aimed at its selector
fires before the holding event's recovery bound plus the longest call life."""

from __future__ import annotations

from pathlib import Path

from kit import budget, fault_incident, write_yaml

from hakit.check import profile_errors
from hakit.content import Content, discover
from hakit.jsonval import Json
from hakit.paths import BASE_CONTENT
from hakit.schemas import SchemaSet

SCHEMAS = SchemaSet.load()
STREAM: Json = {
    "name": "basic",
    "driver": "sipp",
    "shape": "basic",
    "scenario": "uac-basic-hold.xml",
    "cps": 10,
    "setup_deadline_s": 32,
    "ring_s": 5,
    "hold_s": 20,
}
FORGET: Json = {"selector": "app=worker", "after_s": 32}


def content(tmp_path: Path, schedule: list[Json], **profile: object) -> Content:
    fault_incident(tmp_path, "hold_member", target={"selector": "app=worker"}, expected_s=90, holds_target_away=True)
    fault_incident(tmp_path, "crash_member", target={"selector": "app=worker"}, expected_s=30)
    fault_incident(tmp_path, "stop_other", target={"selector": "app=other"}, expected_s=30)
    budget(tmp_path, "any")
    doc: Json = {
        "schema": "profile.v1",
        "name": "p",
        "description": "d",
        "duration_s": 1500,
        "drain_s": 120,
        "settle_s": 40,
        "setup_slow_ms": 1000,
        "catalogs": ["x-api-call"],
        "streams": [STREAM],
        "schedule": {"at": schedule, "calls_span_windows": "the events test the backup_forget span alone"},
        **profile,
    }
    write_yaml(tmp_path / "profiles" / "p.yaml", doc)
    return discover([BASE_CONTENT, tmp_path], SCHEMAS)


def errors(c: Content) -> list[str]:
    return profile_errors(c.profiles["p"], c)


def ev(at_s: int, incident: str, **extra: object) -> Json:
    return {"at_s": at_s, "incident": incident, "budget": "any", **extra}


def test_an_event_on_the_selector_while_an_unbacked_call_may_live_is_refused(tmp_path: Path) -> None:
    c = content(tmp_path, [ev(60, "hold_member"), ev(200, "crash_member")], backup_forget=[FORGET])
    assert errors(c) == [
        "profile 'p': backup_forget 'app=worker': event 002-crash_member at 200s is aimed at it while a call born "
        "with no backup during 001-hold_member's absence may live (60s + expected 90s + longest call life 96s "
        "= 246s): losing that call's pod is a double fault"
    ]


def test_events_past_the_span_or_aimed_elsewhere_pass(tmp_path: Path) -> None:
    schedule = [ev(60, "hold_member"), ev(190, "stop_other"), ev(260, "crash_member")]
    assert errors(content(tmp_path, schedule, backup_forget=[FORGET])) == []


def test_an_event_at_the_end_of_the_span_passes(tmp_path: Path) -> None:
    # The span ends at 246 s: the stream's teardown (96 s) outlasts its setup bound plus hold.
    schedule = [ev(60, "hold_member"), ev(246, "crash_member")]
    assert errors(content(tmp_path, schedule, backup_forget=[FORGET])) == []


def test_a_hold_whose_recovery_bound_stays_within_after_s_is_not_judged(tmp_path: Path) -> None:
    c = content(tmp_path, [ev(60, "hold_member"), ev(200, "crash_member")], backup_forget=[{**FORGET, "after_s": 90}])
    assert errors(c) == []


def test_a_holding_event_on_a_selector_the_profile_does_not_state_is_refused(tmp_path: Path) -> None:
    c = content(tmp_path, [ev(60, "hold_member")])
    assert errors(c) == [
        "profile 'p': event 001-hold_member holds a pod of 'app=worker' away: state its backup_forget "
        "(how long the peers keep naming a gone pod as a backup)"
    ]


def test_an_event_retargeted_onto_the_selector_is_judged(tmp_path: Path) -> None:
    moved = ev(200, "stop_other", target={"selector": "app=worker"})
    c = content(tmp_path, [ev(60, "hold_member"), moved], backup_forget=[FORGET])
    assert [e.split(" is aimed")[0] for e in errors(c)] == [
        "profile 'p': backup_forget 'app=worker': event 002-stop_other at 200s"
    ]
