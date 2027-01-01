"""The calls silent around a window's loss (budget `quiet`): each must end
whole, whatever the budget allows the others, and the window must hold at
least `min_calls` of them."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest
from kit import T0, record
from rundir import SCHEMAS, kill, run_dir

from hakit import jsonval as jv
from hakit.jsonval import Json
from hakit.verdict import compute

INJECT = T0 + 80_000  # the kill is proven applied 100 ms later
STRUCK = INJECT + 100
CLOSED = INJECT + 5_000  # when the connections end, in a planned stop


def rule(silences: dict[str, float]) -> Json:
    quiet: Json = {"min_calls": 1, **{loss: {"before_ms": 100, "after_ms": after, "late_ms": 600} for loss, after in silences.items()}}
    lost = [
        {"stream": "*", "class": cls, "detail": "*", "max_calls": 100} for cls in ("dialog_request_failed", "call_cut")
    ]
    return {"schema": "budget.v1", "name": "silent", "description": "d", "quiet": quiet, "in_dialog": lost}


def call(
    call_id: str,
    messages: Sequence[float],
    *,
    bye_failed_at: float | None = None,
    again_after_ms: float | None = 5,
    started: float = INJECT - 10_000,
    ended: float = 60_000,
) -> Json:
    """A call up from 10 s before the kill to 50 s after it, whose parties'
    connections end at `CLOSED`; a message crossed at each of `messages`."""
    lost = [] if bye_failed_at is None else [{"at_ms": bye_failed_at, "kind": "dialog_request", "method": "BYE", "code": 503}]
    r = record(call_id, started, failures=lost, ended=ended)
    end: Json = {"at_ms": CLOSED, "again_after_ms": again_after_ms}
    return {**r, "messages_at_ms": [started, started + 100, *messages], "connections_ended": [end]}


def quiet(tmp_path: Path, records: list[Json], **after_ms: float) -> Json:
    """The window's row, each loss asking 100 ms before it and `after_ms` after it."""
    silences = after_ms or {"strike": 0}
    d = run_dir(tmp_path, records, calls=len(records), events=kill(1, INJECT, budget="silent"), budgets=[rule(silences)])
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    (w,) = jv.objs(v, "windows")
    (row,) = [r for r in jv.objs(w, "impacts") if r["class"] == "quiet"]
    return row


def judged(row: Json) -> tuple[object, object, object]:
    return row["calls"], row["count"], row["finding"]


def test_a_silent_call_that_ends_whole_passes(tmp_path: Path) -> None:
    assert judged(quiet(tmp_path, [call("up", [INJECT + 20_000])])) == (1, 0, False)


def test_a_silent_call_hurt_after_the_loss_is_a_finding_whatever_the_budget_allows(tmp_path: Path) -> None:
    bye = INJECT + 40_000
    row = quiet(tmp_path, [call("up", []), call("hurt", [bye], bye_failed_at=bye)])
    assert (*judged(row), row["call_ids"]) == (2, 1, True, ["hurt"])


@pytest.mark.parametrize("at_ms", [INJECT - 100, INJECT - 1, INJECT + 50, STRUCK])
def test_a_call_that_spoke_as_the_worker_was_lost_is_not_judged(tmp_path: Path, at_ms: float) -> None:
    """The loss lies between the strike and its proof: neither bound is safe."""
    bye = INJECT + 40_000
    row = quiet(tmp_path, [call("up", []), call("spoke", [at_ms, bye], bye_failed_at=bye)])
    assert judged(row) == (1, 0, False)


def test_a_record_that_dates_no_message_is_not_judged(tmp_path: Path) -> None:
    assert quiet(tmp_path, [record("undated", INJECT - 10_000, ended=60_000)])["calls"] == 0


def test_a_call_that_spoke_just_outside_the_silence_is_judged(tmp_path: Path) -> None:
    spoke = [INJECT - 101, STRUCK + 1]
    assert judged(quiet(tmp_path, [call("up", spoke)])) == (1, 0, False)


@pytest.mark.parametrize(("spoke", "calls"), [(STRUCK + 29_000, 0), (STRUCK + 30_001, 1)])
def test_a_crash_of_a_proxy_asks_a_long_silence_after(tmp_path: Path, spoke: float, calls: int) -> None:
    assert quiet(tmp_path, [call("up", [spoke])], strike=30_000)["calls"] == calls


def test_a_call_that_ended_within_the_silence_is_not_judged(tmp_path: Path) -> None:
    assert quiet(tmp_path, [call("short", [], ended=20_000)], strike=30_000)["calls"] == 0


@pytest.mark.parametrize(
    ("spoke", "calls"), [(INJECT, 1), (CLOSED - 100, 0), (CLOSED + 100, 0), (CLOSED + 101, 1)]
)
def test_a_planned_stop_is_judged_where_the_connections_end(tmp_path: Path, spoke: float, calls: int) -> None:
    assert quiet(tmp_path, [call("up", [spoke])], connection_end=100)["calls"] == calls


@pytest.mark.parametrize(("spoke", "calls"), [(CLOSED, 0), (CLOSED - 101, 1), (STRUCK, 0)])
def test_a_call_is_silent_around_the_strike_and_around_an_address_taken_back(tmp_path: Path, spoke: float, calls: int) -> None:
    """The proxy that was killed returns: the connections end once more."""
    assert quiet(tmp_path, [call("up", [spoke])], strike=0, connection_end=100)["calls"] == calls


def test_a_connection_that_ends_within_the_strikes_silence_asks_nothing_more(tmp_path: Path) -> None:
    late = call("up", [INJECT - 101], again_after_ms=9_000)
    assert quiet(tmp_path, [late], strike=30_000, connection_end=100)["calls"] == 1


@pytest.mark.parametrize("again", [None, 101])
def test_a_party_late_to_connect_again_leaves_its_calls_unjudged(tmp_path: Path, again: float | None) -> None:
    row = quiet(tmp_path, [call("late", [], again_after_ms=again)], connection_end=100)
    assert (*judged(row), row["reconnected_late"]) == (0, 0, True, 1), "and a window with none silent is a finding"


def test_a_silent_call_the_server_cuts_is_hurt_though_its_cut_crossed_messages(tmp_path: Path) -> None:
    """A proxy crash asks 30 s: the worker hangs up 10 s in, on nobody's word."""
    at = STRUCK + 10_000
    cut = {**call("cut", [at, at + 2], ended=at - INJECT + 10_005), "ending": "cut"}
    row = quiet(tmp_path, [call("up", []), cut], strike=30_000)
    assert (*judged(row), row["call_ids"]) == (2, 1, True, ["cut"])


def test_a_call_that_spoke_and_was_then_cut_is_not_judged(tmp_path: Path) -> None:
    at = STRUCK + 10_000
    cut = {**call("cut", [STRUCK + 5_000, at], ended=at - INJECT + 10_005), "ending": "cut"}
    assert judged(quiet(tmp_path, [call("up", []), cut], strike=30_000)) == (1, 0, False)


@pytest.mark.parametrize(("relayed_after", "late"), [(600, 0), (601, 1)])
def test_a_silent_calls_next_message_is_relayed_in_time(tmp_path: Path, relayed_after: float, late: int) -> None:
    bye = STRUCK + 20_000
    row = quiet(tmp_path, [call("up", [bye, bye + relayed_after])])
    assert (row["calls"], row["count"], row["late"], row["finding"]) == (1, late, late, late == 1)


def test_each_stream_holds_its_own_floor(tmp_path: Path) -> None:
    """The calls over TLS say nothing of those over TCP."""
    spoke = {**call("tcp", [INJECT]), "stream": "burst"}
    d = run_dir(tmp_path, [call("tls", []), spoke], calls=2, events=kill(1, INJECT, budget="silent"), budgets=[rule({"strike": 0})])
    (w,) = jv.objs(compute(d, SCHEMAS), "windows")
    rows = {r["stream"]: judged(r) for r in jv.objs(w, "impacts") if r["class"] == "quiet"}
    assert rows == {"basic": (1, 0, False), "burst": (0, 0, True)}


def test_a_party_late_to_connect_again_makes_the_run_invalid(tmp_path: Path) -> None:
    records = [call("up", []), call("late", [], again_after_ms=None)]
    budgets = [rule({"strike": 0, "connection_end": 100})]
    d = run_dir(tmp_path, records, calls=2, events=kill(1, INJECT, budget="silent"), budgets=budgets)
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    assert v["status"] == "invalid"
    assert [(f["kind"], f["stream"]) for f in jv.objs(v, "integrity")] == [("late_reconnection", "basic")]


def test_a_call_cut_before_its_party_could_connect_again_is_judged(tmp_path: Path) -> None:
    cut = {**call("cut", [], again_after_ms=None, ended=CLOSED + 50 - (INJECT - 10_000)), "ending": "cut"}
    row = quiet(tmp_path, [call("up", []), cut], strike=0, connection_end=100)
    assert (row["reconnected_late"], row["call_ids"]) == (0, ["cut"])


def test_a_proxy_that_held_no_connection_proves_nothing(tmp_path: Path) -> None:
    untouched: Json = {**call("up", []), "connections_ended": []}
    assert judged(quiet(tmp_path, [untouched], strike=0, connection_end=100)) == (0, 0, True)


def test_a_call_begun_while_its_party_had_no_connection_lost_none(tmp_path: Path) -> None:
    down: Json = {"at_ms": CLOSED, "ended": "closed", "again_after_ms": 2_000}
    begun = {**call("begun", [], started=CLOSED + 500), "connections_ended": [down]}
    row = quiet(tmp_path, [begun], strike=0, connection_end=100)
    assert (row["calls"], row["reconnected_late"]) == (0, 0)


def test_a_connection_that_ends_at_the_edge_of_the_strikes_silence_asks_its_own(tmp_path: Path) -> None:
    edge = CLOSED - STRUCK + 50
    bye = CLOSED + 80
    row = quiet(tmp_path, [call("up", [bye], bye_failed_at=bye)], strike=edge, connection_end=100)
    assert row["calls"] == 0


def test_a_run_that_answered_no_call_before_the_window_has_nothing_to_judge(tmp_path: Path) -> None:
    row = quiet(tmp_path, [call("after", [], started=INJECT + 1_000)])
    assert (row["calls"], row["finding"]) == (0, False)
