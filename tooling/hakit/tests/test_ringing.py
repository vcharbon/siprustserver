"""The ringing a killed worker took with it (`ringing_lost`): at most 2 % of the
calls in setup on that worker at the kill, 3 at least. A kill's signal leaves
after its step's `inject` phase, and kills a little later still."""

from __future__ import annotations

from pathlib import Path

import pytest
from kit import T0, record
from rundir import SCHEMAS, run_dir
from test_owners import RAW_LINK, invite

from hakit import jsonval as jv
from hakit.jsonval import Json
from hakit.pcap import Packet, write
from hakit.summary import render
from hakit.verdict import compute
from hakit.windows import event_line, facts_line, phase_line

AT = T0 + 100_000  # the signal
DEAD = AT + 350  # the worker proven dead
RUNG = "180 (INVITE)"
PROGRESS = "183 (INVITE)"


def ringing(call_id: str, started: float = AT - 2_000, *, heard: bool = True) -> Json:
    """A call answered 5 s after its start, its provisional heard or not."""
    return record(call_id, started, provisional=20 if heard else None, setup=5_000, answered=5_000)


def counted(call_id: str, started: float, sent: list[str], received: list[str], *, pracked: str = "") -> Json:
    """`ringing` by a generator that plays both sides: what the callee sent and
    what the caller received before the answer. The caller sent a PRACK (`pracked`
    "alice"), or the callee received one the system under test made ("bob")."""

    def one(way: str) -> Json:
        return {"sent": 0, "resent": 0, "received": 0, "duplicates": 0, way: 1}

    r = record(call_id, started, provisional=20 if received else None, setup=5_000, answered=5_000)
    caller = {label: one("received") for label in received} | ({"PRACK": one("sent")} if pracked == "alice" else {})
    callee = {label: one("sent") for label in sent} | ({"PRACK": one("received")} if pracked else {})
    leg: Json = {"role": "bob", "ending": "answered", "final_code": 200}
    return r | {"source": "loadgen", "legs": [leg], "messages": {"alice": caller, "bob": callee}}


def crash(incident: str, facts: Json) -> list[Json]:
    """The phases of one `incident` whose step stated `facts`, its inject 140 ms
    before AT."""
    ev = f"001-{incident}"
    at = {"inject": AT - 140, "injected": DEAD, "heal": DEAD + 100, "healed": DEAD + 110, "recovered": AT + 5_000}
    lines = [event_line(ev, "schedule", [incident], "any", 40, 220), *(phase_line(ev, incident, p, ms) for p, ms in at.items())]
    return [*lines, facts_line(ev, incident, "inject", {"pods": ["w-1"], **facts})]


def verdict(
    tmp_path: Path, recs: list[Json], elsewhere: set[str], unread: set[str], incident: str, facts: Json
) -> tuple[Json, list[Json]]:
    """The verdict of `recs` around `incident` on w-1, and its `ringing_lost` rows.
    w-1 is the primary of every call but those of `elsewhere`, whose primary is w-2,
    and of `unread`, whose INVITE the capture does not hold."""
    profile: Json = {"generator_stall_ms": 3_600_000, "owner_check": {"incidents": [incident]}}
    budget: Json = {"schema": "budget.v1", "name": "any", "description": "d", "setup_slow": {"max_seconds": 1_000}}
    d = run_dir(tmp_path, recs, calls=len(recs), events=crash(incident, facts), profile=profile, budgets=[budget])
    targets = d / "events" / f"001-{incident}" / incident
    targets.mkdir(parents=True)
    (targets / "targets").write_text("w-1 uid-1 node-a\n")
    ring = d / "pcap" / "windows" / f"001-{incident}" / "node"
    ring.mkdir(parents=True)
    ids = [str(r["call_id"]) for r in recs if r["call_id"] not in unread]
    pairs = {i: ("w-2", "w-1") if i in elsewhere else ("w-1", "w-2") for i in ids}
    write(ring / "sip.pcap0", RAW_LINK, [Packet((AT - 50_000) * 1_000_000 + n, invite(i, *p)) for n, (i, p) in enumerate(pairs.items())])
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    (w,) = jv.objs(v, "windows")
    return v, [r for r in jv.objs(w, "impacts") if r["class"] == "ringing_lost"]


def judged(tmp_path: Path, recs: list[Json], elsewhere: set[str] | None = None, unread: set[str] | None = None) -> tuple[Json, Json]:
    """`verdict` around a kill of w-1: the signal at AT, its death proven at DEAD."""
    v, (row,) = verdict(tmp_path, recs, elsewhere or set(), unread or set(), "kill_worker", {"killed_at_ms": AT, "dead_at_ms": DEAD})
    return v, row


def read(row: Json) -> tuple[object, ...]:
    return row["count"], row["calls"], row["allowed"], row["finding"]


def sipp(lost: int, of: int) -> list[Json]:
    """`of` calls in setup at the kill, `lost` of them answered with no ringing
    heard, and others that rang before and after it."""
    others = [ringing(f"before{i}", T0 + i) for i in range(20)] + [ringing(f"after{i}", AT + 50 + 50 * i) for i in range(40)]
    return others + [ringing(f"c{i}", heard=i >= lost) for i in range(of)]


@pytest.mark.parametrize(
    ("lost", "of", "allowed", "finding"),
    [(9, 450, 9, False), (10, 450, 9, True), (1, 30, 3, False), (3, 30, 3, False), (4, 30, 3, True), (4, 200, 4, False)],
)
def test_two_percent_of_the_calls_in_setup_may_lose_their_ringing(tmp_path: Path, lost: int, of: int, allowed: int, finding: bool) -> None:
    v, row = judged(tmp_path, sipp(lost, of))
    assert read(row) == (lost, of, allowed, finding)
    assert v["status"] == ("fail" if finding else "pass")
    assert f"- `ringing_lost`: {lost} of the {of} calls in setup on the killed worker" in render(v)


def test_only_the_calls_in_setup_on_the_struck_worker_count(tmp_path: Path) -> None:
    quiet = [ringing("over", AT - 20_000, heard=False), ringing("later", DEAD + 1, heard=False), ringing("theirs", heard=False)]
    _, row = judged(tmp_path, sipp(1, 10) + quiet, elsewhere={"theirs"})
    assert read(row) == (1, 10, 3, False)
    assert row["call_ids"] == ["c0"]


def test_the_calls_a_kill_catches_begin_after_its_inject(tmp_path: Path) -> None:
    """The kill catches the calls whose ringing is on its way through the worker:
    begun just before the signal, or between it and the death."""
    caught = [ringing(f"caught{n}", AT + after, heard=False) for n, after in enumerate((-30, -10, 5, 14))]
    _, row = judged(tmp_path, sipp(0, 10) + caught)
    assert read(row) == (4, 14, 3, True)


def test_a_call_begun_after_the_signal_that_rang_is_not_in_the_population(tmp_path: Path) -> None:
    """Its INVITE may have met the worker dead."""
    _, row = judged(tmp_path, sipp(1, 10) + [ringing(f"dialled{n}", AT + 100 + n) for n in range(5)])
    assert read(row) == (1, 10, 3, False)


@pytest.mark.parametrize(("incident", "fact"), [("pod_freeze", "applied_at_ms"), ("kill_worker_graceful", "deleted_at_ms")])
def test_a_loss_that_is_no_kill_has_no_such_row(tmp_path: Path, incident: str, fact: str) -> None:
    _, rows = verdict(tmp_path, sipp(4, 10), set(), set(), incident, {fact: AT})
    assert rows == []


def test_a_ringing_lost_on_an_unread_owner_counts_and_its_call_does_not(tmp_path: Path) -> None:
    _, row = judged(tmp_path, sipp(4, 30), unread={"c0", "c29"})
    assert (read(row), row["unread"]) == ((4, 28, 3, True), 2)


def test_a_180_lost_behind_a_183_the_caller_heard_counts(tmp_path: Path) -> None:
    both = [PROGRESS, RUNG]
    before = [counted(f"before{i}", T0 + i, both, both) for i in range(5)]
    _, row = judged(tmp_path, [*before, counted("lost", AT - 2_000, both, [PROGRESS]), counted("kept", AT - 2_000, both, both)])
    assert (read(row), row["call_ids"]) == ((1, 2, 3, False), ["lost"])


def test_a_ringing_the_caller_acknowledges_is_not_this_loss(tmp_path: Path) -> None:
    before = [counted(f"before{i}", T0 + i, [RUNG], [RUNG], pracked="alice") for i in range(5)]
    _, row = judged(tmp_path, [*before, counted("pracked", AT - 2_000, [RUNG], [], pracked="alice")])
    assert read(row) == (0, 0, 3, False)


def test_a_ringing_only_the_system_under_test_acknowledges_counts(tmp_path: Path) -> None:
    """The callee's 183 was reliable; the caller is shown a 180 with no RSeq."""
    before = [counted(f"before{i}", T0 + i, [PROGRESS], [RUNG], pracked="bob") for i in range(5)]
    _, row = judged(tmp_path, [*before, counted("lost", AT - 2_000, [PROGRESS], [], pracked="bob")])
    assert read(row) == (1, 1, 3, False)


def test_a_180_the_treatment_never_relays_is_not_lost(tmp_path: Path) -> None:
    """The callee's 180 reaches the caller as a 183: the shape rings with that."""
    calls = [counted(f"c{i}", T0 + i, [RUNG], [PROGRESS]) for i in range(5)] + [counted("up", AT - 2_000, [RUNG], [PROGRESS])]
    _, row = judged(tmp_path, calls)
    assert read(row) == (0, 1, 3, False)
