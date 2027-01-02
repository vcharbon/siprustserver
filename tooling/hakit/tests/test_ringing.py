"""The ringing a lost worker took with it (`ringing_lost`): at most 2 % of the
calls in setup on that worker at the strike, 3 at least."""

from __future__ import annotations

from pathlib import Path

import pytest
from kit import T0, record
from rundir import SCHEMAS, kill, run_dir
from test_owners import RAW_LINK, invite

from hakit import jsonval as jv
from hakit.jsonval import Json
from hakit.pcap import Packet, write
from hakit.summary import render
from hakit.verdict import compute

AT = T0 + 100_000
RUNG = "180 (INVITE)"
PROGRESS = "183 (INVITE)"


def ringing(call_id: str, started: float = AT - 2_000, *, heard: bool = True) -> Json:
    """A call answered 5 s after its start, its provisional heard or not."""
    return record(call_id, started, provisional=20 if heard else None, setup=5_000, answered=5_000)


def counted(call_id: str, started: float, sent: list[str], received: list[str], *, pracked: bool = False) -> Json:
    """`ringing` by a generator that plays both sides: what the callee sent and
    what the caller received before the answer."""

    def one(way: str) -> Json:
        return {"sent": 0, "resent": 0, "received": 0, "duplicates": 0, way: 1}

    r = record(call_id, started, provisional=20 if received else None, setup=5_000, answered=5_000)
    callee = {label: one("sent") for label in sent} | ({"PRACK": one("received")} if pracked else {})
    leg: Json = {"role": "bob", "ending": "answered", "final_code": 200}
    return r | {"source": "loadgen", "legs": [leg], "messages": {"alice": {label: one("received") for label in received}, "bob": callee}}


def judged(tmp_path: Path, recs: list[Json], elsewhere: set[str] | None = None, unread: set[str] | None = None) -> tuple[Json, Json]:
    """The verdict of `recs` around a kill of w-1 at AT, and its `ringing_lost` row.
    w-1 is the primary of every call but those of `elsewhere`, whose primary is w-2,
    and of `unread`, whose INVITE the capture does not hold."""
    profile: Json = {"generator_stall_ms": 3_600_000, "owner_check": {"incidents": ["kill_worker"]}}
    budget: Json = {"schema": "budget.v1", "name": "any", "description": "d", "setup_slow": {"max_seconds": 1_000}}
    d = run_dir(tmp_path, recs, calls=len(recs), events=kill(1, AT, budget="any"), profile=profile, budgets=[budget])
    targets = d / "events" / "001-kill_worker" / "kill_worker"
    targets.mkdir(parents=True)
    (targets / "targets").write_text("w-1 uid-1 node-a\n")
    ring = d / "pcap" / "windows" / "001-kill_worker" / "node"
    ring.mkdir(parents=True)
    ids = [str(r["call_id"]) for r in recs if r["call_id"] not in (unread or set())]
    pairs = {i: ("w-2", "w-1") if i in (elsewhere or set()) else ("w-1", "w-2") for i in ids}
    write(ring / "sip.pcap0", RAW_LINK, [Packet((AT - 50_000) * 1_000_000 + n, invite(i, *p)) for n, (i, p) in enumerate(pairs.items())])
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    (w,) = jv.objs(v, "windows")
    (row,) = [r for r in jv.objs(w, "impacts") if r["class"] == "ringing_lost"]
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
    assert f"- `ringing_lost`: {lost} of the {of} calls in setup on the struck worker" in render(v)


def test_only_the_calls_in_setup_on_the_struck_worker_count(tmp_path: Path) -> None:
    quiet = [ringing("over", AT - 20_000, heard=False), ringing("later", AT + 1, heard=False), ringing("theirs", heard=False)]
    _, row = judged(tmp_path, sipp(1, 10) + quiet, elsewhere={"theirs"})
    assert read(row) == (1, 10, 3, False)
    assert row["call_ids"] == ["c0"]


def test_a_ringing_lost_on_an_unread_owner_counts_and_its_call_does_not(tmp_path: Path) -> None:
    _, row = judged(tmp_path, sipp(4, 30), unread={"c0", "c29"})
    assert (read(row), row["unread"]) == ((4, 28, 3, True), 2)


def test_a_180_lost_behind_a_183_the_caller_heard_counts(tmp_path: Path) -> None:
    both = [PROGRESS, RUNG]
    before = [counted(f"before{i}", T0 + i, both, both) for i in range(5)]
    _, row = judged(tmp_path, [*before, counted("lost", AT - 2_000, both, [PROGRESS]), counted("kept", AT - 2_000, both, both)])
    assert (read(row), row["call_ids"]) == ((1, 2, 3, False), ["lost"])


def test_a_pracked_ringing_is_not_this_loss(tmp_path: Path) -> None:
    before = [counted(f"before{i}", T0 + i, [RUNG], [RUNG]) for i in range(5)]
    _, row = judged(tmp_path, [*before, counted("pracked", AT - 2_000, [RUNG], [], pracked=True)])
    assert read(row) == (0, 1, 3, False)


def test_a_180_the_treatment_never_relays_is_not_lost(tmp_path: Path) -> None:
    """The callee's 180 reaches the caller as a 183: the shape rings with none."""
    calls = [counted(f"c{i}", T0 + i, [RUNG], [PROGRESS]) for i in range(5)] + [counted("up", AT - 2_000, [RUNG], [PROGRESS])]
    _, row = judged(tmp_path, calls)
    assert read(row) == (0, 0, 3, False)
