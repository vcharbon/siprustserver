"""The CDR join (ADR-0049 §3.8): every record against the CDRs of its call."""

from __future__ import annotations

from pathlib import Path

import pytest
from kit import T0, paced, record, rejected
from rundir import CONTENT, SCHEMAS, delay_then_kill, kill, run_dir

from hakit import jsonval as jv
from hakit.cdrjoin import join
from hakit.jsonval import Json
from hakit.verdict import compute


def cdr(call_id: str, start: float, answer: float | None, end: float, unit: float = 1, **over: object) -> Json:
    """The CDR of a call, its instants offsets in ms from `start`."""
    duration = 0 if answer is None else end - answer
    return {
        "schema": "cdr-observation.v1",
        "call_id": call_id,
        "start_ms": start,
        "answer_ms": None if answer is None else start + answer,
        "end_ms": start + end,
        "duration_ms": duration,
        "duration_unit_ms": unit,
        "disposition": "not_answered" if answer is None else "answered",
        **over,
    }


def details(records: list[Json], cdrs: list[Json]) -> list[tuple[str, float, str]]:
    return [(i.call_id, i.at_ms, i.detail) for i in join(records, cdrs)]


ANSWERED = record("a", T0)  # answered at +100 ms, ended at +30 s: 29.9 s


def test_a_matching_cdr_is_no_mismatch_within_1_s_plus_its_unit() -> None:
    assert details([ANSWERED], [cdr("a", T0, 100, 30_000)]) == []
    assert details([ANSWERED], [cdr("a", T0, 100, 31_000)]) == []  # 1 s apart, unit 1 ms
    assert details([ANSWERED], [cdr("a", T0, 100, 31_002)]) == [
        ("a", T0 + 30_000, "CDR duration 30902 ms, the caller's 29900 ms (allowed 1001 ms apart)")
    ]
    # Whole-second CDRs: 1 s + 1000 ms of rounding.
    assert details([ANSWERED], [cdr("a", T0, 100, 31_900, unit=1000, duration_ms=31_000)]) == []
    assert details([ANSWERED], [cdr("a", T0, 100, 31_900, unit=1000, duration_ms=31_901)]) != []


def test_an_answered_call_without_a_cdr_is_charged_at_its_end_and_an_unanswered_one_is_not() -> None:
    assert details([ANSWERED], []) == [("a", T0 + 30_000, "answered call without a CDR")]
    assert details([rejected("r", T0, 486, "486")], []) == []


def test_a_cdr_without_a_record_is_charged_at_its_own_end() -> None:
    assert details([], [cdr("x", T0, None, 700)]) == [("x", T0 + 700, "CDR without a record")]


def test_every_cdr_after_the_first_of_a_call_is_a_mismatch() -> None:
    got = details([ANSWERED], [cdr("a", T0, 100, 30_000), cdr("a", T0, 100, 30_001), cdr("a", T0, 100, 30_002)])
    assert got == [("a", T0 + 30_000, "CDR 2 of the call"), ("a", T0 + 30_000, "CDR 3 of the call")]


def test_a_disposition_that_differs_is_a_mismatch() -> None:
    assert details([ANSWERED], [cdr("a", T0, None, 30_000)]) == [
        ("a", T0 + 30_000, "CDR not_answered, the caller saw the call answered")
    ]
    assert details([rejected("r", T0, 486, "486")], [cdr("r", T0, 50, 200)]) == [
        ("r", T0 + 200, "CDR answered, the caller saw the call not answered")
    ]


def test_a_cut_call_compares_presence_and_disposition_only() -> None:
    cut = record("c", T0, "cut", ended=9_000, failures=[{"at_ms": T0 + 9_000, "kind": "dialog_request", "method": "BYE", "code": 481}])
    assert details([cut], [cdr("c", T0, 100, 9_500)]) == []
    assert details([cut], []) == [("c", T0 + 9_000, "answered call without a CDR")]


def test_the_verdict_charges_mismatches_by_kind_to_their_window_and_outside_as_unattributed(tmp_path: Path) -> None:
    inside = record("in", T0 + 100_000)  # ends at +130 s, inside the window [+100 s, +145 s]
    outside = record("out", T0 + 300_000)
    budget: Json = {"schema": "budget.v1", "name": "cdr", "description": "d", "cdr_mismatch": {"missing": {"max_calls": 1}}}
    d = run_dir(
        tmp_path,
        [inside, outside],
        calls=2,
        events=kill(1, T0 + 100_000, budget="cdr"),
        budgets=[budget],
        profile={"cdr_join": True, "generator_stall_ms": 3_600_000},
        cdrs=[cdr("ghost", T0 + 101_000, None, 0)],
    )
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    (w,) = jv.objs(v, "windows")
    rows = [(r["reason"], r["count"], r["allowed"], r["finding"], r["call_ids"]) for r in jv.objs(w, "impacts")]
    # The missing CDR is within its kind's allowance; an extra one allows none.
    assert rows == [("extra", 1, 0.0, True, ["ghost"]), ("missing", 1, 1.0, False, ["in"])]
    (u,) = jv.objs(v, "unattributed")
    assert (u["class"], u["reason"], u["count"], u["call_ids"], "stream" in u) == ("cdr_mismatch", "missing", 1, ["out"], False)


def test_a_mismatch_allowance_in_seconds_reads_the_run_rate_beyond_the_outage(tmp_path: Path) -> None:
    # The window's outage is its inject to its recovered: 5 s. At 0.2 cps,
    # (5 s + 5 s) allows 2 missing CDRs; a third is a finding.
    budget: Json = {
        "schema": "budget.v1",
        "name": "sink",
        "description": "d",
        "cdr_mismatch": {"missing": {"max_seconds": 5, "over_outage": True}},
    }
    billed = record("billed", T0)
    lost = [record(f"l{i}", T0 + 100_000 + i * 1_000, ended=1_000) for i in range(3)]

    def rows(sub: str, n: int) -> list[tuple[object, object, object]]:
        d = run_dir(
            tmp_path / sub,
            [billed, *lost[:n]],
            calls=n + 1,
            events=kill(1, T0 + 100_000, budget="sink"),
            budgets=[budget],
            profile={"cdr_join": True, "generator_stall_ms": 3_600_000},
            cdrs=[cdr("billed", T0, 100, 30_000)],
            cps=0.2,
        )
        (w,) = jv.objs(compute(d, SCHEMAS), "windows")
        return [(r["count"], r["allowed"], r["finding"]) for r in jv.objs(w, "impacts")]

    assert rows("two", 2) == [(2, 2.0, False)]
    assert rows("three", 3) == [(3, 2.0, True)]


def test_a_cdr_lost_in_the_sink_just_before_a_window_belongs_to_that_window(tmp_path: Path) -> None:
    # The call ended 0.5 s before the inject: its CDR was still in the sink
    # (2 s in flight) when the fault hit. 3 s before, it was not.
    budget: Json = {"schema": "budget.v1", "name": "sink", "description": "d", "cdr_mismatch": {"missing": {"max_calls": 5}}}
    at = T0 + 100_000
    lost = [record("late", at - 30_500), record("early", at - 33_000)]  # each ends 30 s after its start
    d = run_dir(
        tmp_path,
        [record("billed", T0), *lost],
        calls=3,
        events=kill(1, at, budget="sink"),
        budgets=[budget],
        profile={"cdr_join": True, "generator_stall_ms": 3_600_000, "cdr_in_flight_s": 2},
        cdrs=[cdr("billed", T0, 100, 30_000)],
    )
    v = compute(d, SCHEMAS)
    (w,) = jv.objs(v, "windows")
    assert [(r["reason"], r["call_ids"]) for r in jv.objs(w, "impacts")] == [("missing", ["late"])]
    assert [(u["reason"], u["call_ids"]) for u in jv.objs(v, "unattributed")] == [("missing", ["early"])]


def test_a_mismatch_on_a_call_that_spanned_a_window_and_ended_after_it_carries_every_window_it_overlapped(
    tmp_path: Path,
) -> None:
    """Its CDR may have been changed while the window was open, though the
    call ended after: like an in-dialog impact, it lists the windows of its
    lifetime and takes no budget. One after every window stays unattributed."""
    at = T0 + 100_000  # the window is [+100 s, +145 s]
    spanned = record("spanned", at - 10_000, ended=110_000)  # ends at +200 s
    after = record("after", at + 200_000)
    d = run_dir(
        tmp_path,
        [spanned, after],
        calls=2,
        events=kill(1, at, budget="worker-kill"),
        profile={"cdr_join": True, "generator_stall_ms": 3_600_000},
        cdrs=[cdr("spanned", at - 10_000, 100, 115_000), cdr("after", at + 200_000, 100, 35_000)],
    )
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    (w,) = jv.objs(v, "windows")
    assert [(i["class"], i["reason"], i["call_id"], i["candidate_windows"]) for i in jv.objs(v, "in_dialog")] == [
        ("cdr_mismatch", "differs", "spanned", [w["event"]])
    ]
    assert not [r for r in jv.objs(w, "impacts") if r["class"] == "cdr_mismatch"]
    assert [(u["reason"], u["call_ids"]) for u in jv.objs(v, "unattributed")] == [("differs", ["after"])]


def test_a_duration_within_the_kinds_excess_is_allowed(tmp_path: Path) -> None:
    # A BYE retransmitted once on a lossy plane ends the CDR 1.5 s after the
    # caller's end; excess_ms 1500 past the join's 1 s + unit allows it.
    budget: Json = {"schema": "budget.v1", "name": "lossy", "description": "d", "cdr_mismatch": {"differs": {"excess_ms": 1500}}}
    at = T0 + 100_000
    calls = [record("near", at + 1_000, ended=10_000), record("far", at + 2_000, ended=10_000)]
    d = run_dir(
        tmp_path,
        calls,
        calls=2,
        events=kill(1, at, budget="lossy"),
        budgets=[budget],
        profile={"cdr_join": True, "generator_stall_ms": 3_600_000},
        cdrs=[cdr("near", at + 1_000, 100, 12_400), cdr("far", at + 2_000, 100, 12_600)],
    )
    (w,) = jv.objs(compute(d, SCHEMAS), "windows")
    assert [(r["reason"], r["count"], r["allowed"], r["finding"]) for r in jv.objs(w, "impacts")] == [("differs", 2, 1.0, True)]


def test_the_cdrs_of_an_abandoned_firing_join_its_calls(tmp_path: Path) -> None:
    # An `orphan` firing placed 3 calls, killed with the generator: no record.
    # Each owes one CDR: one has two, one has none, and a CDR of no firing
    # stays a CDR without a record.
    at = T0 + 100_000
    heal: Json = {
        "kind": "facts",
        "event": "001-kill_worker",
        "step": "orphan",
        "executable": "heal",
        "facts": {"stream": "orphaned", "stop": "abandon", "calls": 3, "held": True, "exited_at_ms": at + 105},
    }
    budget: Json = {"schema": "budget.v1", "name": "loose", "description": "d"}
    d = run_dir(
        tmp_path,
        [ANSWERED],
        calls=1,
        events=[*kill(1, at, budget="loose"), heal],
        budgets=[budget],
        profile={"cdr_join": True, "generator_stall_ms": 3_600_000},
        cdrs=[
            cdr("a", T0, 100, 30_000),
            cdr("7-1-r-001-kill_worker@h", at, 100, 5_000),
            cdr("7-1-r-001-kill_worker@h", at, 100, 6_000),
            cdr("8-1-r-001-kill_worker@h", at, 100, 5_000),
            cdr("ghost", T0, None, 500),
        ],
    )
    v = compute(d, SCHEMAS)
    (w,) = jv.objs(v, "windows")
    rows = {r["reason"]: (r["count"], r["call_ids"]) for r in jv.objs(w, "impacts")}
    assert rows == {"duplicate": (1, ["7-1-r-001-kill_worker@h"]), "missing": (1, [])}
    (u,) = jv.objs(v, "unattributed")
    assert (u["reason"], u["call_ids"]) == ("extra", ["ghost"])


def _abandoned(tmp_path: Path, facts: Json, cdrs: int = 4) -> Json:
    """A firing with `cdrs` Call-IDs, each with its one CDR."""
    at = T0 + 100_000
    heal: Json = {"kind": "facts", "event": "001-kill_worker", "step": "orphan", "executable": "heal", "facts": facts}
    budget: Json = {"schema": "budget.v1", "name": "loose", "description": "d"}
    d = run_dir(
        tmp_path,
        [ANSWERED],
        calls=1,
        events=[*kill(1, at, budget="loose"), heal],
        budgets=[budget],
        profile={"cdr_join": True, "generator_stall_ms": 3_600_000},
        cdrs=[cdr("a", T0, 100, 30_000), *(cdr(f"{n}-1-r-001-kill_worker@h", at, 100, 5_000) for n in range(1, cdrs + 1))],
    )
    return compute(d, SCHEMAS)


UNCOUNTED = "cdr_mismatch: the abandoned firing r-001-kill_worker holds no count taken at its hold: its calls are uncounted"


def test_an_abandoned_firings_count_not_taken_at_its_hold_bounds_no_cdr_and_is_a_finding(tmp_path: Path) -> None:
    # The generator's last statistics row before the kill counted 3 calls; it
    # placed a fourth before the kill. That count is not the firing's.
    facts: Json = {"stream": "orphaned", "stop": "abandon", "calls": 3, "exited_at_ms": T0 + 100_105}
    v = _abandoned(tmp_path, facts)
    (w,) = jv.objs(v, "windows")
    assert jv.objs(w, "impacts") == []
    assert [(i["kind"], i["detail"]) for i in jv.objs(v, "integrity")] == [("class_failed", UNCOUNTED)]


def test_an_abandoned_firing_that_never_showed_its_hold_is_uncounted(tmp_path: Path) -> None:
    facts: Json = {"stream": "orphaned", "stop": "abandon", "calls": None, "held": False, "exited_at_ms": T0 + 100_105}
    v = _abandoned(tmp_path, facts)
    (w,) = jv.objs(v, "windows")
    assert jv.objs(w, "impacts") == []
    assert [(i["kind"], i["detail"]) for i in jv.objs(v, "integrity")] == [("class_failed", UNCOUNTED)]


def test_an_abandoned_firings_calls_not_placed_owe_no_cdr_and_its_failed_ones_may(tmp_path: Path) -> None:
    # 10 calls offered at the hold: 2 shed, 1 of the 8 placed failed by the
    # generator. 8 or 7 CDRs are whole; 6 is one missing, 9 one extra.
    facts: Json = {"stream": "orphaned", "stop": "abandon", "calls": 10, "not_placed": 2, "generator_failures": 1,
                   "held": True, "exited_at_ms": T0 + 100_105}

    def rows(n: int) -> list[tuple[object, object]]:
        (w,) = jv.objs(_abandoned(tmp_path / str(n), facts, n), "windows")
        return [(r["reason"], r["count"]) for r in jv.objs(w, "impacts")]

    assert (rows(8), rows(7)) == ([], [])
    assert (rows(6), rows(9)) == ([("missing", 1)], [("extra", 1)])


def test_a_cdr_that_differs_from_a_call_measured_across_a_stall_is_spoiled(tmp_path: Path) -> None:
    # 20 cps with no start for 1 s from +60 s: the generator stalled. A call it
    # read the end of in that stall is compared to its CDR by the generator's
    # clock: no impact, a generator_stall finding.
    stall_at = T0 + 60_000
    recs = [r for r in paced("p", T0, T0 + 120_000, 20) if not stall_at < jv.number(r, "started_at_ms") < stall_at + 1000]
    late = record("late", stall_at - 30_100, ended=30_600)  # its end is read 500 ms into the stall
    recs.append(late)
    cdrs = [cdr(jv.string(r, "call_id"), jv.number(r, "started_at_ms"), 100, 30_000) for r in recs if r is not late]
    cdrs.append(cdr("late", stall_at - 30_100, 100, 28_000))
    d = run_dir(tmp_path, recs, calls=len(recs), events=[], profile={"cdr_join": True}, cdrs=cdrs)
    v = compute(d, SCHEMAS)
    assert jv.objs(v, "unattributed") == []
    assert [(i["kind"], i["call_ids"]) for i in jv.objs(v, "integrity")] == [("generator_stall", ["late"])]


def test_cdrs_off_the_schema_or_missing_make_the_run_invalid(tmp_path: Path) -> None:
    on: Json = {"cdr_join": True, "generator_stall_ms": 3_600_000}
    d = run_dir(tmp_path, [ANSWERED], calls=1, events=[], profile=on, cdrs=[{**cdr("a", T0, 100, 30_000), "disposition": "?"}])
    v = compute(d, SCHEMAS)
    assert [(i["kind"], i["detail"]) for i in jv.objs(v, "integrity")] == [
        ("class_failed", "cdr_mismatch: 1 observations break cdr-observation.v1"),
        ("class_failed", "cdr_mismatch: no CDR observation for 1 answered calls; is the consumer shipping?"),
    ]
    (tmp_path / "run").rename(tmp_path / "first")
    v = compute(run_dir(tmp_path, [ANSWERED], calls=1, events=[], profile=on), SCHEMAS)
    assert [i["detail"] for i in jv.objs(v, "integrity")] == ["cdr_mismatch: the run directory holds no CDR export"]


def test_without_cdr_join_no_cdr_is_read(tmp_path: Path) -> None:
    v = compute(run_dir(tmp_path, [ANSWERED], calls=1, events=[], cdrs=[]), SCHEMAS)
    assert v["status"] == "pass"


def test_a_byte_identical_observation_counts_once_and_a_distinct_second_cdr_is_a_mismatch() -> None:
    first = cdr("a", T0, 100, 30_000)
    assert details([ANSWERED], [first, dict(first)]) == []
    assert details([ANSWERED], [first, {**first, "end_ms": T0 + 30_001}]) == [("a", T0 + 30_000, "CDR 2 of the call")]


def test_a_cut_call_s_cdr_may_not_end_after_the_caller_s_end() -> None:
    cut = record("c", T0, "cut", ended=9_000, failures=[{"at_ms": T0 + 9_000, "kind": "dialog_request", "method": "BYE", "code": 481}])
    assert details([cut], [cdr("c", T0, 100, 10_001)]) == []  # 1 s + 1 ms unit after
    assert details([cut], [cdr("c", T0, 100, 1_800_000)]) == [
        ("c", T0 + 9_000, "CDR ends 1791000 ms after the caller's end (allowed 1001 ms)")
    ]
    stranded = record("s", T0, "stranded", ended=60_000)
    assert details([stranded], [cdr("s", T0, 100, 59_000)]) == []


ON: Json = {"cdr_join": True, "generator_stall_ms": 3_600_000}


def collected(complete: bool, written: float, observed: float, unread: float = 0) -> Json:
    return {"complete": complete, "written": written, "observed": observed, "unread": unread}


def test_no_observation_at_all_for_answered_calls_is_a_measurement_failure(tmp_path: Path) -> None:
    d = run_dir(tmp_path, [ANSWERED], calls=1, events=[], profile=ON, cdrs=[], cdr_collect=collected(True, 0, 0))
    v = compute(d, SCHEMAS)
    assert [(i["kind"], i["detail"]) for i in jv.objs(v, "integrity")] == [
        ("class_failed", "cdr_mismatch: no CDR observation for 1 answered calls; is the consumer shipping?")
    ]
    assert v["unattributed"] == []


def test_cdrs_still_owed_at_the_cut_are_an_incomplete_export_not_impacts(tmp_path: Path) -> None:
    second = record("b", T0 + 1_000)
    d = run_dir(tmp_path, [ANSWERED, second], calls=2, events=[], profile=ON, cdrs=[cdr("a", T0, 100, 30_000)], cdr_collect=collected(False, 2, 1))
    v = compute(d, SCHEMAS)
    assert [(i["kind"], i["detail"]) for i in jv.objs(v, "integrity")] == [
        ("class_failed", "cdr_mismatch: the export was cut with CDRs still owed: 2 written, 1 distinct observed")
    ]
    assert v["unattributed"] == []


def cut_behind_a_lower_bound(tmp_path: Path, queued: float | None) -> list[str]:
    """The integrity details of a run whose export was cut with its one written
    CDR observed, the written count a lower bound and the broker's queue `queued`."""
    doc = {**collected(False, 1, 1), "written_lossy": True, "queued": queued}
    d = run_dir(tmp_path, [ANSWERED], calls=1, events=[], profile=ON, cdrs=[cdr("a", T0, 100, 30_000)], cdr_collect=doc)
    return [jv.string(i, "detail") for i in jv.objs(compute(d, SCHEMAS), "integrity")]


def test_an_export_cut_with_cdrs_queued_behind_a_lower_bound_names_them(tmp_path: Path) -> None:
    assert cut_behind_a_lower_bound(tmp_path, 1) == [
        "cdr_mismatch: the export was cut with CDRs still owed: at least 1 written, 1 distinct observed, 1 queued at the broker"
    ]


def test_an_export_cut_behind_a_lower_bound_with_no_queue_reading_says_so(tmp_path: Path) -> None:
    assert cut_behind_a_lower_bound(tmp_path, None) == [
        "cdr_mismatch: the export was cut with CDRs still owed: at least 1 written, 1 distinct observed, the broker's queue unread"
    ]


def test_payloads_the_consumer_could_not_read_make_the_run_invalid(tmp_path: Path) -> None:
    d = run_dir(tmp_path, [ANSWERED], calls=1, events=[], profile=ON, cdrs=[cdr("a", T0, 100, 30_000)], cdr_collect=collected(True, 1, 1, unread=3))
    v = compute(d, SCHEMAS)
    assert [(i["kind"], i["detail"]) for i in jv.objs(v, "integrity")] == [
        ("class_failed", "cdr_mismatch: the consumer could not read 3 CDR payloads")
    ]


def test_a_refused_call_the_profile_requires_a_cdr_for_is_charged_without_one_and_the_excepted_code_owes_none(tmp_path: Path) -> None:
    bare = rejected("bare", T0 + 101_000, 503, "503")
    retry = {**rejected("retry", T0 + 101_000, 503, "503"), "retry_after_s": 5}
    busy = rejected("busy", T0 + 101_000, 486, "486")
    budget: Json = {"schema": "budget.v1", "name": "cdr", "description": "d",
                    "setup_failed": [{"stream": "*", "code": 503, "reason": "503", "max_calls": 9},
                                     {"stream": "*", "code": 486, "reason": "486", "max_calls": 9}]}
    profile: Json = {
        "cdr_join": True,
        "generator_stall_ms": 3_600_000,
        "cdr_required": [{"ending": "rejected", "except_code": 503}],
    }
    d = run_dir(
        tmp_path,
        [ANSWERED, bare, retry, busy],
        calls=4,
        events=kill(1, T0 + 100_000, budget="cdr"),
        budgets=[budget],
        profile=profile,
        cdrs=[cdr("a", T0, 100, 30_000)],
    )
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    (w,) = jv.objs(v, "windows")
    mismatch = [r for r in jv.objs(w, "impacts") if r["class"] == "cdr_mismatch"]
    assert [(r["count"], r["call_ids"], r["finding"]) for r in mismatch] == [(1, ["busy"], True)]


def test_a_duration_that_differs_at_the_answer_is_charged_at_the_answer(tmp_path: Path) -> None:
    """The caller's answer came 3.5 s after the CDR's (a 2xx retransmitted past
    a fault) and both ends agree: the mismatch is the window's that held the
    answer, though the call ended after it, and its excess is that delay."""
    budget: Json = {"schema": "budget.v1", "name": "cut", "description": "d", "cdr_mismatch": {"differs": {"excess_ms": 3000}}}
    at = T0 + 100_000  # the window is [+100 s, +145 s]
    late = record("late", at + 1_000, answered=4_600, ended=180_000)
    d = run_dir(
        tmp_path,
        [late],
        calls=1,
        events=kill(1, at, budget="cut"),
        budgets=[budget],
        profile={"cdr_join": True, "generator_stall_ms": 3_600_000},
        cdrs=[cdr("late", at + 1_000, 1_100, 180_000)],
    )
    v = compute(d, SCHEMAS)
    (w,) = jv.objs(v, "windows")
    assert [(r["reason"], r["count"], r["allowed"], r["finding"]) for r in jv.objs(w, "impacts") if r["class"] == "cdr_mismatch"] == [
        ("differs", 1, 1.0, False)
    ]
    assert jv.objs(v, "in_dialog") == []
    assert details([late], [cdr("late", at + 1_000, 1_100, 180_000)]) == [
        ("late", at + 1_000 + 4_600, "CDR duration 178900 ms, the caller's 175400 ms (allowed 1001 ms apart)")
    ]


CRASH = T0 + 100_000  # the worker's death; the window is [+100 s, +145 s]
UP = CRASH - 20_000  # a call answered 20 s before it
CRASH_BUDGETS = ["worker-kill", "worker-crash-loop"]


def crash_differs(tmp_path: Path, budget: Json, records: list[Json], cdrs: list[Json]) -> list[tuple[object, object]]:
    """The `differs` rows of a crash window judged by `budget`: (count, finding)."""
    d = run_dir(
        tmp_path,
        records,
        calls=len(records),
        events=kill(1, CRASH, budget=str(budget["name"])),
        budgets=[budget],
        profile={"cdr_join": True, "generator_stall_ms": 3_600_000},
        cdrs=cdrs,
    )
    (w,) = jv.objs(compute(d, SCHEMAS), "windows")
    return [(r["count"], r["finding"]) for r in jv.objs(w, "impacts") if r["class"] == "cdr_mismatch" and r["reason"] == "differs"]


def shipped(name: str) -> Json:
    return CONTENT.budgets[name].raw


@pytest.mark.parametrize("budget", CRASH_BUDGETS)
def test_a_bye_sent_to_a_crashed_worker_ends_the_cdr_before_the_caller_within_its_budget(tmp_path: Path, budget: str) -> None:
    """The BYE goes out 72 ms after the death; the backup answers its retransmission
    1.242 s after, the CDR holds the first send: 1.17 s ahead of the caller."""
    bye = [record("bye", UP, ended=21_242)]
    cdrs = [cdr("bye", UP, 100, 20_072)]
    assert crash_differs(tmp_path, shipped(budget), bye, cdrs) == [(1, False)]
    stripped = {k: v for k, v in shipped(budget).items() if k != "cdr_mismatch"} | {"name": "no-cdr-clause"}
    assert crash_differs(tmp_path / "stripped", stripped, bye, cdrs) == [(1, True)]


@pytest.mark.parametrize("budget", CRASH_BUDGETS)
def test_a_2xx_repaired_on_the_retransmission_at_7_5_s_is_within_the_crash_budgets(tmp_path: Path, budget: str) -> None:
    """INVITE at the death; the CDR answers at +0.5 s, the caller at +8 s, on the
    2xx retransmission past a 3.6 s probe verdict; both ends agree."""
    late = [record("late", CRASH, answered=8_000, setup=8_000, ended=60_000)]
    assert crash_differs(tmp_path, shipped(budget), late, [cdr("late", CRASH, 500, 60_000)]) == [(1, False)]


@pytest.mark.parametrize("budget", CRASH_BUDGETS)
def test_a_cdr_end_9_s_ahead_of_the_caller_is_a_finding_of_the_crash_budgets(tmp_path: Path, budget: str) -> None:
    far = [record("far", UP, ended=29_500)]
    assert crash_differs(tmp_path, shipped(budget), far, [cdr("far", UP, 100, 20_500)]) == [(1, True)]


def test_two_cdrs_of_one_incarnation_count_as_one_and_are_reported_apart(tmp_path: Path) -> None:
    """A worker lost around the call's end leaves two CDRs of its incarnation:
    the first is joined, the second is a reading; another incarnation on the
    same Call-ID (a new call) is a duplicate."""
    first = cdr("a", T0, 100, 30_000, incarnation="w0|a#1")
    second = cdr("a", T0, 100, 36_000, incarnation="w0|a#1")
    assert details([ANSWERED], [first, second]) == []
    third = cdr("a", T0, 100, 42_000, incarnation="w0|a#1")
    assert details([ANSWERED], [first, second, third]) == [("a", T0 + 30_000, "CDR 2 of the call")], (
        "a failover leaves two CDRs of an incarnation; a third is a duplicate"
    )
    assert details([ANSWERED], [first, cdr("a", T0, 100, 30_000, incarnation="w0|a#2")]) == [
        ("a", T0 + 30_000, "CDR 2 of the call")
    ]
    d = run_dir(
        tmp_path,
        [ANSWERED],
        calls=1,
        events=kill(1, T0 + 100_000),
        profile={"cdr_join": True, "generator_stall_ms": 3_600_000},
        cdrs=[first, second],
    )
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    assert (v["status"], v["cdr_pairs"]) == ("pass", {"count": 1, "call_ids": ["a"]})


def missing_rows(
    tmp_path: Path, records: list[Json], allowance: Json, in_flight_s: float = 6, events: list[Json] | None = None
) -> list[tuple[object, ...]]:
    """The `missing` row of a kill window at T0 + 100 s (or of `events`, budget
    `lost`) whose budget allows `allowance`."""
    budget: Json = {"schema": "budget.v1", "name": "lost", "description": "d", "cdr_mismatch": {"missing": allowance}}
    d = run_dir(
        tmp_path,
        [ANSWERED, *records],
        calls=len(records) + 1,
        events=events if events is not None else kill(1, T0 + 100_000, budget="lost"),
        budgets=[budget],
        profile={
            "cdr_join": True,
            "generator_stall_ms": 3_600_000,
            "cdr_in_flight_s": in_flight_s,
            "cdr_required": [{"ending": "rejected"}],
        },
        cdrs=[cdr("a", T0, 100, 30_000)],
    )
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    (w,) = jv.objs(v, "windows")
    return [(r["count"], r["allowed"], r["finding"], r["call_ids"]) for r in jv.objs(w, "impacts") if r["class"] == "cdr_mismatch"]


def test_a_cdr_the_killed_worker_held_unpublished_is_allowed_and_one_of_a_call_ended_after_the_strike_is_not(
    tmp_path: Path,
) -> None:
    """The strike is the kill's inject (+100 s) to its injected (+100.1 s): a
    call ended 5 s before it, inside the 6 s in flight, lost its CDR with
    the worker; one ended 2 s after it was ended by a survivor, which owes it."""
    strike = T0 + 100_000
    before = record("before", strike - 35_000)
    after = record("after", strike - 28_000)
    assert missing_rows(tmp_path / "before", [before], {"unpublished": True}) == [(1, 1.0, False, ["before"])]
    assert missing_rows(tmp_path / "after", [after], {"unpublished": True}) == [(1, 0.0, True, ["after"])]
    assert missing_rows(tmp_path / "none", [before], {"max_calls": 0}) == [(1, 0.0, True, ["before"])]


def test_the_unpublished_span_ends_at_the_crash_of_a_staggered_event_not_at_its_first_fault(tmp_path: Path) -> None:
    """A delay injected 75 s before the kill sets the stage; the worker's
    unpublished CDRs are those of calls ended in flight before the kill."""
    events = delay_then_kill(1, T0 + 25_000, T0 + 100_000, budget="lost")
    near_kill = record("near_kill", T0 + 100_000 - 35_000)  # ended 5 s before the kill
    near_delay = record("near_delay", T0 + 25_000 - 32_000)  # ended 2 s before the delay
    assert missing_rows(tmp_path / "kill", [near_kill], {"unpublished": True}, events=events) == [(1, 1.0, False, ["near_kill"])]
    assert missing_rows(tmp_path / "delay", [near_delay], {"unpublished": True}, events=events) == [
        (1, 0.0, True, ["near_delay"])
    ]


def test_a_new_call_refused_before_any_provisional_owes_no_cdr_within_its_span_after_the_strike(tmp_path: Path) -> None:
    """A bare 503 its caller heard before any 100 or provisional (a worker
    that holds no record of the call refused it) within `unaccepted_s` of the
    kill has no CDR; one refused after a 100 Trying was accepted and owes its
    CDR, and so does a bare refusal past the span: no lost primary explains it."""
    unaccepted = record("bare", T0 + 101_000, "rejected", answered=None, provisional=None, code=503, reason="503", ended=200)
    accepted = rejected("tried", T0 + 101_000, 503, "503")
    accepted["first_provisional_at_ms"], accepted["trying_at_ms"] = None, T0 + 101_020
    late = record("late", T0 + 112_000, "rejected", answered=None, provisional=None, code=503, reason="503", ended=200)
    got = missing_rows(tmp_path / "both", [unaccepted, accepted], {"unaccepted_s": 10})
    assert got == [(2, 1.0, True, ["bare", "tried"])]
    assert missing_rows(tmp_path / "bare", [unaccepted], {"unaccepted_s": 10}) == [(1, 1.0, False, ["bare"])]
    assert missing_rows(tmp_path / "late", [late], {"unaccepted_s": 10}) == [(1, 0.0, True, ["late"])]


@pytest.mark.parametrize(("doubled", "ended", "finding"), [(9, 30_000, False), (10, 30_000, True), (9, 90_000, False)])
def test_fewer_than_10_duplicate_cdrs_of_a_fault_are_reported_and_no_finding(
    tmp_path: Path, doubled: int, ended: float, finding: bool
) -> None:
    """Calls up at the fault, each with a CDR of two incarnations, ended inside
    its window or after it, under a budget with no word on CDRs."""
    fault = T0 + 20_000
    up = [record(f"up{i}", T0 + i, ended=ended) for i in range(doubled)]
    cdrs = [cdr(f"up{i}", T0 + i, 100, ended, incarnation=f"w0|up{i}#{n}") for i in range(doubled) for n in (1, 2)]
    budget: Json = {"schema": "budget.v1", "name": "silent", "description": "d", "established": {"min_calls": 1}}
    d = run_dir(
        tmp_path,
        up,
        calls=doubled,
        events=kill(1, fault, budget="silent"),
        budgets=[budget],
        profile={"cdr_join": True, "generator_stall_ms": 3_600_000},
        cdrs=cdrs,
    )
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    (w,) = jv.objs(v, "windows")
    rows = {r["class"]: (r["count"], r["allowed"], r["finding"]) for r in jv.objs(w, "impacts") if r["class"] != "recovery"}
    assert rows == {"cdr_mismatch": (doubled, 9.0, finding), "established": (0, 0, False)}
    assert (v["in_dialog"], v["unattributed"], v["status"]) == ([], [], "fail" if finding else "pass")


def test_a_duplicate_cdr_of_a_call_no_fault_met_is_a_finding(tmp_path: Path) -> None:
    d = run_dir(
        tmp_path,
        [ANSWERED],
        calls=1,
        events=kill(1, T0 + 300_000),
        profile={"cdr_join": True, "generator_stall_ms": 3_600_000},
        cdrs=[cdr("a", T0, 100, 30_000, incarnation=f"w0|a#{n}") for n in (1, 2)],
    )
    v = compute(d, SCHEMAS)
    assert [(u["reason"], u["count"], u["finding"]) for u in jv.objs(v, "unattributed")] == [("duplicate", 1, True)]


def test_a_duplicate_cdr_after_two_faults_belongs_to_the_last_one_its_call_met(tmp_path: Path) -> None:
    d = run_dir(
        tmp_path,
        [record("a", T0, ended=400_000)],
        calls=1,
        events=[*kill(1, T0 + 20_000), *kill(2, T0 + 200_000)],
        profile={"cdr_join": True, "generator_stall_ms": 3_600_000},
        cdrs=[cdr("a", T0, 100, 400_000, incarnation=f"w0|a#{n}") for n in (1, 2)],
    )
    windows = jv.objs(compute(d, SCHEMAS), "windows")
    assert [[r["reason"] for r in jv.objs(w, "impacts") if r["class"] == "cdr_mismatch"] for w in windows] == [[], ["duplicate"]]
