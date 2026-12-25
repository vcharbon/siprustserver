"""Window attribution and budgets: nothing is accepted by default (ADR-0049 §3.2 to §3.5)."""

from __future__ import annotations

from kit import T0, record, rejected, timed_out

from hakit import jsonval as jv
from hakit.classify import Impact, SetupLatency, classify
from hakit.judge import judge
from hakit.jsonval import Json
from hakit.model import Allowance, Budget, ExpectedEnding, InDialogAllowance, SetupSlowAllowance, Shape
from hakit.windows import Phase, Window

ANSWER = Shape("basic", "c", None, [], [], [ExpectedEnding("answered", None, None)], True)
KILL = Budget(
    "kill",
    setup_failed=[Allowance("*", 0, "timeout", None, 2.0)],
    unexpected_ending=[],
    setup_slow=SetupSlowAllowance(2000, 5, None),
    raw={},
)
STRICT = Budget("strict", [], [], SetupSlowAllowance(None, None, None), raw={})
OUTAGE = Budget(
    "outage",
    [],
    [],
    SetupSlowAllowance(None, None, None),
    raw={},
    in_dialog=[
        InDialogAllowance("*", "dialog_request_failed", "BYE no final", None, 0.2),
        InDialogAllowance("*", "call_stranded", "*", 2, None),
    ],
)


def window(event: str, opened: int, closed: int, budget: str = "kill") -> Window:
    return Window(event, "schedule", ["kill_worker"], budget, "ok", opened, closed, [Phase("inject", opened, "kill_worker")])


def run(records: list[Json], windows: list[Window], cps: float = 10) -> tuple[dict[str, list[Json]], list[Json], list[Json]]:
    impacts: list[Impact] = []
    latencies: list[SetupLatency] = []
    for r in records:
        c = classify(r, ANSWER)
        impacts += c.impacts
        if c.latency is not None:
            latencies.append(c.latency)
    j = judge(windows, impacts, latencies, {"kill": KILL, "strict": STRICT, "outage": OUTAGE}, 1000, {"basic": cps, "other": cps})
    # The full Call-ID list rides apart from the verdict's rows (test_attribution).
    for row in [r for rows in j.per_window.values() for r in rows] + j.unattributed:
        row.pop("all_call_ids")
    return j.per_window, j.in_dialog, j.unattributed


def test_timeouts_inside_the_window_are_charged_against_its_seconds_of_offered_rate() -> None:
    w = window("001-kill_worker", T0 + 60_000, T0 + 160_000)
    recs = [timed_out(f"c{i}", T0 + 50_000 + i) for i in range(20)]
    per, _, unatt = run(recs, [w])
    (row,) = per["001-kill_worker"]
    assert row == {
        "class": "setup_failed",
        "stream": "basic",
        "count": 20,
        "allowed": 20.0,
        "finding": False,
        "call_ids": [f"c{i}" for i in range(20)],
        "seconds": 2.0,
        "code": 0,
        "reason": "timeout",
    }
    assert unatt == []
    per, _, _ = run([*recs, timed_out("c20", T0 + 50_100)], [w])
    assert per["001-kill_worker"][0]["finding"] is True


def test_a_code_the_budget_does_not_name_is_a_finding() -> None:
    w = window("001-kill_worker", T0, T0 + 100_000)
    per, _, _ = run([rejected("a", T0 + 1000, 480, "480")], [w])
    (row,) = per["001-kill_worker"]
    assert (row["class"], row["code"], row["reason"], row["count"], row["allowed"], row["finding"]) == (
        "setup_failed",
        480,
        "480",
        1,
        0,
        True,
    )


def test_a_star_stream_entry_allows_each_stream_separately() -> None:
    w = window("001-kill_worker", T0, T0 + 100_000)
    recs = [timed_out(f"a{i}", T0) for i in range(15)]
    other = [{**timed_out(f"b{i}", T0), "stream": "other"} for i in range(15)]
    per, _, _ = run(recs + other, [w], cps=10)
    assert [(r["stream"], r["count"], r["allowed"]) for r in per["001-kill_worker"]] == [("basic", 15, 20.0), ("other", 15, 20.0)]


def test_impact_outside_every_window_is_unattributed() -> None:
    w = window("001-kill_worker", T0 + 100_000, T0 + 200_000)
    per, _, unatt = run([rejected("a", T0, 503, "503"), timed_out("b", T0 + 300_000)], [w])
    assert per["001-kill_worker"] == []
    assert [(u["class"], u["code"], u["reason"], u["count"], u["finding"]) for u in unatt] == [
        ("setup_failed", 0, "timeout", 1, True),
        ("setup_failed", 503, "503", 1, True),
    ]


def test_setup_slow_uses_the_window_threshold_inside_and_the_profile_threshold_outside() -> None:
    w = window("001-kill_worker", T0, T0 + 100_000)
    inside = record("a", T0 + 1000, provisional=1500, setup=1600, answered=1600)
    outside = record("b", T0 + 200_000, provisional=1500, setup=1600, answered=1600)
    per, _, unatt = run([inside, outside], [w])
    assert per["001-kill_worker"] == []
    assert [(u["class"], u["count"]) for u in unatt] == [("setup_slow", 1)]
    slower = record("c", T0 + 1000, provisional=2500, setup=2600, answered=2600)
    per, _, _ = run([slower], [w])
    assert [(r["class"], r["count"], r["allowed"], r["finding"]) for r in per["001-kill_worker"]] == [("setup_slow", 1, 5.0, False)]


def test_an_in_dialog_impact_carries_every_window_injected_during_the_call() -> None:
    w1 = window("001-kill_worker", T0 + 5_000, T0 + 10_000)
    w2 = window("002-kill_worker", T0 + 20_000, T0 + 25_000)
    cut = record("a", T0, "cut", failures=[{"at_ms": T0 + 22_000, "kind": "dialog_request", "method": "BYE", "code": 481}])
    _, in_dialog, unatt = run([cut], [w1, w2])
    assert [(i["class"], i["candidate_windows"]) for i in in_dialog] == [
        ("call_cut", ["001-kill_worker", "002-kill_worker"]),
        ("dialog_request_failed", ["001-kill_worker", "002-kill_worker"]),
    ]
    assert unatt == []
    late = record("b", T0 + 30_000, "stranded")
    _, in_dialog, unatt = run([late], [w1, w2])
    assert in_dialog == [] and [(u["class"], u["count"], u["finding"]) for u in unatt] == [("call_stranded", 1, True)]


def test_a_window_without_an_allowance_allows_nothing() -> None:
    w = window("001-x", T0, T0 + 100_000, budget="strict")
    per, _, _ = run([timed_out("a", T0)], [w])
    assert [(r["count"], r["allowed"], r["finding"]) for r in per["001-x"]] == [(1, 0, True)]


def test_an_impact_is_charged_to_the_first_entry_that_matches_it() -> None:
    first_then_wide = Budget(
        "ordered",
        setup_failed=[Allowance("*", 0, "timeout", 1, None), Allowance("*", 0, "*", 100, None)],
        unexpected_ending=[],
        setup_slow=SetupSlowAllowance(None, None, None),
        raw={},
    )
    w = window("001-x", T0, T0 + 100_000, budget="ordered")
    impacts = [i for r in (timed_out("a", T0), timed_out("b", T0 + 1)) for i in classify(r, ANSWER).impacts]
    j = judge([w], impacts, [], {"ordered": first_then_wide}, 1000, {"basic": 10})
    (row,) = j.per_window["001-x"]
    assert (row["reason"], row["count"], row["allowed"], row["finding"]) == ("timeout", 2, 1.0, True)


def test_a_window_injected_after_the_failure_is_no_candidate() -> None:
    before = window("001-kill_worker", T0 + 5_000, T0 + 10_000)
    after = window("002-kill_worker", T0 + 25_000, T0 + 30_000)
    cut = record("a", T0, "cut", ended=40_000, failures=[{"at_ms": T0 + 20_000, "kind": "dialog_request", "method": "BYE", "code": 481}])
    _, in_dialog, _ = run([cut], [before, after])
    assert [i["candidate_windows"] for i in in_dialog] == [["001-kill_worker"], ["001-kill_worker"]]


def compound(event: str, delay_at: int, strike_at: int, closed: int) -> Window:
    """A delay injected at `delay_at`, then a crash at `strike_at`, its strike."""
    phases = [Phase("inject", delay_at, "net_delay"), Phase("inject", strike_at, "kill_worker")]
    return Window(event, "schedule", ["net_delay", "kill_worker"], "kill", "ok", delay_at, closed, phases)


def test_a_call_born_between_a_compound_window_s_injects_and_lost_after_it_closed_is_its_candidate() -> None:
    """Both calls are born under the delay, before the crash: `held`'s BYE
    draws 481 after the close, `gave-up`'s caller gives up on a step long
    after it. Each lived through the strike, so the window is its candidate."""
    w = compound("001-net_delay+kill_worker", T0, T0 + 75_000, T0 + 180_000)
    held = record("held", T0 + 7_000, "cut", ended=190_000, failures=[{"at_ms": T0 + 193_000, "kind": "dialog_request", "method": "BYE", "code": 481}])
    gave_up = record("gave-up", T0 + 70_000, "cut", ended=255_000, failures=[{"at_ms": T0 + 325_000, "kind": "protocol", "rule": "step-timeout"}])
    _, in_dialog, unatt = run([held, gave_up], [w])
    assert unatt == []
    entries = sorted((jv.string(i, "call_id"), jv.string(i, "class"), jv.strings(i, "candidate_windows")) for i in in_dialog)
    assert entries == [
        ("gave-up", "call_cut", ["001-net_delay+kill_worker"]),
        ("gave-up", "protocol_anomaly", ["001-net_delay+kill_worker"]),
        ("held", "call_cut", ["001-net_delay+kill_worker"]),
        ("held", "dialog_request_failed", ["001-net_delay+kill_worker"]),
    ]


def test_a_window_holding_the_failure_is_a_candidate_for_a_call_started_after_its_inject() -> None:
    w = window("001-kill_worker", T0 + 5_000, T0 + 60_000)
    late = record("a", T0 + 5_093, "cut", ended=30_000, failures=[{"at_ms": T0 + 13_000, "kind": "dialog_request", "method": "BYE", "code": 503}])
    _, in_dialog, unatt = run([late], [w])
    assert [(i["class"], i["candidate_windows"]) for i in in_dialog] == [
        ("call_cut", ["001-kill_worker"]),
        ("dialog_request_failed", ["001-kill_worker"]),
    ]
    assert unatt == []


def test_a_setup_timeout_ending_after_the_window_is_charged_to_the_window_it_was_pending_in() -> None:
    # The INVITE went out just after the kill and no hop ever answered: the
    # generator gives up 32 s later, after the window closed.
    w = window("001-kill_worker", T0 + 60_000, T0 + 85_000)
    per, _, unatt = run([timed_out("a", T0 + 60_040)], [w])
    assert [(r["class"], r["reason"], r["count"]) for r in per["001-kill_worker"]] == [("setup_failed", "timeout", 1)]
    assert unatt == []
    # A setup pending in no window stays unattributed.
    per, _, unatt = run([timed_out("b", T0 + 90_000)], [w])
    assert per["001-kill_worker"] == [] and [u["reason"] for u in unatt] == ["timeout"]


def test_a_late_final_to_a_setup_sent_into_the_window_is_charged_to_it() -> None:
    # The INVITE went out into the kill; the final (a 480 the takeover sent)
    # lands after the window closed.
    w = window("001-kill_worker", T0 + 60_000, T0 + 85_000)
    late = record("a", T0 + 60_040, "rejected", answered=None, setup=30_000, ended=30_100, code=480, reason="480")
    per, _, unatt = run([late], [w])
    assert [(r["class"], r["code"], r["count"]) for r in per["001-kill_worker"]] == [("setup_failed", 480, 1)]
    assert unatt == []


def test_a_reject_shaped_treatment_timing_out_after_the_window_is_charged_to_it() -> None:
    # A treatment whose only expected ending is a rejection: its setup that
    # drew no final is a setup failure, pending in the window, which the
    # worker-kill allowance covers as on any other shape.
    reject = Shape("final", "c", None, [], [], [ExpectedEnding("rejected", 603, None)], True)
    w = window("001-kill_worker", T0 + 60_000, T0 + 85_000)
    impacts = classify({**timed_out("a", T0 + 60_200), "shape": "final"}, reject).impacts
    j = judge([w], impacts, [], {"kill": KILL, "strict": STRICT, "outage": OUTAGE}, 1000, {"basic": 10.0})
    rows = j.per_window["001-kill_worker"]
    assert [(r["class"], r["reason"], r["finding"]) for r in rows] == [("setup_failed", "timeout", False)]
    assert j.unattributed == []


def test_an_answered_calls_late_unexpected_ending_stays_with_the_window_that_holds_it() -> None:
    # Sent into the first window and answered in the second: the setup rule
    # for a call pending in a window covers no answered call.
    w1 = window("001-kill_worker", T0 + 60_000, T0 + 85_000)
    w2 = window("002-kill_worker", T0 + 88_000, T0 + 100_000)
    odd = record("a", T0 + 60_040, "transferred", setup=30_000, answered=30_000, ended=40_000)
    per, in_dialog, unatt = run([odd], [w1, w2])
    assert per["001-kill_worker"] == [] and per["002-kill_worker"] == []
    assert [(i["class"], i["candidate_windows"]) for i in in_dialog] == [("unexpected_ending", ["002-kill_worker"])]
    assert unatt == []


def test_a_setup_no_hop_answered_takes_no_setup_latency() -> None:
    # The generator's giving up is no latency of the system under test: the
    # call is a failed setup, never also a slow one.
    assert classify({**timed_out("a", T0), "first_provisional_at_ms": None}, ANSWER).latency is None
    late = {**timed_out("b", T0), "first_provisional_at_ms": T0 + 1500}
    lat = classify(late, ANSWER).latency
    assert lat is not None and lat.ms == 1500


def stranded(call_id: str, started: float, bye_at: float) -> Json:
    """Answered, then its BYE drew no final within the transaction's 32 s."""
    fail = {"at_ms": bye_at, "kind": "dialog_request", "method": "BYE", "detail": "no final"}
    return record(call_id, started, "stranded", ended=bye_at - started, failures=[fail])


def test_an_in_dialog_impact_the_window_holds_is_charged_to_its_in_dialog_allowance() -> None:
    w = window("001-outage", T0 + 10_000, T0 + 60_000, budget="outage")
    per, in_dialog, unatt = run([stranded(f"s{i}", T0, T0 + 45_000) for i in range(2)], [w])
    rows = [(r["class"], r["reason"], r["count"], r["allowed"], r["finding"]) for r in per["001-outage"]]
    assert rows == [
        ("call_stranded", "*", 2, 2.0, False),
        ("dialog_request_failed", "BYE no final", 2, 2.0, False),
    ]
    assert in_dialog == [] and unatt == []


def test_an_in_dialog_entry_names_an_rfc_audit_finding_by_its_rule_id() -> None:
    entry = InDialogAllowance("*", "protocol_anomaly", "dialog-cseq-skip", None, 32.0)
    finding = ("dialog-cseq-skip charged=192.0.2.250:5060 lane=callee :: NOTIFY CSeq 3 skips on From-tag t1 "
               "(last remote CSeq 1)")
    assert entry.matches("ct", "protocol_anomaly", finding)
    assert entry.matches("ct", "protocol_anomaly", "dialog-cseq-skip")
    assert not entry.matches("ct", "protocol_anomaly", "dialog-cseq-skipped charged=192.0.2.250:5060")
    assert not entry.matches("ct", "protocol_anomaly", "dialog-cseq-backwards charged=192.0.2.250:5060 :: x")


def test_in_dialog_impacts_past_their_allowance_are_a_finding_of_the_window() -> None:
    w = window("001-outage", T0 + 10_000, T0 + 60_000, budget="outage")
    per, in_dialog, _ = run([stranded(f"s{i}", T0, T0 + 45_000) for i in range(3)], [w])
    assert [(r["class"], r["count"], r["finding"]) for r in per["001-outage"]] == [
        ("call_stranded", 3, True),
        ("dialog_request_failed", 3, True),
    ]
    assert in_dialog == []


def test_an_in_dialog_impact_no_entry_names_stays_an_in_dialog_finding() -> None:
    w = window("001-outage", T0 + 10_000, T0 + 60_000, budget="outage")
    cut = record("c", T0, "cut", failures=[{"at_ms": T0 + 45_000, "kind": "dialog_request", "method": "BYE", "code": 481}])
    per, in_dialog, _ = run([cut], [w])
    assert per["001-outage"] == []
    assert [(i["class"], i["candidate_windows"]) for i in in_dialog] == [
        ("call_cut", ["001-outage"]),
        ("dialog_request_failed", ["001-outage"]),
    ]


def test_an_in_dialog_impact_after_the_window_takes_its_allowance_only_if_its_call_lived_through_the_strike() -> None:
    w = window("001-outage", T0 + 10_000, T0 + 40_000, budget="outage")
    per, in_dialog, _ = run([stranded("s", T0, T0 + 45_000)], [w])
    assert [(r["class"], r["count"], r["finding"]) for r in per["001-outage"]] == [
        ("call_stranded", 1, False),
        ("dialog_request_failed", 1, False),
    ]
    assert in_dialog == []
    per, in_dialog, unatt = run([stranded("born-after", T0 + 12_000, T0 + 45_000)], [w])
    assert per["001-outage"] == [] and in_dialog == []
    assert [u["class"] for u in unatt] == ["call_stranded", "dialog_request_failed"]


def test_a_loss_held_by_a_later_window_is_charged_to_the_strike_its_call_lived_through() -> None:
    """The call lived through the outage's strike; its BYE fails inside a
    strict compound window, under its delay, before its crash: the outage's
    allowance takes it, the later window holds nothing."""
    outage = window("001-outage", T0 + 10_000, T0 + 40_000, budget="outage")
    phases = [Phase("inject", T0 + 100_000, "net_delay"), Phase("inject", T0 + 150_000, "kill_worker")]
    later = Window("002-net_delay+kill_worker", "schedule", ["net_delay", "kill_worker"], "strict", "ok", T0 + 100_000, T0 + 200_000, phases)
    per, in_dialog, unatt = run([stranded("s", T0, T0 + 120_000)], [outage, later])
    assert [(r["class"], r["count"], r["finding"]) for r in per["001-outage"]] == [
        ("call_stranded", 1, False),
        ("dialog_request_failed", 1, False),
    ]
    assert per["002-net_delay+kill_worker"] == [] and in_dialog == [] and unatt == []


def test_a_later_window_s_allowance_never_excuses_a_loss_an_earlier_strike_does_not_allow() -> None:
    """The call lived through a strict crash, then an outage whose window
    holds its failed BYE and allows it: the crash's budget does not, so the
    loss stays an in-dialog finding naming both windows."""
    crash = window("001-kill_worker", T0 + 10_000, T0 + 40_000, budget="strict")
    outage = window("002-outage", T0 + 100_000, T0 + 160_000, budget="outage")
    per, in_dialog, _ = run([stranded("s", T0, T0 + 120_000)], [crash, outage])
    assert per["002-outage"] == []
    assert [(i["class"], i["candidate_windows"]) for i in in_dialog] == [
        ("call_stranded", ["001-kill_worker", "002-outage"]),
        ("dialog_request_failed", ["001-kill_worker", "002-outage"]),
    ]
