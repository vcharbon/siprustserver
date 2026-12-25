"""The base UAC's in-dialog and abuse paths, each against a SIPp peer callee on loopback.

Every pairing passes the keys that select a path (re-INVITEs, the far end's BYE
as the planned end, a ghost or a flood) and checks the one schema-valid record
the call left, that the UAC exited 0, that the peer, which fails on any
missing answer, ACK or BYE, exited 0, and that the UAC sent no more 200s to
an INVITE than the case allows (no 200/ACK loop). A pairing against the base UAS runs the
two base scenarios together. Needs `sipp` on PATH.
"""

from __future__ import annotations

import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from sipp_pairing import SIPP, UAS, Pairing, exit_note, run_pair, sent_requests, sent_responses

from hakit import jsonval as jv
from hakit.schemas import SchemaSet


@dataclass(frozen=True)
class Case:
    id: str
    peer: str | Path
    ending: str
    verdict: str
    keys: dict[str, str] = field(default_factory=lambda: {})
    peer_keys: dict[str, str] = field(default_factory=lambda: {})
    failures: list[str] | None = field(default_factory=lambda: [])
    """The failure kinds the record lists, in order; None leaves them
    unchecked: whether an ACK sent right behind a far re-INVITE lands between
    its match and its 200, discarded unchecked, or after the 200, checked,
    depends on SIPp's scheduler."""
    ruri_user: str = "service"
    calls: int = 1
    """Calls of the pairing, each checked: several when the path depends on
    where SIPp's scheduler puts a datagram."""
    rate: int = 10
    phase: str = "released"
    max_200s: int = 6
    """The most 200s to an INVITE the caller sends per call: one per far
    re-INVITE, plus one per retransmission, its own or drawn by a
    byte-identical copy of the re-INVITE; an ACK draws none."""


UAS_FAST = {"ring_ms": "200", "gap_ms": "300"}
FAR_RELEASE = {"far_end_bye": "release", "hold_ms": "5000"}
CASES = [
    Case("far-end-bye-release", "peer-bye-mid-hold.xml", "answered", "far_end_release", {"far_end_bye": "release"}),
    Case("reinvites-vs-uas", UAS, "answered", "answered", {"reinvites": "2", "hold_ms": "3000"}, UAS_FAST),
    Case("options-crosses-reinvite", "peer-uas-options-crosses-reinvite.xml", "answered", "answered", {"reinvites": "2", "hold_ms": "6000"}),
    Case("options-mid-hold", "peer-uas-options-mid-hold.xml", "answered", "answered", {"hold_ms": "2000"}),
    Case("options-crosses-bye", "peer-uas-options-crosses-bye.xml", "answered", "answered", {"hold_ms": "2000"}),
    Case("reinvite-488", "peer-reinvite-488.xml", "answered", "answered", {"reinvites": "1"}, {}, ["dialog_request"]),
    Case("reinvite-481", "peer-reinvite-481.xml", "cut", "reinvite_481", {"reinvites": "1"}, {}, ["dialog_request"]),
    Case("reinvite-408", "peer-reinvite-408.xml", "cut", "reinvite_408", {"reinvites": "1"}, {}, ["dialog_request"]),
    Case("reinvite-no-final", "peer-reinvite-silent.xml", "cut", "reinvite_no_final", {"reinvites": "1"}, {}, ["dialog_request"]),
    Case(
        "far-reinvites-release",
        UAS,
        "answered",
        "far_end_release",
        {"far_end_bye": "release", "hold_ms": "5000"},
        UAS_FAST,
        ruri_user="reinvite",
    ),
    Case("far-reinvites-cut", UAS, "cut", "bye_from_far_end", {"hold_ms": "5000"}, UAS_FAST, ruri_user="reinvite"),
    Case("far-reinvite-unacked", "peer-reinvite-unacked.xml", "cut", "far_reinvite_no_ack", {"hold_ms": "15000"}, {}, ["protocol"]),
    Case("far-reinvite-unacked-then-bye", "peer-reinvite-unacked-then-bye.xml", "cut", "bye_from_far_end", {"hold_ms": "5000"}, {}, ["protocol"], max_200s=2),
    Case("far-reinvite-ack-repeat", "peer-reinvite-ack-repeat.xml", "answered", "far_end_release", FAR_RELEASE, max_200s=2),
    Case("far-reinvite-ack-pair-then-hold", "peer-reinvite-ack-pair-then-hold.xml", "answered", "answered", {"hold_ms": "3000"}, max_200s=2),
    Case(
        "far-reinvite-ack-repeat-then-bye",
        "peer-reinvite-ack-repeat-then-bye.xml",
        "answered",
        "far_end_release",
        FAR_RELEASE,
        {},
        ["protocol"],
        max_200s=2,
    ),
    Case(
        "far-reinvite-ack-repeat-only",
        "peer-reinvite-ack-repeat-only.xml",
        "cut",
        "far_reinvite_no_ack",
        {"hold_ms": "15000"},
        {},
        ["protocol"],
        max_200s=2,
    ),
    Case(
        "far-reinvite-copy-after-ack-repeat",
        "peer-reinvite-copy-after-ack-repeat.xml",
        "answered",
        "far_end_release",
        FAR_RELEASE,
        max_200s=3,
    ),
    Case(
        "far-reinvite-relayed-copy-after-ack-repeat",
        "peer-reinvite-relayed-copy-after-ack-repeat.xml",
        "answered",
        "far_end_release",
        FAR_RELEASE,
        max_200s=2,
    ),
    Case(
        "far-reinvite-lower-ack-ahead-of-2xx",
        "peer-reinvite-lower-ack-ahead-of-2xx.xml",
        "cut",
        "bye_from_far_end",
        {"hold_ms": "5000"},
        {},
        ["protocol"],
        max_200s=2,
    ),
    Case("far-reinvite-ack-ahead-of-2xx", "peer-reinvite-ack-ahead-of-2xx.xml", "cut", "bye_from_far_end", {"hold_ms": "5000"}, failures=None, max_200s=2),
    Case(
        "far-reinvite-ack-spray-across-2xx",
        "peer-reinvite-ack-spray-across-2xx.xml",
        "cut",
        "bye_from_far_end",
        {"hold_ms": "5000"},
        {},
        ["protocol"],
        calls=4,
        max_200s=2,
    ),
    Case("ack-before-its-reinvite", "peer-ack-before-reinvite.xml", "answered", "far_end_release", FAR_RELEASE, {}, ["protocol"]),
    Case("ack-above-every-reinvite", "peer-ack-above-reinvite.xml", "answered", "far_end_release", FAR_RELEASE, {}, ["protocol"], max_200s=2),
    Case("ack-above-then-bye", "peer-ack-above-then-bye.xml", "answered", "far_end_release", FAR_RELEASE, {}, ["protocol", "protocol"], max_200s=2),
    Case("ack-in-reinvite-wait", "peer-ack-in-reinvite-wait.xml", "answered", "answered", {"reinvites": "1", "hold_ms": "2000"}, {}, ["protocol"]),
    Case("ack-in-bye-wait", "peer-ack-in-bye-wait.xml", "answered", "answered", {"hold_ms": "1000"}, {}, ["protocol"]),
    Case("ghost-released", "peer-ghost-bye.xml", "answered", "ghost_released", {"abuse": "ghost", "hold_ms": "15000"}),
    Case("ghost-acked-for-nothing", "peer-ghost-ack-bye.xml", "answered", "ghost_released", {"abuse": "ghost", "hold_ms": "15000"}, {}, ["protocol"]),
    Case("ghost-never-released", "peer-answer-quiet.xml", "stranded", "ghost_never_released", {"abuse": "ghost"}, phase="answered"),
    Case("options-flood", "peer-flood-target.xml", "answered", "answered", {"abuse": "options_flood", "flood_count": "5", "flood_gap_ms": "100"}),
    Case("reinvite-flood", "peer-flood-target.xml", "answered", "answered", {"abuse": "reinvite_flood", "flood_count": "5", "flood_gap_ms": "100"}),
    Case(
        "flood-cut-by-far-end",
        "peer-bye-mid-hold.xml",
        "answered",
        "far_end_release",
        {"abuse": "options_flood", "flood_count": "50", "flood_gap_ms": "1000"},
    ),
    Case("plain-vs-uas", UAS, "answered", "answered", {}, UAS_FAST),
    Case(
        "final-crossing-bye-unanswered",
        "peer-final-crossing-bye-unanswered.xml",
        "stranded",
        "bye_no_final",
        failures=["protocol", "dialog_request"],
        phase="answered",
    ),
    Case("glare", "peer-glare.xml", "answered", "answered", {"reinvites": "1"}),
    Case("info-before-provisional", "peer-info-before-provisional.xml", "failed", "unexpected_request", {"reinvites": "1"}, failures=["protocol"]),
    Case("2xx-retrans-in-flood", "peer-2xx-retrans-in-flood.xml", "answered", "answered", {"abuse": "options_flood", "flood_count": "1", "flood_gap_ms": "100"}),
    Case("stray-200-mid-hold", "peer-stray-200-mid-hold.xml", "answered", "answered"),
    Case("stray-200-during-bye", "peer-stray-200-during-bye.xml", "answered", "answered"),
    Case("options-after-bye-provisional", "peer-options-after-bye-provisional.xml", "answered", "answered", calls=4),
    Case("info-after-bye-provisional", "peer-info-after-bye-provisional.xml", "answered", "answered", calls=4),
    Case("2xx-after-bye-provisional", "peer-2xx-after-bye-provisional.xml", "answered", "answered", calls=4),
    Case("ack-after-bye-provisional", "peer-ack-after-bye-provisional.xml", "answered", "answered", {}, {}, ["protocol"], calls=4),
    Case("487-after-bye-provisional", "peer-487-after-bye-provisional.xml", "answered", "answered", {}, {}, ["protocol"], calls=4),
    Case("2xx-after-bye-final", "peer-2xx-after-bye-final.xml", "answered", "answered", calls=4),
    Case("2xx-after-bye-rejected", "peer-2xx-after-bye-rejected.xml", "answered", "bye_rejected", failures=["dialog_request"], calls=4),
    Case(
        "request-before-answer",
        "peer-request-before-answer.xml",
        "failed",
        "unexpected_request",
        failures=["protocol"],
        phase="provisional",
    ),
    Case("reinvite-crosses-bye", "peer-reinvite-crosses-bye.xml", "answered", "answered"),
    Case("reinvite-crosses-bye-provisional", "peer-reinvite-crosses-bye-provisional.xml", "answered", "answered", calls=4),
    Case("reinvite-after-bye-final", "peer-reinvite-after-bye-final.xml", "answered", "answered", calls=4),
    Case("setup-timeout-vs-uas", UAS, "timeout", "setup_timeout", {"setup_ms": "1000"}, {"ring_ms": "5000"}, phase="provisional"),
]
RACE = Case(
    "options-on-hold-deadline",
    "peer-uas-options-on-hold-deadline.xml",
    "answered",
    "answered",
    {"hold_ms": "2000", "setup_ms": "15000", "final_ms": "15000"},
    calls=300,
    rate=50,
)


@pytest.fixture(scope="module")
def pairings() -> dict[str, Pairing]:
    assert SIPP is not None, "sipp is not on PATH: the SIPp record checks are part of the gate"
    cases = [*CASES, RACE]
    with tempfile.TemporaryDirectory(prefix="hakit-call-") as tmp, ThreadPoolExecutor(len(cases)) as pool:
        work = Path(tmp)
        futures = {
            c.id: pool.submit(run_pair, c.peer, work, c.calls, c.rate, keys=c.keys, peer_keys=c.peer_keys, ruri_user=c.ruri_user, trace=c in CASES)
            for c in cases
        }
        return {k: f.result() for k, f in futures.items()}


@pytest.mark.parametrize("case", CASES, ids=[c.id for c in CASES])
def test_each_path_writes_its_record(case: Case, pairings: dict[str, Pairing]) -> None:
    p = pairings[case.id]
    assert p.uac_rc == 0, f"{case.id}: sipp {p.uac_exit}"
    assert p.peer_rc == 0, f"{case.id}: the peer {p.peer_exit}"
    assert len(p.records) == case.calls, f"{case.id}: {len(p.records)} records"
    for r in p.records:
        assert SchemaSet.load().errors("call-outcome.v1", r) == []
        assert (r["ending"], r["producer_verdict"], r["phase_reached"]) == (case.ending, case.verdict, case.phase)
        if case.failures is not None:
            assert [f["kind"] for f in jv.objs(r, "failures")] == case.failures
    sent_200s = sum(1 for code, cseq in sent_responses(p.messages) if code == "200" and cseq.endswith(" INVITE"))
    assert sent_200s <= case.max_200s * case.calls, f"{case.id}: the caller sent {sent_200s} 200s to an INVITE"


def test_options_on_the_hold_deadline_never_cost_a_call(pairings: dict[str, Pairing]) -> None:
    """Across 300 calls the peer's OPTIONS lands before, on and across the
    caller's BYE: every call is answered, every OPTIONS answered. The waits of
    both sides outlast a box that stalls for seconds."""
    p = pairings[RACE.id]
    assert (p.uac_rc, p.peer_rc) == (0, 0), f"sipp {p.uac_exit}, the peer {p.peer_exit}"
    assert len(p.records) == RACE.calls
    assert {str(r["ending"]) for r in p.records} == {"answered"}


def test_a_pairing_names_a_peer_killed_by_a_signal() -> None:
    """A SIPp crash (SIGSEGV under load) reads as a crash with its core, not a mismatch."""
    note = exit_note(-11, 4242)
    assert note.startswith("was killed by SIGSEGV") and "coredumpctl info 4242" in note
    assert exit_note(1, 4242) == "exited 1"


def test_a_failed_peer_names_the_call_it_aborted() -> None:
    """The abort is named whatever SIPp logs after it, a multi-line warning included."""
    log = "Call-Id: 7@127.0.0.1, receive timeout: aborting call\nDead call 6@127.0.0.1, received 'BYE sip:x SIP/2.0\n'\n"
    assert Pairing([], 0, 1, {}, peer_errors=log).peer_exit == "exited 1: Call-Id: 7@127.0.0.1, receive timeout: aborting call"
    assert Pairing([], 0, 0, {}, peer_errors=log).peer_exit == "exited 0"


@pytest.mark.parametrize(
    ("peer", "keys", "peer_keys", "ruri"),
    [
        (UAS, {"reinvites": "2", "hold_ms": "3000"}, UAS_FAST, "service"),
        ("peer-flood-target.xml", {"abuse": "options_flood", "flood_count": "4", "flood_gap_ms": "100"}, {}, "service"),
        ("peer-flood-target.xml", {"abuse": "reinvite_flood", "flood_count": "4", "flood_gap_ms": "100"}, {}, "service"),
    ],
    ids=["reinvites", "options-flood", "reinvite-flood"],
)
def test_every_request_of_the_caller_has_its_own_branch(
    peer: str | Path, keys: dict[str, str], peer_keys: dict[str, str], ruri: str, tmp_path: Path
) -> None:
    """RFC 3261 section 8.1.1.7: a new request, a re-INVITE or a flood request
    included, takes a new branch; only a copy of the same request (a re-sent
    BYE) and the ACK of a non-2xx or the CANCEL share the INVITE's."""
    p = run_pair(peer, tmp_path, keys=keys, peer_keys=peer_keys, ruri_user=ruri, trace=True)
    assert p.uac_rc == 0, f"sipp {p.uac_exit}"
    by_request: dict[tuple[str, str], set[str]] = {}
    for method, cseq, branch in sent_requests(p.messages):
        if method not in ("ACK", "CANCEL"):
            by_request.setdefault((method, cseq), set()).add(branch)
    assert len(by_request) >= 3
    assert all(len(b) == 1 for b in by_request.values()), by_request
    branches = [next(iter(b)) for b in by_request.values()]
    assert len(set(branches)) == len(branches), by_request
