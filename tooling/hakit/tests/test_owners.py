"""R4 in a crash window: every impacted call's INVITE named a struck pod as its
primary or backup in the proxy's cookie; a call owned elsewhere is a finding."""

from __future__ import annotations

from pathlib import Path

from kit import T0, record, rejected
from test_cdr import cdr
from rundir import SCHEMAS, kill, run_dir

from hakit import jsonval as jv
from hakit.jsonval import Json
from hakit.owners import Pair, pair_of
from hakit.pcap import Packet, write
from hakit.summary import render
from hakit.verdict import compute

AT = T0 + 100_000
RAW_LINK = 147  # a user link type: the frame is the SIP message itself


def invite(call_id: str, pri: str | None, bak: str | None) -> bytes:
    cookie = "" if pri is None else f"Record-Route: <sip:192.0.2.3:5060;v=3;w_pri={pri};w_bak={bak};e=0;kid=k1;sig=abc;lr>\r\n"
    return (
        f"INVITE sip:555@192.0.2.10 SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK1\r\n"
        f"Record-Route: <sip:192.0.2.2;lr>\r\n"
        f"{cookie}"
        f"Call-ID: {call_id}\r\n"
        f"CSeq: 1 INVITE\r\n\r\n"
    ).encode()


def judged(
    tmp_path: Path, owners: dict[str, tuple[str | None, str | None]], capture: bool = True, node_from_ms: int = AT - 5_000
) -> Json:
    """A kill of w-1 at AT with two refusals, `mine` (+200 ms) and `theirs`
    (+300 ms); the proxy's ring holds `owners`' INVITEs from AT - 5 s, a
    node's ring holds packets from `node_from_ms`."""
    recs = [record("ok", AT - 5_000), rejected("mine", AT + 200, 503, "503"), rejected("theirs", AT + 300, 503, "503")]
    for r in recs[1:]:
        r["retry_after_s"] = None
    d = run_dir(tmp_path, recs, calls=3, events=kill(1, AT), profile={"generator_stall_ms": 3_600_000, "owner_check": {"incidents": ["kill_worker"]}})
    t = d / "events" / "001-kill_worker" / "kill_worker"
    t.mkdir(parents=True)
    (t / "targets").write_text("w-1 uid-1 node-a\n")
    if capture:
        pcap = d / "pcap" / "windows" / "001-kill_worker"
        (pcap / "proxy").mkdir(parents=True)
        (pcap / "node").mkdir()
        t0 = (AT - 5_000) * 1_000_000
        packets = [Packet(t0 + n * 1_000, invite(cid, p, b)) for n, (cid, (p, b)) in enumerate(owners.items())]
        packets.append(Packet(t0 + 9_000, b"SIP/2.0 503 Service Unavailable\r\nCall-ID: theirs\r\n\r\n"))
        write(pcap / "proxy" / "sip.pcap0", RAW_LINK, packets)
        write(pcap / "node" / "sip.pcap0", RAW_LINK, [Packet(node_from_ms * 1_000_000, b"SIP/2.0 100 Trying\r\n\r\n")])
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    return v


def test_impacts_on_the_struck_workers_calls_alone_pass(tmp_path: Path) -> None:
    v = judged(tmp_path, {"mine": ("w-1", "w-2"), "theirs": ("w-0", "w-1")})
    (w,) = jv.objs(v, "windows")
    assert jv.obj(w, "owners") == {"struck": ["w-1"], "unread": False, "impacted": 2, "unknown": 0, "unrouted": 0, "foreign": []}
    assert v["status"] == "pass"


def test_an_impact_on_a_call_the_struck_worker_did_not_own_is_a_finding(tmp_path: Path) -> None:
    v = judged(tmp_path, {"mine": ("w-1", "w-2"), "theirs": ("w-0", "w-2")})
    (w,) = jv.objs(v, "windows")
    assert jv.objs(jv.obj(w, "owners"), "foreign") == [
        {"call_id": "theirs", "class": "setup_failed", "primary": "w-0", "backup": "w-2"}
    ]
    assert {"class": "owner", "reason": "foreign", "count": 1, "allowed": 0, "finding": True} in jv.objs(w, "impacts")
    assert v["status"] == "fail"
    assert "  - theirs `setup_failed` owned by w-0/w-2" in render(v)


def test_a_call_started_before_every_ring_held_it_is_unknown_and_a_finding(tmp_path: Path) -> None:
    """The node's ring rotated away its packets before +1 s: `theirs`
    (+300 ms) may have been routed there, its cookie lost."""
    v = judged(tmp_path, {"mine": ("w-1", "w-2"), "theirs": (None, None)}, node_from_ms=AT + 1_000)
    (w,) = jv.objs(v, "windows")
    assert (jv.obj(w, "owners")["unknown"], jv.obj(w, "owners")["unrouted"]) == (1, 0)
    assert {"class": "owner", "reason": "unknown", "count": 1, "allowed": 0, "finding": True} in jv.objs(w, "impacts")
    assert v["status"] == "fail"


def test_a_call_started_within_every_rings_reach_without_a_cookie_was_never_routed(tmp_path: Path) -> None:
    v = judged(tmp_path, {"mine": ("w-1", "w-2"), "theirs": (None, None)})
    (w,) = jv.objs(v, "windows")
    assert (jv.obj(w, "owners")["unrouted"], jv.obj(w, "owners")["unknown"]) == (1, 0)
    assert v["status"] == "pass"


def test_a_window_without_capture_is_unread_and_a_finding(tmp_path: Path) -> None:
    v = judged(tmp_path / "b", {}, capture=False)
    (w,) = jv.objs(v, "windows")
    assert jv.obj(w, "owners")["unread"] is True
    assert {"class": "owner", "reason": "unread", "count": 2, "allowed": 0, "finding": True} in jv.objs(w, "impacts")
    assert v["status"] == "fail"


def unpublished_row(tmp_path: Path, owners: dict[str, tuple[str, str]]) -> tuple[object, ...]:
    """The `missing` row of a kill of w-1 at AT, for two calls ended 5 s
    before it with no CDR, under a budget that excuses unpublished CDRs."""
    recs = [record("a", T0), record("mine", AT - 35_000), record("theirs", AT - 35_000)]
    budget: Json = {"schema": "budget.v1", "name": "lost", "description": "d", "cdr_mismatch": {"missing": {"unpublished": True}}}
    profile: Json = {"generator_stall_ms": 3_600_000, "cdr_join": True, "cdr_in_flight_s": 6, "owner_check": {"incidents": ["kill_worker"]}}
    cdrs = [cdr("a", T0, 100, 30_000)]
    d = run_dir(tmp_path, recs, calls=3, events=kill(1, AT, budget="lost"), budgets=[budget], profile=profile, cdrs=cdrs)
    t = d / "events" / "001-kill_worker" / "kill_worker"
    t.mkdir(parents=True)
    (t / "targets").write_text("w-1 uid-1 node-a\n")
    pcap = d / "pcap" / "windows" / "001-kill_worker" / "proxy"
    pcap.mkdir(parents=True)
    write(pcap / "sip.pcap0", RAW_LINK, [Packet(n, invite(cid, p, b)) for n, (cid, (p, b)) in enumerate(owners.items())])
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    (w,) = jv.objs(v, "windows")
    (row,) = [r for r in jv.objs(w, "impacts") if r["class"] == "cdr_mismatch"]
    return row["count"], row["allowed"], row["finding"]


def test_a_cdr_lost_unpublished_is_excused_only_for_a_call_whose_primary_was_struck(tmp_path: Path) -> None:
    """The struck worker held unpublished the CDRs of the calls it was primary
    for; a survivor that was primary owes its own. A call whose cookie the
    capture does not hold stays excused: the residual its budget states."""
    assert unpublished_row(tmp_path / "a", {"mine": ("w-1", "w-2"), "theirs": ("w-0", "w-1")}) == (2, 1.0, True)
    assert unpublished_row(tmp_path / "b", {"mine": ("w-1", "w-2")}) == (2, 2.0, False)


def test_a_duplicate_cdr_of_a_call_the_struck_worker_did_not_own_is_no_impact(tmp_path: Path) -> None:
    profile: Json = {"generator_stall_ms": 3_600_000, "cdr_join": True, "owner_check": {"incidents": ["kill_worker"]}}
    cdrs = [cdr("theirs", AT - 25_000, 100, 30_000, incarnation=f"w-0|theirs#{n}") for n in (1, 2)]
    d = run_dir(tmp_path, [record("theirs", AT - 25_000)], calls=1, events=kill(1, AT), profile=profile, cdrs=cdrs)
    t = d / "events" / "001-kill_worker" / "kill_worker"
    t.mkdir(parents=True)
    (t / "targets").write_text("w-1 uid-1 node-a\n")
    pcap = d / "pcap" / "windows" / "001-kill_worker" / "proxy"
    pcap.mkdir(parents=True)
    write(pcap / "sip.pcap0", RAW_LINK, [Packet(0, invite("theirs", "w-0", "w-2"))])
    v = compute(d, SCHEMAS)
    (w,) = jv.objs(v, "windows")
    assert [(r["class"], r["count"], r["finding"]) for r in jv.objs(w, "impacts") if r["class"] == "cdr_mismatch"] == [("cdr_mismatch", 1, False)]
    assert (jv.obj(w, "owners")["impacted"], v["status"]) == (0, "pass")


def test_the_pair_is_read_off_an_invite_alone() -> None:
    assert pair_of(invite("c1", "w-3", "w-4")) == ("c1", Pair("w-3", "w-4"))
    assert pair_of(b"SIP/2.0 200 OK\r\nCall-ID: c1\r\n\r\n") is None
    assert pair_of(b"INVITE sip:x SIP/2.0\r\nRecord-Route: <sip:a;lr>\r\nCall-ID: c1\r\n\r\n") is None
