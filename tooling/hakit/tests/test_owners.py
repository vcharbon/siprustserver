"""R4 in a crash window: every impacted call's INVITE named a struck pod as its
primary or backup in the proxy's cookie; a call owned elsewhere is a finding."""

from __future__ import annotations

from pathlib import Path

from kit import T0, record, rejected
from rundir import SCHEMAS, kill, run_dir

from hakit import jsonval as jv
from hakit.jsonval import Json
from hakit.owners import Pair, pair_of
from hakit.pcap import Packet, write
from hakit.summary import render
from hakit.verdict import compute

AT = T0 + 100_000
RAW_LINK = 147  # a user link type: the frame is the SIP message itself


def invite(call_id: str, pri: str, bak: str) -> bytes:
    return (
        f"INVITE sip:555@192.0.2.10 SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK1\r\n"
        f"Record-Route: <sip:192.0.2.2;lr>\r\n"
        f"Record-Route: <sip:192.0.2.3:5060;v=3;w_pri={pri};w_bak={bak};e=0;kid=k1;sig=abc;lr>\r\n"
        f"Call-ID: {call_id}\r\n"
        f"CSeq: 1 INVITE\r\n\r\n"
    ).encode()


def judged(tmp_path: Path, owners: dict[str, tuple[str, str]], capture: bool = True) -> Json:
    recs = [record("ok", AT - 5_000), rejected("mine", AT + 200, 503, "503"), rejected("theirs", AT + 300, 503, "503")]
    for r in recs[1:]:
        r["retry_after_s"] = None
    d = run_dir(tmp_path, recs, calls=3, events=kill(1, AT), profile={"generator_stall_ms": 3_600_000, "owner_check": {"incidents": ["kill_worker"]}})
    t = d / "events" / "001-kill_worker" / "kill_worker"
    t.mkdir(parents=True)
    (t / "targets").write_text("w-1 uid-1 node-a\n")
    if capture:
        pcap = d / "pcap" / "windows" / "001-kill_worker" / "proxy"
        pcap.mkdir(parents=True)
        packets = [Packet(n * 1_000, invite(cid, p, b)) for n, (cid, (p, b)) in enumerate(owners.items())]
        packets.append(Packet(9_000, b"SIP/2.0 503 Service Unavailable\r\nCall-ID: theirs\r\n\r\n"))
        write(pcap / "sip.pcap0", RAW_LINK, packets)
    v = compute(d, SCHEMAS)
    assert SCHEMAS.errors("verdict.v1", v) == []
    return v


def test_impacts_on_the_struck_workers_calls_alone_pass(tmp_path: Path) -> None:
    v = judged(tmp_path, {"mine": ("w-1", "w-2"), "theirs": ("w-0", "w-1")})
    (w,) = jv.objs(v, "windows")
    assert jv.obj(w, "owners") == {"struck": ["w-1"], "unread": False, "impacted": 2, "unknown": 0, "foreign": []}
    assert v["status"] == "pass"


def test_an_impact_on_a_call_the_struck_worker_did_not_own_is_a_finding(tmp_path: Path) -> None:
    v = judged(tmp_path, {"mine": ("w-1", "w-2"), "theirs": ("w-0", "w-2")})
    (w,) = jv.objs(v, "windows")
    assert jv.objs(jv.obj(w, "owners"), "foreign") == [
        {"call_id": "theirs", "class": "setup_failed", "primary": "w-0", "backup": "w-2"}
    ]
    assert {"class": "owner", "count": 1, "allowed": 0, "finding": True} in jv.objs(w, "impacts")
    assert v["status"] == "fail"
    assert "  - theirs `setup_failed` owned by w-0/w-2" in render(v)


def test_a_call_without_a_cookie_is_unknown_and_a_window_without_capture_unread_and_a_finding(tmp_path: Path) -> None:
    v = judged(tmp_path / "a", {"mine": ("w-1", "w-2")})
    (w,) = jv.objs(v, "windows")
    assert (jv.obj(w, "owners")["unknown"], v["status"]) == (1, "pass")
    v = judged(tmp_path / "b", {}, capture=False)
    (w,) = jv.objs(v, "windows")
    assert jv.obj(w, "owners")["unread"] is True
    assert {"class": "owner", "reason": "unread", "count": 2, "allowed": 0, "finding": True} in jv.objs(w, "impacts")
    assert v["status"] == "fail"


def test_the_pair_is_read_off_an_invite_alone() -> None:
    assert pair_of(invite("c1", "w-3", "w-4")) == ("c1", Pair("w-3", "w-4"))
    assert pair_of(b"SIP/2.0 200 OK\r\nCall-ID: c1\r\n\r\n") is None
    assert pair_of(b"INVITE sip:x SIP/2.0\r\nRecord-Route: <sip:a;lr>\r\nCall-ID: c1\r\n\r\n") is None
