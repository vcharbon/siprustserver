"""Which worker pair owned each impacted call of a crash window (docs/guide/ha.md,
R4: a worker's loss touches only the calls it held).

The load-balancing proxy records its route on a call's INVITE with a signed
cookie whose `w_pri` and `w_bak` parameters name the call's primary and
backup worker. The profile's `owner_check` names the incidents that crash
workers; in each window of one, every impact whose call the window holds, or
left pending at its close, is matched by Call-ID to the cookie of an INVITE
of the window's capture (`pcap/windows/<event>/`). A call whose pair names no
struck worker (the pods the incidents targeted) was not the crash's to touch:
an `owner` impact, a finding. A call whose INVITE carries no cookie in the
capture (its INVITE sent before the window's capture began) is counted
`unknown`, reported only. A window with impacted calls but no capture or no
target is `unread`, an `owner` finding too: nothing proved R4 there.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .classify import Impact
from .jsonval import Json
from .pcap import PcapError, payload, read
from .windows import Window

MAX_LISTED = 20
_CALL_ID = re.compile(rb"(?mi)^(?:call-id|i)[ \t]*:[ \t]*(\S+)[ \t]*\r?$")
_RECORD_ROUTE = re.compile(rb"(?mi)^(?:record-route)[ \t]*:(.*)$")


def _param(line: bytes, name: bytes) -> str | None:
    m = re.search(rb"[;?]" + name + rb"=([^;>,\s]+)", line)
    return None if m is None else m.group(1).decode(errors="replace")


@dataclass(frozen=True)
class Pair:
    primary: str
    backup: str

    def names(self, pods: set[str]) -> bool:
        return self.primary in pods or self.backup in pods


def pair_of(message: bytes) -> tuple[str, Pair] | None:
    """The Call-ID and the cookie's pair of an INVITE request; None for any
    other message or an INVITE whose recorded routes carry no cookie."""
    if not message.startswith(b"INVITE "):
        return None
    head = message.split(b"\r\n\r\n", 1)[0]
    cid = _CALL_ID.search(head)
    if cid is None:
        return None
    for rr in _RECORD_ROUTE.finditer(head):
        pri, bak = _param(rr.group(1), b"w_pri"), _param(rr.group(1), b"w_bak")
        if pri is not None or bak is not None:
            return cid.group(1).decode(errors="replace"), Pair(pri or "", bak or "")
    return None


def owners(capture_dir: Path) -> dict[str, Pair] | None:
    """Each Call-ID's pair, the first cookie its INVITEs carry in the window's
    capture; None when the window kept no capture."""
    files = sorted(capture_dir.rglob("sip*.pcap*")) if capture_dir.is_dir() else []
    if not files:
        return None
    out: dict[str, Pair] = {}
    for f in files:
        try:
            pf = read(f)
        except PcapError:
            continue
        for p in sorted(pf.packets, key=lambda p: p.ts_ns):
            found = pair_of(payload(pf.linktype, p.data))
            if found is not None:
                out.setdefault(found[0], found[1])
    return out


def struck_pods(run_dir: Path, w: Window, incidents: set[str]) -> set[str]:
    """The pods the window's crash incidents targeted (`name uid node` lines)."""
    out: set[str] = set()
    for inc in w.incidents:
        p = run_dir / "events" / w.event / inc / "targets"
        if inc in incidents and p.is_file():
            out |= {line.split()[0] for line in p.read_text().splitlines() if line.strip()}
    return out


def _in(w: Window, windows: list[Window], i: Impact) -> bool:
    """The window holds the impact's instant, or the call was pending at its
    close and no later window holds the impact."""
    if w.holds(i.at_ms):
        return True
    return i.started_at_ms <= w.closed_at_ms < i.at_ms and not any(o.holds(i.at_ms) for o in windows)


def owner_check(
    run_dir: Path, w: Window, windows: list[Window], impacts: Iterable[Impact], incidents: set[str]
) -> tuple[Json, Json | None] | None:
    """The window's `owners` reading and its `owner` impact row (None when
    every owned impact was the struck worker's); None for a window with no
    crash incident of the check."""
    if not set(w.incidents) & incidents:
        return None
    struck = struck_pods(run_dir, w, incidents)
    pairs = owners(run_dir / "pcap" / "windows" / w.event)
    mine = sorted({i.call_id: i for i in impacts if _in(w, windows, i)}.values(), key=lambda i: i.at_ms)
    if pairs is None or not struck:
        reading: Json = {"struck": sorted(struck), "unread": True, "impacted": len(mine), "unknown": len(mine), "foreign": []}
        if not mine:
            return reading, None
        return reading, {"class": "owner", "reason": "unread", "count": len(mine), "allowed": 0, "finding": True}
    foreign = [i for i in mine if i.call_id in pairs and not pairs[i.call_id].names(struck)]
    reading: Json = {
        "struck": sorted(struck),
        "unread": False,
        "impacted": len(mine),
        "unknown": sum(1 for i in mine if i.call_id not in pairs),
        "foreign": [
            {"call_id": i.call_id, "class": i.cls, "primary": pairs[i.call_id].primary, "backup": pairs[i.call_id].backup}
            for i in foreign[:MAX_LISTED]
        ],
    }
    if not foreign:
        return reading, None
    return reading, {"class": "owner", "count": len(foreign), "allowed": 0, "finding": True}
