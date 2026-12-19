"""Which worker pair owned each impacted call of a crash window (docs/guide/ha.md,
R4: a worker's loss touches only the calls it held).

The load-balancing proxy records its route on a call's INVITE with a signed
cookie whose `w_pri` and `w_bak` parameters name the call's primary and
backup worker, by pod name. The profile's `owner_check` names the incidents
that crash workers; in each window of one, every impact whose call the window
holds, or left pending at its close, is matched by Call-ID to the cookie of
an INVITE of the window's capture (`pcap/windows/<event>/`). A call whose
pair names no struck worker (the pods the incidents targeted) was not the
crash's to touch: an `owner` impact, a finding. So is a call with no cookie
that started before the capture's reach, the instant from which every
source holds its packets (`unknown`: the capture keeps no ring back to the
longest call's start), and every impacted call of a window with no capture
or no target (`unread`): nothing proved R4 for them. A call started inside
the reach with no cookie on any source never reached a worker (`unrouted`, a
refusal by the proxy): reported, R4 does not apply.

The same reading tells the CDR judgement whose primary a window struck
(`primary_struck`), so a CDR lost unpublished is excused only for a call the
lost worker held.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .classify import Impact
from .jsonval import Json
from .judge import PrimaryStruck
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


@dataclass(frozen=True)
class WindowOwners:
    """A crash window's struck pods, each captured call's pair and the
    capture's reach (`owners`); `pairs` None when the window kept no capture."""

    struck: set[str]
    pairs: dict[str, Pair] | None
    reach_ms: float = 0.0

    @property
    def read(self) -> bool:
        return self.pairs is not None and bool(self.struck)


def invite_of(message: bytes) -> tuple[str, Pair | None] | None:
    """The Call-ID of an INVITE request and its cookie's pair (None when its
    recorded routes carry no cookie); None for any other message."""
    if not message.startswith(b"INVITE "):
        return None
    head = message.split(b"\r\n\r\n", 1)[0]
    cid = _CALL_ID.search(head)
    if cid is None:
        return None
    call_id = cid.group(1).decode(errors="replace")
    for rr in _RECORD_ROUTE.finditer(head):
        pri, bak = _param(rr.group(1), b"w_pri"), _param(rr.group(1), b"w_bak")
        if pri is not None or bak is not None:
            return call_id, Pair(pri or "", bak or "")
    return call_id, None


def pair_of(message: bytes) -> tuple[str, Pair] | None:
    """The Call-ID and the cookie's pair of an INVITE request; None for any
    other message or an INVITE whose recorded routes carry no cookie."""
    found = invite_of(message)
    if found is None or found[1] is None:
        return None
    return found[0], found[1]


def owners(capture_dir: Path) -> tuple[dict[str, Pair], float] | None:
    """Each Call-ID's pair, the first cookie its INVITEs carry in the window's
    capture, and the capture's reach: the instant from which every source
    (`<capture_dir>/<source>/`) holds its packets, the latest of their first
    packets, in ms; None when the window kept no capture."""
    files = sorted(capture_dir.rglob("sip*.pcap*")) if capture_dir.is_dir() else []
    if not files:
        return None
    pairs: dict[str, Pair] = {}
    first_ns: dict[str, int] = {}
    for f in files:
        try:
            pf = read(f)
        except PcapError:
            continue
        source = f.relative_to(capture_dir).parts[0]
        for p in sorted(pf.packets, key=lambda p: p.ts_ns):
            first_ns[source] = min(first_ns.get(source, p.ts_ns), p.ts_ns)
            found = pair_of(payload(pf.linktype, p.data))
            if found is not None:
                pairs.setdefault(found[0], found[1])
    return pairs, max(first_ns.values(), default=0) / 1e6


def struck_pods(run_dir: Path, w: Window, incidents: set[str]) -> set[str]:
    """The pods the window's crash incidents targeted (`name uid node` lines)."""
    out: set[str] = set()
    for inc in w.incidents:
        p = run_dir / "events" / w.event / inc / "targets"
        if inc in incidents and p.is_file():
            out |= {line.split()[0] for line in p.read_text().splitlines() if line.strip()}
    return out


def read_owners(run_dir: Path, windows: list[Window], incidents: set[str]) -> dict[str, WindowOwners]:
    """The owners of every window of the check's incidents, by event."""
    out: dict[str, WindowOwners] = {}
    for w in windows:
        if not set(w.incidents) & incidents:
            continue
        captured = owners(run_dir / "pcap" / "windows" / w.event)
        struck = struck_pods(run_dir, w, incidents)
        out[w.event] = WindowOwners(struck, None) if captured is None else WindowOwners(struck, *captured)
    return out


def primary_struck(by_window: dict[str, WindowOwners]) -> PrimaryStruck:
    """`PrimaryStruck` over the windows' owners: whether the window
    struck the call's primary; None where no cookie of the call was read."""

    def check(w: Window, call_id: str) -> bool | None:
        o = by_window.get(w.event)
        if o is None or not o.read or o.pairs is None or call_id not in o.pairs:
            return None
        return o.pairs[call_id].primary in o.struck

    return check


def _in(w: Window, windows: list[Window], i: Impact) -> bool:
    """The window holds the impact's instant, or the call was pending at its
    close and no later window holds the impact."""
    if w.holds(i.at_ms):
        return True
    return i.started_at_ms <= w.closed_at_ms < i.at_ms and not any(o.holds(i.at_ms) for o in windows)


def owner_check(w: Window, windows: list[Window], impacts: Iterable[Impact], o: WindowOwners | None) -> tuple[Json, list[Json]] | None:
    """The window's `owners` reading and its `owner` impact rows (by reason:
    `foreign`, `unknown`, `unread`); None for a window with no crash incident
    of the check."""
    if o is None:
        return None
    mine = sorted({i.call_id: i for i in impacts if _in(w, windows, i)}.values(), key=lambda i: i.at_ms)
    reading: Json = {"struck": sorted(o.struck), "unread": not o.read, "impacted": len(mine)}
    if not o.read or o.pairs is None:
        reading |= {"unknown": len(mine), "unrouted": 0, "foreign": []}
        return reading, [_row("unread", len(mine))] if mine else []
    pairs = o.pairs
    foreign = [i for i in mine if i.call_id in pairs and not pairs[i.call_id].names(o.struck)]
    unrouted = sum(1 for i in mine if i.call_id not in pairs and i.started_at_ms >= o.reach_ms)
    unknown = sum(1 for i in mine if i.call_id not in pairs and i.started_at_ms < o.reach_ms)
    reading |= {
        "unknown": unknown,
        "unrouted": unrouted,
        "foreign": [
            {"call_id": i.call_id, "class": i.cls, "primary": pairs[i.call_id].primary, "backup": pairs[i.call_id].backup}
            for i in foreign[:MAX_LISTED]
        ],
    }
    rows = [_row(reason, n) for reason, n in (("foreign", len(foreign)), ("unknown", unknown)) if n]
    return reading, rows


def _row(reason: str, count: int) -> Json:
    return {"class": "owner", "reason": reason, "count": count, "allowed": 0, "finding": True}
