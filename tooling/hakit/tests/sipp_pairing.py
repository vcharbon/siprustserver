"""Runs a base scenario against a SIPp peer on loopback and collects what it left.

A SIPp process killed by a signal (SIPp itself has crashed under load, the
peer with SIGSEGV) is reported as such, with the pid to look its core up by,
never as a scenario mismatch.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from burst_peer import BurstPeer
from port_pairs import reserved_port_pair

from hakit.jsonval import Json, as_obj
from hakit.paths import BASE_CONTENT, REPO_ROOT
from hakit.scenario_lint import key_defaults
from hakit.sipp_driver import UAC_BEHAVIOURS

# SIPp answers a copy of an INVITE itself until the callee sends a second
# message, then aborts the call on it. A callee that sends two before its next
# recv ends on an `_unexp.main` handler: it absorbs an INVITE with the Via of the
# last one it took (RFC 3261 §17.2.3) and resumes. Any other unexpected message, a
# new INVITE on the Call-ID included, aborts the call. peer-trying-then-late-answer.xml
# needs none: its 4 s pause before the second message outlasts the copies.
PEERS = Path(__file__).parent / "sipp_peers"
SCENARIOS = BASE_CONTENT / "scenarios"
UAC = SCENARIOS / "uac-basic-hold.xml"
UAS = SCENARIOS / "uas-basic.xml"
SIPP = shutil.which("sipp")
# The build context of the SIPp image the deployment runs (its source patches included).
SIPP_CONTEXT = REPO_ROOT / "deploy" / "k8s" / "sipp"
# The keys every UAC pairing passes: a 3 s setup deadline and final wait, a 1.5 s hold.
UAC_KEYS = {"run": "loopback", "stream": "basic", "shape": "basic", "hold_ms": "1500", "setup_ms": "3000", "final_ms": "3000"}

# The error log of a pairing's peer, beside the UAC's own `*_errors.log`.
PEER_ERRORS = "peer-errors.log"
# SIPp's words for a call it ends as failed.
ABORTED = re.compile("abort(ing|ed) call", re.IGNORECASE)

# Holds what a side that a loaded box stalls for seconds has yet to read, which
# SIPp's own 64 KiB buffer drops; the host caps it at its `net.core.rmem_max`.
SOCKET_BUFFER = ("-buff_size", str(4 * 1024 * 1024))


def sipp_image() -> str:
    """The tag of the SIPp image built from this checkout's build context, named
    by the hash of its Dockerfile and patches so a changed patch names a new
    tag. Fails, naming the build command, when the image is absent."""
    digest = hashlib.sha256()
    for f in [SIPP_CONTEXT / "Dockerfile", *sorted(SIPP_CONTEXT.glob("*.patch"))]:
        digest.update(f.read_bytes())
    tag = f"sipp:hakit-test-{digest.hexdigest()[:12]}"
    inspect = subprocess.run(["docker", "image", "inspect", tag], capture_output=True, check=False)
    assert inspect.returncode == 0, f"the SIPp image {tag} is absent: docker build -t {tag} {SIPP_CONTEXT}"
    return tag


def _sipp_argv(image: str | None, cwd: Path, *dirs: Path) -> list[str]:
    """SIPp on the host, or in `image` on the host network with `cwd` and `dirs` mounted."""
    if image is None:
        assert SIPP is not None, "sipp is not on PATH"
        return [SIPP]
    mounts = [a for m in sorted({str(cwd), *map(str, dirs)}) for a in ("-v", f"{m}:{m}")]
    user = f"{os.getuid()}:{os.getgid()}"
    return ["docker", "run", "--rm", "--init", "--network", "host", "--user", user, *mounts, "-w", str(cwd), image, "sipp"]


def exit_note(rc: int | None, pid: int) -> str:
    """How a SIPp process ended, in words a failed assertion can carry."""
    if rc is None:
        return f"did not exit in time (pid {pid}, killed)"
    if rc < 0:
        name = signal.Signals(-rc).name
        return f"was killed by {name} (pid {pid}; core: `coredumpctl info {pid}`, journal: `journalctl _PID={pid}`)"
    if rc == 254:
        return "could not bind its port (exit 254)"
    return f"exited {rc}"


@dataclass(frozen=True)
class Pairing:
    records: list[Json]
    uac_rc: int
    peer_rc: int | None
    stats: dict[str, str]
    uac_pid: int = 0
    peer_pid: int = 0
    messages: str = ""
    errors: str = ""
    peer_errors: str = ""

    def counter(self, column: str) -> int:
        return int(self.stats.get(column, "0") or 0)

    @property
    def uac_exit(self) -> str:
        return exit_note(self.uac_rc, self.uac_pid)

    @property
    def peer_exit(self) -> str:
        """How the peer ended, with the last call it logged as aborted when it failed."""
        note = exit_note(self.peer_rc, self.peer_pid)
        aborted = [line for line in self.peer_errors.splitlines() if ABORTED.search(line)]
        return f"{note}: {aborted[-1]}" if self.peer_rc and aborted else note


def _last_stats(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    rows = list(csv.reader(path.read_text().splitlines(), delimiter=";"))
    return dict(zip(rows[0], rows[-1])) if len(rows) > 1 else {}


def key_args(scenario: Path, keys: Mapping[str, str]) -> list[str]:
    """The scenario's declared defaults, then `keys` over them."""
    merged = {**key_defaults(scenario), **keys}
    return [a for k, v in sorted(merged.items()) for a in ("-key", k, v)]


def _wait(proc: subprocess.Popen[bytes], timeout_s: float) -> int | None:
    try:
        return proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        return None


def _read(p: Path) -> str:
    return p.read_text(errors="replace") if p.is_file() else ""


def run_pair(
    peer: str | Path,
    work: Path,
    calls: int = 1,
    rate: int = 10,
    *,
    scenario: Path = UAC,
    keys: Mapping[str, str] | None = None,
    peer_keys: Mapping[str, str] | None = None,
    ruri_user: str = "service",
    trace: bool = False,
    image: str | None = None,
) -> Pairing:
    """`calls` calls of a UAC scenario at `rate` per second against a peer
    callee (a file of `sipp_peers`, or a scenario path); `trace` keeps the
    UAC's message log; `image` runs both in that SIPp image, else the host's."""
    peer_path = peer if isinstance(peer, Path) else PEERS / peer
    d = Path(tempfile.mkdtemp(prefix=f"{scenario.stem}-{peer_path.stem}-{calls}-", dir=work))
    sipp = _sipp_argv(image, d, peer_path.parent, scenario.parent)
    (d / "inject.csv").write_text(f"SEQUENTIAL\n{ruri_user};X-Test: loopback;;;\n")
    common = ["-i", "127.0.0.1", "-m", str(calls), "-nostdin", "-max_invite_retrans", "3", "-max_non_invite_retrans", "3", *SOCKET_BUFFER]
    with reserved_port_pair() as caller:
        callee = caller + 1
        proc = subprocess.Popen(
            [*sipp, "-sf", str(peer_path), "-p", str(callee), *common, *key_args(peer_path, peer_keys or {})]
            + ["-recv_timeout", "15000", "-trace_err", "-error_file", PEER_ERRORS],
            cwd=d,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        uac = _start_uac(sipp, d, scenario, caller, callee, common, rate, keys, trace)
        uac_rc = _wait(uac, 180)
        peer_rc = _wait(proc, 30)
    return _pairing(d, uac, uac_rc, peer_rc, proc.pid)


def run_burst_pair(work: Path, calls: int = 1, rate: int = 10) -> Pairing:
    """`calls` calls of the base UAC scenario at `rate` per second against the
    burst peer (burst_peer.py), which sends an OPTIONS in the early dialog and
    its 200 OK back to back; `peer_rc` is the number of calls the peer did not
    complete."""
    assert SIPP is not None, "sipp is not on PATH"
    d = Path(tempfile.mkdtemp(prefix=f"{UAC.stem}-burst-{calls}-", dir=work))
    (d / "inject.csv").write_text("SEQUENTIAL\nservice;X-Test: loopback;;;\n")
    with reserved_port_pair() as caller, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        callee = caller + 1
        sock.bind(("127.0.0.1", callee))
        common = ["-i", "127.0.0.1", "-m", str(calls), "-nostdin", "-max_invite_retrans", "3", "-max_non_invite_retrans", "3"]
        uac = _start_uac([SIPP], d, UAC, caller, callee, common, rate, None, False)
        peer_rc = BurstPeer(sock, calls).serve(120)
        uac_rc = _wait(uac, 180)
    return _pairing(d, uac, uac_rc, peer_rc, 0)


def _start_uac(
    sipp: list[str],
    d: Path,
    scenario: Path,
    caller: int,
    callee: int,
    common: list[str],
    rate: int,
    keys: Mapping[str, str] | None,
    trace: bool,
) -> subprocess.Popen[bytes]:
    """The UAC of a pairing, run with the command-line options of a stream (sipp_driver)."""
    traces = ["-trace_msg", "-message_file", "messages.log"] if trace else []
    return subprocess.Popen(
        [*sipp, f"127.0.0.1:{callee}", "-sf", str(scenario), "-p", str(caller), *common, "-r", str(rate)]
        + ["-inf", "inject.csv", *key_args(scenario, {**UAC_KEYS, **(keys or {})}), "-recv_timeout", "60000"]
        + ["-cid_str", "%u-%p-loopback@%s", "-trace_logs", "-log_file", "records.jsonl"]
        + ["-trace_err", "-trace_stat", "-stf", "stat.csv", "-fd", "1", *UAC_BEHAVIOURS, *traces],
        cwd=d,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _pairing(d: Path, uac: subprocess.Popen[bytes], uac_rc: int | None, peer_rc: int | None, peer_pid: int) -> Pairing:
    records = [as_obj(json.loads(line)) for line in _read(d / "records.jsonl").splitlines() if line.strip()]
    return Pairing(
        records,
        uac_rc if uac_rc is not None else -9,
        peer_rc,
        _last_stats(d / "stat.csv"),
        uac.pid,
        peer_pid,
        _read(d / "messages.log"),
        "".join(_read(f) for f in sorted(d.glob("*_errors.log"))),
        _read(d / PEER_ERRORS),
    )


@dataclass(frozen=True)
class UasRun:
    sut_rc: int | None
    peer_rc: int
    stats: dict[str, str]
    sut_pid: int = 0
    peer_pid: int = 0
    messages: str = ""

    def counter(self, column: str) -> int:
        return int(self.stats.get(column, "0") or 0)

    @property
    def sut_exit(self) -> str:
        return exit_note(self.sut_rc, self.sut_pid)

    @property
    def peer_exit(self) -> str:
        return exit_note(self.peer_rc, self.peer_pid)


def run_uas_pair(
    peer: str,
    work: Path,
    calls: int = 1,
    rate: int = 10,
    *,
    keys: Mapping[str, str] | None = None,
    service: str = "service",
    scenario: Path = UAS,
    trace: bool = False,
) -> UasRun:
    """`calls` calls of a peer caller, R-URI user `service`, against a UAS
    scenario; `trace` keeps the UAS's message log."""
    assert SIPP is not None, "sipp is not on PATH"
    d = Path(tempfile.mkdtemp(prefix=f"{scenario.stem}-{peer.removesuffix('.xml')}-{service}-{calls}-", dir=work))
    common = ["-i", "127.0.0.1", "-m", str(calls), "-nostdin", "-max_invite_retrans", "3", "-max_non_invite_retrans", "3"]
    traces = ["-trace_msg", "-message_file", "messages.log"] if trace else []
    with reserved_port_pair() as caller:
        callee = caller + 1
        proc = subprocess.Popen(
            [SIPP, "-sf", str(scenario), "-p", str(callee), *common, *key_args(scenario, keys or {}), "-recv_timeout", "60000"]
            + ["-trace_err", "-trace_stat", "-stf", "stat.csv", "-fd", "1", *traces],
            cwd=d,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        peer_proc = subprocess.Popen(
            [SIPP, f"127.0.0.1:{callee}", "-sf", str(PEERS / peer), "-p", str(caller), "-s", service, *common, "-r", str(rate)]
            + ["-recv_timeout", "30000", "-trace_err"],
            cwd=d,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        peer_rc = _wait(peer_proc, 180)
        sut_rc = _wait(proc, 60)
    return UasRun(
        sut_rc,
        peer_rc if peer_rc is not None else -9,
        _last_stats(d / "stat.csv"),
        proc.pid,
        peer_proc.pid,
        _read(d / "messages.log"),
    )


def sent_responses(messages: str) -> list[tuple[str, str]]:
    """(status code, CSeq) of every response a SIPp message log shows sent."""
    out: list[tuple[str, str]] = []
    for block in messages.split("UDP message sent")[1:]:
        lines = [ln.strip() for ln in block.split("\n")[2:] if ln.strip()]
        if not lines or not lines[0].startswith("SIP/2.0 "):
            continue
        cseq = next((ln for ln in lines if ln.lower().startswith("cseq:")), "")
        out.append((lines[0].split(" ", 2)[1], cseq.split(":", 1)[1].strip() if cseq else ""))
    return out


def sent_requests(messages: str) -> list[tuple[str, str, str]]:
    """(method, CSeq, top Via branch) of every request a SIPp message log shows sent."""
    out: list[tuple[str, str, str]] = []
    for block in messages.split("UDP message sent")[1:]:
        lines = [ln.strip() for ln in block.split("\n")[2:] if ln.strip()]
        if not lines or lines[0].startswith("SIP/2.0"):
            continue
        method = lines[0].split(" ", 1)[0]
        via = next((ln for ln in lines if ln.lower().startswith("via:")), "")
        cseq = next((ln for ln in lines if ln.lower().startswith("cseq:")), "")
        branch = via.split("branch=", 1)[1].split(";", 1)[0] if "branch=" in via else ""
        out.append((method, cseq.split(":", 1)[1].strip() if cseq else "", branch))
    return out
