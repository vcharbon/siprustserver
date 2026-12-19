"""The node loop (`lib/node-loop.sh`) run on this host: a `docker` stand-in
runs what `docker exec [-d] <node>` would run on the node here, so the
node-side shell itself is under test. A loop that ended by its own
`timeout` leaves its pid file behind; a stop run later never signals the
process that took its pid since."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from pathlib import Path

from hakit.paths import FAULT_LIB

DOCKER = """#!/bin/sh
[ "$1" = exec ] || exit 97
shift
if [ "$1" = -d ]; then
  shift 2
  "$@" >/dev/null 2>&1 &
  exit 0
fi
shift
exec "$@"
"""


def lib(tmp: Path, script: str) -> subprocess.CompletedProcess[str]:
    """Run `script` in bash with incident.sh and node-loop.sh sourced, the
    loop pid files under `tmp`."""
    bindir = tmp / "bin"
    bindir.mkdir(exist_ok=True)
    docker = bindir / "docker"
    docker.write_text(DOCKER)
    docker.chmod(0o755)
    env = {
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "HAKIT_LIB": str(FAULT_LIB),
        "HAKIT_EVENT_DIR": str(tmp),
        "HAKIT_RUN": "r-1",
        "HAKIT_EVENT": "001-pod_freeze",
        "HAKIT_INCIDENT": "pod_freeze",
        "HAKIT_TARGET_NAMESPACE": "ns",
        "HAKIT_KUBE_CONTEXT": "kind-lab",
    }
    prelude = (
        'source "$HAKIT_LIB/incident.sh"; source "$HAKIT_LIB/node-loop.sh"; '
        f'hk_loop_pidfile() {{ echo "{tmp}/loop-$1.pid"; }}; '
    )
    return subprocess.run(["bash", "-c", prelude + script], env=env, capture_output=True, text=True, timeout=30)


def gone(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except FileNotFoundError:
        return True
    return stat.rsplit(") ", 1)[1].startswith(("Z", "X"))


def wait_gone(pid: int) -> None:
    deadline = time.monotonic() + 10
    while not gone(pid):
        assert time.monotonic() < deadline, f"process {pid} did not end"
        time.sleep(0.05)


def test_a_stop_spares_the_process_that_took_an_ended_loop_s_pid(tmp_path: Path) -> None:
    started = lib(tmp_path, "hk_loop_start n1 freeze 30 'sleep 30'")
    assert started.returncode == 0, started.stderr
    pidfile = tmp_path / "loop-freeze.pid"
    loop_pid, *rest = pidfile.read_text().split(" ", 1)
    os.kill(int(loop_pid), signal.SIGTERM)
    wait_gone(int(loop_pid))
    other = subprocess.Popen(["sleep", "60"])
    try:
        pidfile.write_text(" ".join([str(other.pid), *rest]) if rest else f"{other.pid}\n")
        running = lib(tmp_path, "hk_loops_running")
        assert (running.returncode, running.stdout) == (0, "0\n"), running.stderr
        stopped = lib(tmp_path, "hk_loops_stop 1")
        assert stopped.returncode == 0, stopped.stderr
        assert other.poll() is None, "the process now holding the pid is not signalled"
        assert not pidfile.exists()
    finally:
        other.kill()
        other.wait()


def test_a_stop_ends_a_running_loop_and_removes_its_pid_file(tmp_path: Path) -> None:
    started = lib(tmp_path, "hk_loop_start n1 freeze 30 'sleep 30'")
    assert started.returncode == 0, started.stderr
    pidfile = tmp_path / "loop-freeze.pid"
    loop_pid = int(pidfile.read_text().split()[0])
    running = lib(tmp_path, "hk_loops_running")
    assert running.stdout == "1\n", running.stderr
    stopped = lib(tmp_path, "hk_loops_stop 5")
    assert stopped.returncode == 0, stopped.stderr
    wait_gone(loop_pid)
    assert not pidfile.exists()
