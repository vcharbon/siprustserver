"""The CPU sets of `lib/cpu-sets.sh`, run on this host: whole cores from the
top, disjoint between targets, one CPU always left outside; and the hog's node
shell, which confines a cgroup (a directory standing in for it) and puts its
prior cpuset back when stopped or when its loops end on their own."""

from __future__ import annotations

import signal
import subprocess
import time
from pathlib import Path

from hakit.paths import FAULT_LIB

LAYOUT = "".join(f"{c} {c % 4},{c % 4 + 4}\n" for c in range(8))


def bash(script: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", f'source "{FAULT_LIB}/cpu-sets.sh"; {script}'], input=stdin, capture_output=True, text=True, timeout=30
    )


def test_two_targets_take_disjoint_whole_cores_from_the_top() -> None:
    first = bash('cs_pick 3 ""', LAYOUT)
    second = bash('cs_pick 2 "2 3 6 7"', LAYOUT)
    assert (first.stdout, second.stdout) == ("2-3,6-7\n", "1,5\n")


def test_a_set_that_leaves_no_cpu_outside_is_refused() -> None:
    res = bash('cs_pick 2 "2 3 6 7 1 5"', LAYOUT)
    assert res.returncode == 1 and "leave none of the node outside" in res.stderr


def hog(cg: Path, max_s: int) -> subprocess.Popen[str]:
    (cg / "cpuset.cpus").write_text("1-2\n")
    return subprocess.Popen(
        ["bash", "-c", f'source "{FAULT_LIB}/cpu-sets.sh"; exec sh -c "$CS_HOG" _ "{cg}" 0 1 19 {max_s}'], text=True
    )


def wait_confined(cg: Path) -> None:
    deadline = time.monotonic() + 10
    while (cg / "cpuset.cpus").read_text() != "0\n":
        assert time.monotonic() < deadline, "the hog never set the cpuset"
        time.sleep(0.05)


def test_the_hog_puts_the_prior_cpuset_back_when_stopped(tmp_path: Path) -> None:
    p = hog(tmp_path, 30)
    wait_confined(tmp_path)
    p.send_signal(signal.SIGTERM)
    assert p.wait(timeout=10) == 0
    assert (tmp_path / "cpuset.cpus").read_text() == "1-2\n"


def test_the_hog_puts_the_prior_cpuset_back_when_its_loops_end_on_their_own(tmp_path: Path) -> None:
    p = hog(tmp_path, 1)
    wait_confined(tmp_path)
    assert p.wait(timeout=10) == 0
    assert (tmp_path / "cpuset.cpus").read_text() == "1-2\n"
