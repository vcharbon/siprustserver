"""The CPU sets of `lib/cpu-sets.sh`, run on this host: whole cores from the
top, disjoint between targets, one CPU always left outside; the hog's node
shell, which confines a cgroup (a directory standing in for it), puts its prior
cpuset back when stopped or when its loops end on their own, and leaves no
busy loop behind; the proof of confinement; the proven restore."""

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


def node_shell(name: str, *args: str) -> int:
    """Run one of the node shells (`CS_CONFINED`, `CS_RESTORE`) with `args`."""
    quoted = " ".join(f'"{a}"' for a in args)
    return bash(f'sh -c "${name}" _ {quoted}').returncode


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


def wait_until(cond: object, what: str) -> None:
    deadline = time.monotonic() + 10
    while not cond():  # type: ignore[operator]
        assert time.monotonic() < deadline, what
        time.sleep(0.05)


def loops_of(max_s: int) -> bool:
    """A busy loop of the hog started with `max_s` still runs."""
    return subprocess.run(["pgrep", "-f", f"timeout {max_s} taskset"], capture_output=True).returncode == 0


def test_the_hog_puts_the_prior_cpuset_back_and_ends_its_loops_when_stopped(tmp_path: Path) -> None:
    p = hog(tmp_path, 37)
    wait_until(lambda: (tmp_path / "cpuset.cpus").read_text() == "0\n", "the hog never set the cpuset")
    wait_until(lambda: loops_of(37), "the hog never started its loop")
    p.send_signal(signal.SIGTERM)
    assert p.wait(timeout=10) == 0
    assert (tmp_path / "cpuset.cpus").read_text() == "1-2\n"
    wait_until(lambda: not loops_of(37), "a busy loop outlived the hog's stop")


def test_the_hog_puts_the_prior_cpuset_back_when_its_loops_end_on_their_own(tmp_path: Path) -> None:
    p = hog(tmp_path, 1)
    assert p.wait(timeout=10) == 0
    assert (tmp_path / "cpuset.cpus").read_text() == "1-2\n"


def cgroup(root: Path, own: str, children: list[str]) -> Path:
    (root / "cpuset.cpus.effective").write_text(f"{own}\n")
    for i, c in enumerate(children):
        (root / f"c{i}").mkdir()
        (root / f"c{i}" / "cpuset.cpus.effective").write_text(f"{c}\n")
    return root


def test_confinement_is_proven_on_the_pod_and_every_container(tmp_path: Path) -> None:
    assert node_shell("CS_CONFINED", "2-3", str(cgroup(tmp_path, "2-3", ["2-3", "2-3"]))) == 0


def test_confinement_is_not_proven_while_the_pod_runs_elsewhere(tmp_path: Path) -> None:
    assert node_shell("CS_CONFINED", "2-3", str(cgroup(tmp_path, "0-7", ["2-3"]))) == 1


def test_confinement_is_not_proven_while_a_container_runs_elsewhere(tmp_path: Path) -> None:
    assert node_shell("CS_CONFINED", "2-3", str(cgroup(tmp_path, "2-3", ["2-3", "0-7"]))) == 1


def test_the_restore_writes_the_prior_cpuset_back(tmp_path: Path) -> None:
    (tmp_path / "cpuset.cpus").write_text("2-3\n")
    assert node_shell("CS_RESTORE", str(tmp_path), "") == 0
    assert (tmp_path / "cpuset.cpus").read_text() == "\n"


def test_the_restore_fails_when_the_prior_cpuset_does_not_read_back(tmp_path: Path) -> None:
    # The write succeeds and reads back empty, as a cpuset the kernel refused.
    (tmp_path / "cpuset.cpus").symlink_to("/dev/null")
    assert node_shell("CS_RESTORE", str(tmp_path), "0-7") == 1


def test_a_cgroup_gone_with_its_pod_has_nothing_to_restore(tmp_path: Path) -> None:
    assert node_shell("CS_RESTORE", str(tmp_path / "gone"), "0-7") == 0
