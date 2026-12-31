"""Unit tests of rendered alert rules through `promtool test rules`: the one on
the PATH, or the pinned docker image.

A `Case` states series, sampled every 15 s, and the exact set of alerts firing
at chosen instants, so an alert that fires where it should not fails the case.
A value list reads as promtool's: `0x8 1x20` is nine zeros then twenty-one
ones, `_x4` no sample, `stale` the end of a series whose target is gone.
"""
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import yaml

from charts import Doc

PROMTOOL_IMAGE = "prom/prometheus:v3.8.0"
FIRING = 'count by (alertname, severity, family) (ALERTS{alertstate="firing"})'


@dataclass(frozen=True)
class Case:
    """What `at` names fires at each instant, and nothing else: "Alert/severity",
    with "/family" for a rule that carries that label."""
    name: str
    series: dict[str, str]
    at: dict[str, set[str]]


def rule_files(docs: list[Doc], name: str) -> dict[str, str]:
    """The rule files of the ConfigMap `name`, by key."""
    for d in docs:
        if d["kind"] == "ConfigMap" and d["metadata"]["name"] == name:
            return cast(dict[str, str], d["data"])
    raise AssertionError(f"no ConfigMap/{name} rendered")


def rules_of(text: str) -> list[Doc]:
    return [r for g in cast(Doc, yaml.safe_load(text))["groups"] for r in g["rules"]]


def promtool(folder: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """promtool run on the files of `folder`, named relative to it."""
    if shutil.which("promtool"):
        command = ["promtool"]
    elif shutil.which("docker"):
        command = ["docker", "run", "--rm", "--network", "none", "-v", f"{folder}:/rules:ro",
                   "-w", "/rules", "--entrypoint", "promtool", PROMTOOL_IMAGE]
    else:
        raise AssertionError(f"the alert rules need promtool on the PATH, or docker for {PROMTOOL_IMAGE}")
    return subprocess.run([*command, *args], capture_output=True, text=True, cwd=folder)


def lint(files: dict[str, str]) -> str:
    """promtool's complaint about the rule files, templates included; empty when none."""
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        folder.chmod(0o755)
        for name, text in files.items():
            (folder / name).write_text(text)
        out = promtool(folder, "check", "rules", "--lint=all", "--lint-fatal", *sorted(files))
        return "" if out.returncode == 0 else out.stdout + out.stderr


def run_cases(rules: str, cases: list[Case]) -> str:
    """promtool's report of the cases that fail against one rule file; empty when none."""
    tests: list[dict[str, Any]] = [{
        "name": c.name,
        "interval": "15s",
        "input_series": [{"series": s, "values": v} for s, v in c.series.items()],
        "promql_expr_test": [{"expr": FIRING, "eval_time": t, "exp_samples": [
            {"labels": "{%s}" % ",".join(
                f'{k}="{v}"' for k, v in zip(("alertname", "severity", "family"), a.split("/"))), "value": 1}
            for a in sorted(alerts)]} for t, alerts in c.at.items()],
    } for c in cases]
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        folder.chmod(0o755)
        (folder / "rules.yaml").write_text(rules)
        (folder / "tests.yaml").write_text(yaml.safe_dump(
            {"rule_files": ["rules.yaml"], "evaluation_interval": "15s", "tests": tests}))
        out = promtool(folder, "test", "rules", "tests.yaml")
        return "" if out.returncode == 0 else out.stdout + out.stderr


def never_fired(rules: str, cases: list[Case]) -> set[str]:
    """The alerts of a rule file no case expects."""
    expected = {a.split("/")[0] for c in cases for alerts in c.at.values() for a in alerts}
    return {r["alert"] for r in rules_of(rules)} - expected


def defect_cases(rules: str) -> list[Case]:
    """For the rules of counters expected to stay at 0 (their `family` label),
    all at once: each is silent at 0, fires once its counter moves and ends 10
    minutes later, fires for as long as its counter climbs, fires on a process
    whose first sample is above 0, and stays silent when the scrapes of an old process with an old defect resume."""
    labels = 'pod="p",instance="p:1",task="t",lock="l",invariant="i",kind="defect",cap="c"'
    ruled = [(r["alert"], r["labels"]["severity"], r["labels"]["family"]) for r in rules_of(rules)]
    alerts = {"/".join(r) for r in ruled}

    def every(values: str, start: str) -> dict[str, str]:
        return {f"process_start_time_seconds{{{labels}}}": start,
                **{f"{family}{{{labels}}}": values for _, _, family in ruled}}

    return [
        Case("every counter moves", every("0x60 1x100", "-9000x160"),
             {"15m": set(), "15m15s": alerts, "24m": alerts, "26m": set()}),
        Case("every counter keeps climbing", every("0x60 1+1x160 161x60", "-9000x280"),
             {"15m": set(), "16m": alerts, "40m": alerts, "55m": alerts, "67m": set()}),
        Case("every counter is above 0 in its first sample", every("_x20 1x100", "_x20 300x100"),
             {"4m45s": set(), "5m15s": alerts, "14m": alerts, "16m": set()}),
        Case("the scrapes resume after 16 minutes", every("1x20 _x64 1x60", "-9000x20 _x64 -9000x60"),
             {"4m": set(), "21m30s": set(), "25m": set()}),
    ]
