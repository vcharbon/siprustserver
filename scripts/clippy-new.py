#!/usr/bin/env python3
"""Clippy over the workspace, every warning failing but a ratcheted one outside the branch's lines.

  clippy-new.py [-C DIR] [--base REV] [--messages FILE]

A ratcheted lint (`clippy::too_many_lines`) is at warn because older code breaks it: it fails only
where its span meets a line the branch adds against REV (by default the merge-base of HEAD and
`develop`). Every other warning and every error fails wherever it is. `--messages` judges a
file of cargo's JSON messages in place of a run.

Exit 1 on a finding or a failed build, 2 on a setup error.
"""
import argparse
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import branch_lines  # noqa: E402
from ratchet import SetupError, git  # noqa: E402

RATCHETED = {"clippy::too_many_lines"}
CLIPPY = ["cargo", "clippy", "--workspace", "--all-targets", "--keep-going", "--message-format=json"]


def findings(messages, added):
    """The rendered messages that fail, each once, in order of file and line."""
    out = {}
    for raw in messages:
        if not raw.startswith("{"):
            continue
        record = json.loads(raw)
        if record.get("reason") != "compiler-message":
            continue
        m = record["message"]
        if m["level"] not in ("error", "warning") or not m.get("spans"):
            continue
        spans = [s for s in m["spans"] if s["is_primary"]]
        code = (m.get("code") or {}).get("code")
        if code in RATCHETED and m["level"] == "warning" and not any(
                added.get(s["file_name"], set()) & set(range(s["line_start"], s["line_end"] + 1))
                for s in spans):
            continue
        out[(spans[0]["file_name"], spans[0]["line_start"], m["rendered"])] = m["rendered"]
    return [out[k] for k in sorted(out)]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-C", dest="root", default=".", help="any directory of the repository")
    p.add_argument("--base", help="the revision the branch's lines are read against")
    p.add_argument("--messages", help="a file of cargo's JSON messages to judge, no run")
    a = p.parse_args()
    try:
        root = git(a.root, "rev-parse", "--show-toplevel").strip()
        added = branch_lines.added(root, branch_lines.base_of(root, a.base))
    except SetupError as e:
        print(f"clippy-new: {e}", file=sys.stderr)
        return 2
    if a.messages:
        with open(a.messages, encoding="utf-8") as f:
            found, rc = findings(f, added), 0
    else:
        run = subprocess.Popen(CLIPPY, cwd=root, stdout=subprocess.PIPE, text=True)
        found = findings(run.stdout, added)
        rc = run.wait()
    for rendered in found:
        print(rendered, end="" if rendered.endswith("\n") else "\n")
    print(f"clippy-new: {len(found)} finding(s)")
    if rc and not found:
        print(f"clippy-new: cargo clippy exited {rc}", file=sys.stderr)
    return 1 if found or rc else 0


if __name__ == "__main__":
    sys.exit(main())
