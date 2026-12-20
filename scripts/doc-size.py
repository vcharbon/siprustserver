#!/usr/bin/env python3
"""The size caps of the documents agents load (`doc-size.caps`).

  doc-size.py [-C DIR] [--caps FILE]

The caps file, at the root of DIR's repository, holds one `GLOB BYTES` line per cap; `#`
starts a comment. A file takes the cap of the first glob that matches it. A `*` stays within one
directory.

A document over its cap is cut: it keeps what is specific to this system (a decision, a
deliberate departure from an RFC, an implementation contract, a limit) and cites an RFC by its
section in place of restating it. Saving a few bytes by rewording leaves the same document.

Exit 1 on a file over its cap or a glob that matches no file, 2 on a setup error.
"""
import argparse
import glob
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ratchet import SetupError, git  # noqa: E402

HINT = ("cut what an RFC, the code or another page already says; keep decisions, deliberate "
        "departures, contracts and limits")


def read_caps(path):
    """`[(glob, bytes)]` of a caps file, in its order."""
    if not os.path.isfile(path):
        raise SetupError(f"no caps file at {path}")
    caps = []
    with open(path, encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            words = raw.split("#", 1)[0].split()
            if not words:
                continue
            if len(words) != 2 or not words[1].isdigit():
                raise SetupError(f"{path}:{n}: unreadable line: {raw.strip()}")
            caps.append((words[0], int(words[1])))
    if not caps:
        raise SetupError(f"{path} states no cap")
    return caps


def judge(root, caps):
    """The findings, and the count of files a cap holds."""
    bad, seen = [], set()
    for pattern, cap in caps:
        paths = sorted(p for p in glob.glob(os.path.join(root, pattern)) if os.path.isfile(p))
        if not paths:
            bad.append(f"{pattern} matches no file")
        for path in paths:
            rel = os.path.relpath(path, root)
            if rel in seen:
                continue
            seen.add(rel)
            size = os.path.getsize(path)
            if size > cap:
                bad.append(f"{rel} is {size} bytes, cap {cap}")
    return bad, len(seen)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-C", dest="root", default=".", help="any directory of the repository")
    p.add_argument("--caps", default="doc-size.caps", help="relative to the root")
    a = p.parse_args()
    try:
        root = git(a.root, "rev-parse", "--show-toplevel").strip()
        bad, held = judge(root, read_caps(os.path.join(root, a.caps)))
    except SetupError as e:
        print(f"doc-size: {e}", file=sys.stderr)
        return 2
    for b in bad:
        print(f"doc-size: {b}", file=sys.stderr)
    if bad:
        print(f"doc-size: {HINT}", file=sys.stderr)
        return 1
    print(f"doc-size: {held} documents under their caps")
    return 0


if __name__ == "__main__":
    sys.exit(main())
