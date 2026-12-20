#!/usr/bin/env python3
"""The failover sweep's report (ADR-0055 §11): every sweep test's cells added
together, per row of the window table and per tier. Gates nothing.

  sweep-report.py [DIR]

DIR is the directory the sweep tests write to (default `target/sweep-report`):
one JSON file per test, `{"test": prefix, "narrow_not_cut": n, "cells":
[{"cell", "tier", "fired", "evidence", "window_ms", "passed", "failure"}]}`.
Prints, per level and tier, the cells and how many failed; per row, the cells
it fired in by level and tier; the cut points the sweep does not cut, in a
narrow window (between two sends of one turn's effects, under 1 ms apart);
then every failing Guaranteed cell with its failure.
"""

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path


def tests(root):
    for path in sorted(root.glob("*.json")):
        yield json.loads(path.read_text())


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "target/sweep-report")
    if not root.is_dir():
        sys.exit(f"sweep-report: no {root}: run the sweep tests first")
    tiers = Counter()
    failed = Counter()
    rows = defaultdict(Counter)
    guaranteed_failures = []
    not_cut = 0
    for doc in tests(root):
        not_cut += doc.get("narrow_not_cut", 0)
        for cell in doc["cells"]:
            # <shape>/<level>/<incident>/t<k>-<point>
            level = cell["cell"].split("/")[1]
            key = (level, cell["tier"] or "uncut")
            tiers[key] += 1
            if not cell["passed"]:
                failed[key] += 1
                if cell["tier"] == "guaranteed":
                    guaranteed_failures.append(cell)
            for row in cell["fired"]:
                rows[row][key] += 1

    print("cells per level and tier (failing):")
    for key in sorted(tiers):
        print(f"  {key[0]:8} {key[1]:11} {tiers[key]:6} ({failed[key]})")
    print("\ncells each row fired in, per level and tier:")
    for row in sorted(rows):
        parts = ", ".join(f"{lvl}/{tier} {n}" for (lvl, tier), n in sorted(rows[row].items()))
        print(f"  {row:30} {parts}")
    print(f"\ncut points in a narrow window, not cut: {not_cut}")
    print(f"\nfailing guaranteed cells: {len(guaranteed_failures)}")
    for cell in guaranteed_failures:
        print(f"  {cell['cell']}: {cell.get('failure') or ''}")


if __name__ == "__main__":
    main()
