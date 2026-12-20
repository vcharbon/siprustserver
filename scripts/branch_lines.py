"""The lines a branch adds to a repository's files, its uncommitted and untracked ones included."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ratchet import SetupError, default_base, git, rev_exists  # noqa: E402

HUNK = re.compile(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@")


def base_of(root, rev):
    """`rev`, or the merge-base of HEAD and `develop`; refuses a revision that is no commit."""
    if rev and not rev_exists(root, rev):
        raise SetupError(f"--base {rev} is no commit")
    base = rev or default_base(root)
    if base is None:
        raise SetupError("no commit to compare with: name one with --base")
    return base


def added(root, base, suffix=".rs"):
    """`{path: {line numbers}}` of the lines the worktree holds and `base` does not."""
    out = {}
    rel = None
    diff = git(root, "-c", "core.quotePath=off", "diff", "-U0", "--no-color", "--no-ext-diff",
               "--src-prefix=a/", "--dst-prefix=b/", "--diff-filter=AMR", base, "--", f"*{suffix}")
    left = 0
    for line in diff.split("\n"):
        if left and line[:1] in "+":
            left -= 1
            continue
        if line.startswith("+++ b/"):
            rel = line[6:].rstrip("\t")
            continue
        m = HUNK.match(line)
        if m:
            start, left = int(m.group(1)), int(m.group(2) or 1)
            out.setdefault(rel, set()).update(range(start, start + left))
    others = git(root, "ls-files", "-z", "--others", "--exclude-standard", "--", f"*{suffix}")
    for rel in filter(None, others.split("\0")):
        with open(os.path.join(root, rel), "rb") as f:
            out[rel] = set(range(1, f.read().count(b"\n") + 2))
    return {rel: lines for rel, lines in out.items() if lines}
