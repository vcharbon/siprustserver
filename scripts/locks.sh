#!/usr/bin/env bash
# Every tracked Cargo.lock holds what its manifests ask for: `locks.sh [--committed] [DIR]`, DIR in the
# repository. Offline, so a stale lock names itself where a build would rewrite it.
# --committed refuses a lock that differs from HEAD too: a cargo run before this one may have
# refreshed it. Exit 1 naming each lock and its fix.
set -uo pipefail
committed=0
[ "${1:-}" != --committed ] || { committed=1; shift; }
top="$(git -C "${1:-.}" rev-parse --show-toplevel)" || exit 2
n=0 rc=0
while IFS= read -r lock; do
  n=$((n + 1))
  dir="$top/$(dirname "$lock")"
  if ! out="$(cd "$dir" && cargo metadata --locked --offline --format-version 1 2>&1 >/dev/null)"; then
    echo "locks: $lock: $(grep -m1 '^error' <<<"$out")" >&2
    echo "locks: refresh it: (cd $(dirname "$lock") && cargo metadata --format-version 1 >/dev/null), then commit it" >&2
    rc=1
  elif [ "$committed" -eq 1 ] && ! git -C "$top" diff --quiet HEAD -- "$lock"; then
    echo "locks: $lock differs from HEAD: commit it" >&2
    rc=1
  fi
done < <(git -C "$top" ls-files -- Cargo.lock '*/Cargo.lock')
[ "$n" -gt 0 ] || { echo "locks: no tracked Cargo.lock" >&2; exit 2; }
[ "$rc" -ne 0 ] || echo "locks: $n current"
exit "$rc"
