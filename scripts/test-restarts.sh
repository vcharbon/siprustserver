#!/usr/bin/env bash
# The default lane of every crate that runs the B2BUA of `b2bua-harness`, its
# worker backed up and restarted in place at each quiet instant of each call,
# then how many workers restarted and why the others had no backup.
#   [SCENARIO_HA=<mode>] scripts/test-restarts.sh <workspace root> <crates> [nextest filterset]
# <crates> is the filterset of the crates to run.
# Exit nextest's, or 1 when an unfiltered run restarted no worker.
set -uo pipefail
cd "$1"
crates=$2 filter=${3:-}
export SCENARIO_HA=${SCENARIO_HA:-restarts} SCENARIO_HA_CENSUS=$(mktemp)
trap 'rm -f "$SCENARIO_HA_CENSUS"' EXIT
cargo nextest run --workspace --no-tests=pass --no-fail-fast -E "$crates${filter:+ & ($filter)}"
verdict=$?
cut -f1 "$SCENARIO_HA_CENSUS" | sed 's/^restarted.*/restarted/' | sort | uniq -c | sort -rn
if [ -z "$filter" ] && [ "$SCENARIO_HA" != backed ] && ! grep -q '^restarted' "$SCENARIO_HA_CENSUS"; then
  echo "test-restarts: no worker restarted" >&2
  exit 1
fi
exit "$verdict"
