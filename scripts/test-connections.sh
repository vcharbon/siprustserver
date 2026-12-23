#!/usr/bin/env bash
# The default lane of every crate that runs scenarios, its SIP over connections,
# then how many harnesses left UDP and why the others kept it.
#   scripts/test-connections.sh [nextest filterset]
# Exit nextest's, or 1 when an unfiltered run left no harness on connections.
set -uo pipefail
cd "$(dirname "$0")/.."
filter=${1:-}
census="$PWD/target/carriers.txt"
mkdir -p target && : >"$census"
SCENARIO_TRANSPORT=tcp SCENARIO_CARRIERS="$census" cargo nextest run --workspace \
  --no-tests=pass --no-fail-fast -E "rdeps(=scenario-harness)${filter:+ & ($filter)}"
verdict=$?
sort "$census" | uniq -c | sort -rn
if [ -z "$filter" ] && ! grep -q '^over connections$' "$census"; then
  echo "test-connections: no harness ran over connections" >&2
  exit 1
fi
exit "$verdict"
