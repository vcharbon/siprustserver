#!/usr/bin/env bash
# The default lane of every crate that runs scenarios, its SIP over connections,
# then how many harnesses left UDP and why the others kept it.
#   [SCENARIO_TRANSPORT=tls] scripts/test-connections.sh [nextest filterset]
# TCP unless TLS is asked.
# Exit nextest's, or 1 when an unfiltered run left no harness on connections.
set -uo pipefail
cd "$(dirname "$0")/.."
filter=${1:-}
export SCENARIO_TRANSPORT=${SCENARIO_TRANSPORT:-tcp}
census="$PWD/target/carriers-$SCENARIO_TRANSPORT.txt"
mkdir -p target && : >"$census"
SCENARIO_CARRIERS="$census" cargo nextest run --workspace \
  --no-tests=pass --no-fail-fast -E "rdeps(=scenario-harness)${filter:+ & ($filter)}"
verdict=$?
sort "$census" | uniq -c | sort -rn
if [ -z "$filter" ] && ! grep -q '^over ' "$census"; then
  echo "test-connections: no harness ran over connections" >&2
  exit 1
fi
exit "$verdict"
