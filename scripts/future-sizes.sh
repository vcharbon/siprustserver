#!/usr/bin/env bash
# The async future sizes of this workspace's crates against a base. `future-sizes.sh --help`
# states its usage, verdicts and failures, `--help builds` how both sides are built.
set -euo pipefail

REPO="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"

die() { [ -z "${2:-}" ] || echo "next: $2" >&2; echo "future-sizes: $1" >&2; exit 2; }
note() { echo "future-sizes: $*" >&2; }
help_usage() {
  cat <<'EOF'
USAGE
  future-sizes [--base REV] [--head REV] [--crate C]… [--fail-at B] [--fail-growth B]
                          build each crate (default b2bua) at the head (default this repository's
                          HEAD with its uncommitted changes) and at the base (default the
                          merge-base of the head and develop), compare their futures
  future-sizes --compare BASE HEAD [--fail-at B] [--fail-growth B]
                          judge two `<name>TAB<bytes>` tables, no build
  `just future-sizes …` runs it. A run waits up to FUTURE_SIZES_WAIT s (3600) for the lock.
EOF
}

# The help, or with a topic its detail.
show_help() {
  case "${1:-}" in
    "") ;;
    builds) cat <<'EOF'
Each crate (default `b2bua`) is built twice with `-Zprint-type-sizes` on that
crate alone (stable rustc, `RUSTC_BOOTSTRAP=1`, no incremental codegen, which
would skip the types of the units it reuses): the repository at --head (default:
HEAD with its uncommitted changes, untracked unignored files included) and
at --base (default: the merge-base of the head and develop). The trees are
two fixed worktrees of the repository under
${FUTURE_SIZES_DIR:-~/.cache/siprustserver-future-sizes}, each with its own
target dir (cargo hashes a path dependency relative to its workspace, so two
trees sharing one overwrite each other's units), shared by every checkout of
the box: a run waits up to FUTURE_SIZES_WAIT seconds (3600) for the
box's lock, and rebuilds only what changed since the last run.

Prints every `async fn` future whose size changed by 64 B or more, growths
first and worst first, then one verdict line. A future only one side holds
is paired with the one of the same name in another path on the other side
(`moved`, judged as a growth); one left unpaired is `new` or `gone`, its
cost counted in its callers'.
EOF
      return 0 ;;
    *) echo "future-sizes: no help topic $1 (builds)" >&2; return 2 ;;
  esac
  echo "future-sizes: the async future sizes of this workspace's crates, head against base"
  echo
  help_usage
  cat <<'EOF'

VERDICT
  every `async fn` future whose size changed by 64 B or more, growths first, then:
  FUTURE-SIZES PASS       no future of --fail-at bytes (16384) or more grew by more than
                          --fail-growth bytes (512) (exit 0)
  FUTURE-SIZES FAIL (…)   one did; its row is flagged FAIL (exit 1)
  exit 2                  a build failed, a tree could not be checked out, a side printed
                          no future, or a usage error
  A future only one side holds is paired by name with one at another path (`moved`, judged
  as a growth); one left unpaired is `new` or `gone`, its cost counted in its callers'.

FAILURES
  FUTURE-SIZES FAIL       → the FAIL row names the future: Box::pin the large await inside
                            it, or split the fn; rerun `just future-sizes`
  the <side> build of <crate> failed → the log it names; the base side: --base a REV
                            that builds
  the lock … is held past … → another checkout's run: wait, or raise
                            FUTURE_SIZES_WAIT
  <crate> prints no async fn future → --crate names a library crate with async fns
  no commit / no merge-base → fetch develop, or name --base

MORE
  future-sizes --help builds   how each side is built, where its trees live
EOF
}

usage() { help_usage >&2; exit 2; }

base=""
head=""
crates=()
compare_files=()
fail_at=16384
fail_growth=512
while [ $# -gt 0 ]; do
  case "$1" in
    --base) [ $# -ge 2 ] || usage; base="$2"; shift 2 ;;
    --head) [ $# -ge 2 ] || usage; head="$2"; shift 2 ;;
    --crate) [ $# -ge 2 ] || usage; crates+=("$2"); shift 2 ;;
    --fail-at) [ $# -ge 2 ] || usage; fail_at="$2"; shift 2 ;;
    --fail-growth) [ $# -ge 2 ] || usage; fail_growth="$2"; shift 2 ;;
    --compare) [ $# -ge 3 ] || usage; compare_files=("$2" "$3"); shift 3 ;;
    -h|--help) rc=0; show_help "${2:-}" || rc=$?; exit "$rc" ;;
    *) echo "future-sizes: unknown argument: $1" >&2; usage ;;
  esac
done
[ "${#crates[@]}" -gt 0 ] || crates=(b2bua)

# The rows of `base` and `head` sizes that changed by 64 B or more, worst
# growth first: `<flag>\t<base> -> <head>\t<delta>\t<name>`.
compare() {
  LC_ALL=C join -t$'\t' -a1 -a2 -e 0 -o 0,1.2,2.2 \
    <(LC_ALL=C sort -t$'\t' -k1,1 "$1") <(LC_ALL=C sort -t$'\t' -k1,1 "$2") \
    | awk -F'\t' -v at="$fail_at" -v growth="$fail_growth" '
        # The last path segment outside generic brackets.
        function leaf(name,   i, c, depth, start) {
          depth = 0; start = 1
          for (i = 1; i <= length(name); i++) {
            c = substr(name, i, 1)
            if (c == "<") depth++
            else if (c == ">") depth--
            else if (depth == 0 && substr(name, i, 2) == "::") start = i + 2
          }
          return substr(name, start)
        }
        function row(flag, b, h, name,   d) {
          d = h - b
          if (d >= 64 || d <= -64 || flag == "moved" || flag == "FAIL")
            printf "%d\t%s\t%d -> %d\t%+d\t%s\n", d, flag, b, h, d, name
        }
        function judged(b, h) { return (h >= at && h - b > growth) ? "FAIL" : (h > b ? "grew" : "shrank") }
        { n++; name[n] = $1; b[n] = $2; h[n] = $3
          if ($3 == 0) gone[leaf($1)] = gone[leaf($1)] ? -1 : n
          if ($2 == 0) fresh[leaf($1)]++ }
        END {
          for (i = 1; i <= n; i++) {
            if (b[i] == 0) {
              g = gone[leaf(name[i])]
              if (g > 0 && fresh[leaf(name[i])] == 1) {
                paired[g] = 1
                f = judged(b[g], h[i])
                row(f == "FAIL" ? "FAIL" : "moved", b[g], h[i], name[g] " => " name[i])
              } else row("new", 0, h[i], name[i])
            } else if (h[i] != 0) row(judged(b[i], h[i]), b[i], h[i], name[i])
          }
          for (i = 1; i <= n; i++) if (h[i] == 0 && !(i in paired)) row("gone", b[i], 0, name[i])
        }' \
    | sort -t$'\t' -k1,1nr | cut -f2-
}

# Print the changes of `crate` between the tables `base` and `head`; returns 1
# when one fails.
judge() {
  local crate="$1" report grew shrank
  report="$(compare "$2" "$3")"
  grew="$(grep -cE $'^(FAIL|grew|moved)\t' <<<"$report" || true)"
  shrank="$(grep -c $'^shrank\t' <<<"$report" || true)"
  echo "future-sizes $crate: $grew grew or moved, $shrank shrank by 64 B or more"
  [ -z "$report" ] || sed 's/^/  /' <<<"$report" | column -t -s $'\t'
  ! grep -q $'^FAIL\t' <<<"$report"
}

# The verdict line of a run that `failed` or not, and its exit.
verdict() {
  if [ "$1" -eq 1 ]; then
    echo "next: Box::pin the large await inside each FAIL future, or split the fn; just future-sizes"
    echo "FUTURE-SIZES FAIL (a future of $fail_at B or more grew by more than $fail_growth B)"
    exit 1
  fi
  echo "FUTURE-SIZES PASS"
  exit 0
}

if [ "${#compare_files[@]}" -eq 2 ]; then
  for f in "${compare_files[@]}"; do [ -s "$f" ] || die "no size table at $f" "--compare takes two files of \`<name>TAB<bytes>\` lines"; done
  failed=0
  judge tables "${compare_files[0]}" "${compare_files[1]}" || failed=1
  verdict "$failed"
fi

# HEAD with the working tree's changes, untracked unignored files included, as
# a commit no ref names; HEAD itself when the tree is clean.
working_head() {
  local index tree
  if [ -z "$(git -C "$REPO" status --porcelain)" ]; then echo HEAD; return; fi
  index="$(mktemp)"
  GIT_INDEX_FILE="$index" git -C "$REPO" read-tree HEAD
  GIT_INDEX_FILE="$index" git -C "$REPO" add -A
  tree="$(GIT_INDEX_FILE="$index" git -C "$REPO" write-tree)"
  rm -f "$index"
  git -C "$REPO" commit-tree -p HEAD -m "the working tree" "$tree"
}

if [ -z "$head" ]; then
  head="$(working_head)" || die "cannot record the working tree as a commit" "commit the changes, or --head REV"
  [ "$head" = HEAD ] || echo "future-sizes: the head is HEAD with its uncommitted changes"
fi
head_rev="$(git -C "$REPO" rev-parse --verify -q "$head^{commit}")" || die "no commit $head" "--head names a commit"
[ -n "$base" ] || base="$(git -C "$REPO" merge-base "$head_rev" develop)" \
  || die "no merge-base of $head and develop" "--base REV, or fetch develop"
base_rev="$(git -C "$REPO" rev-parse --verify -q "$base^{commit}")" || die "no commit $base" "--base names a commit"

W="${FUTURE_SIZES_DIR:-$HOME/.cache/siprustserver-future-sizes}"
mkdir -p "$W"
exec 9>"$W/lock"
if ! flock -n 9; then
  note "waiting for another run ($W/lock)"
  flock -w "${FUTURE_SIZES_WAIT:-3600}" 9 \
    || die "the lock $W/lock is held past ${FUTURE_SIZES_WAIT:-3600} s" "another checkout's run holds it: run again later, or raise FUTURE_SIZES_WAIT"
fi

# `$W/<side>` holds the repository at `rev`: made once, moved by later runs. Under
# the box's lock, an index lock left there is a killed run's.
tree_at() {
  local side="$1" rev="$2" gitdir
  if [ ! -e "$W/$side/.git" ]; then
    git -C "$REPO" worktree remove -f "$W/$side" 2>/dev/null || true
    git -C "$REPO" worktree add -q -f --detach "$W/$side" "$rev" \
      || die "cannot make the $side tree at $W/$side" "git's message is above: \`git -C <repository> worktree prune\`, run again"
    return
  fi
  gitdir="$(git -C "$W/$side" rev-parse --absolute-git-dir)"
  rm -f "$gitdir/index.lock"
  git -C "$W/$side" checkout -q --detach --force "$rev" \
    || die "cannot check out $rev in the $side tree $W/$side" "git's message is above: fix that tree, run again"
}

# The `async fn` futures `crate` holds in the tree `side`, one `<name>\t<bytes>`
# line each, the largest instance of a name kept.
sizes() {
  local side="$1" crate="$2" dir lib log
  dir="$W/$side"
  lib="$(cd "$dir" && cargo metadata --no-deps --format-version 1 | jq -r --arg c "$crate" \
    '.packages[] | select(.name == $c) | .targets[] | select(.kind | index("lib")) | .src_path')"
  [ -n "$lib" ] || die "no library crate $crate at $side" "--crate names a library crate"
  touch "$lib"
  log="$W/$side.$crate.log"
  (cd "$dir" && CARGO_TARGET_DIR="$W/target-$side" RUSTC_BOOTSTRAP=1 CARGO_INCREMENTAL=0 \
    cargo rustc -p "$crate" --lib -- -Zprint-type-sizes) >"$log" 2>"$log.err" \
    || { tail -20 "$log.err" >&2; die "the $side build of $crate failed (log: $log.err)" \
           "the errors are above: make the $side build (cargo check -p $crate), or --base a REV that builds"; }
  sed -nE 's/^print-type-size type: `\{async fn body of (.*)\(\)\}`: ([0-9]+) bytes.*/\1\t\2/p' "$log" \
    | awk -F'\t' '{ if (!($1 in m) || $2 > m[$1]) m[$1] = $2 } END { for (k in m) print k "\t" m[k] }' \
    | LC_ALL=C sort -t$'\t' -k1,1
}

tree_at head "$head_rev"
tree_at base "$base_rev"
note "head $(git -C "$REPO" rev-parse --short "$head_rev") against base $(git -C "$REPO" rev-parse --short "$base_rev"): ${crates[*]}"

failed=0
for crate in "${crates[@]}"; do
  sizes base "$crate" >"$W/base.$crate.sizes"
  sizes head "$crate" >"$W/head.$crate.sizes"
  for side in base head; do
    [ -s "$W/$side.$crate.sizes" ] || die "$crate prints no async fn future at $side" "--crate names a crate with async fns"
  done
  judge "$crate" "$W/base.$crate.sizes" "$W/head.$crate.sizes" || failed=1
done
verdict "$failed"
