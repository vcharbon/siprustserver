# shellcheck shell=bash
# One process of a pod's container, signalled from its node (sourced after
# incident.sh): the container's processes are read from its cgroup on the
# node, each with its pid in the container's pid namespace and its start time,
# so a pid reused since is never signalled. The event directory's `procs`
# holds "pod node hostpid nspid starttime" a line.

# The container a step acts on: `container`, or the pod's first one.
pr_container() { # pod container
  local c="$2"
  if [ -z "$c" ]; then
    c="$(kubectl -n "$NS" get pod "$1" -o jsonpath='{.spec.containers[0].name}')" || return 1
  fi
  [ -n "$c" ] || { pf_err "$1 names no container"; return 1; }
  echo "$c"
}

# "hostpid nspid starttime cmdline" of every process of the container.
pr_processes() { # pod container
  local cg
  cg="$(pf_container_cgroup "$1" "$2")" || return 1
  # shellcheck disable=SC2016  # expanded by the node's shell
  docker exec "${cg% *}" sh -c 'for p in $(cat "$1/cgroup.procs"); do
      ns=$(awk "/^NSpid:/ { print \$NF }" "/proc/$p/status" 2>/dev/null) || continue
      st=$(sed -e "s/^.*) //" "/proc/$p/stat" 2>/dev/null | awk "{ print \$20 }") || continue
      c=$(tr "\0\n" "  " < "/proc/$p/cmdline" 2>/dev/null) || continue
      [ -z "$ns" ] || [ -z "$st" ] || printf "%s %s %s %s\n" "$p" "$ns" "$st" "$c"
    done' _ "${cg#* }"
}

# One process of the container: the one whose namespace pid is `pid` (when
# above 0), else one of those whose command line matches the ERE `match`
# (empty matches all), the container's init left out with skip_init, chosen
# `first`, `last` or `random`. Prints "hostpid nspid starttime cmdline".
pr_pick() { # pod container match pid skip_init choose
  local rows
  rows="$(pr_processes "$1" "$2")" || return 1
  if [ "$4" -gt 0 ]; then
    rows="$(awk -v n="$4" '$2 == n' <<<"$rows")"
  else
    if [ "$5" = true ]; then rows="$(awk '$2 != 1' <<<"$rows")"; fi
    if [ -n "$3" ]; then
      rows="$(awk -v re="$3" '{ c = $0; sub(/^[^ ]+ [^ ]+ [^ ]+ /, "", c); if (c ~ re) print }' <<<"$rows")"
    fi
  fi
  [ -n "$rows" ] || { pf_err "no process of $1/$2 matches (pid $4, match '$3')"; return 1; }
  case "$6" in
    first) head -n 1 <<<"$rows" ;;
    last) tail -n 1 <<<"$rows" ;;
    random) shuf -n 1 <<<"$rows" ;;
    *) pf_err "choose '$6' is none of first, last, random"; return 1 ;;
  esac
}

# The state of a recorded process: `running`, `stopped` (SIGSTOP), or `gone`
# (exited, a zombie, or its pid now another process's).
pr_state() { # node hostpid starttime
  # shellcheck disable=SC2016
  docker exec "$1" sh -c 's=$(sed -e "s/^.*) //" "/proc/$1/stat" 2>/dev/null) || { echo gone; exit 0; }
    [ "$(echo "$s" | awk "{ print \$20 }")" = "$2" ] || { echo gone; exit 0; }
    case "$(echo "$s" | awk "{ print \$1 }")" in T|t) echo stopped ;; Z|X|x) echo gone ;; *) echo running ;; esac' _ "$2" "$3"
}

# Send `signal` to a recorded process, unless its pid is now another's.
pr_signal() { # node hostpid starttime signal
  local st
  st="$(pr_state "$1" "$2" "$3")" || return 1
  [ "$st" != gone ] || { pf_err "process $2 on $1 is gone"; return 1; }
  docker exec "$1" kill -s "$4" "$2"
}

# Stop a recorded process for `secs` and continue it, timed on its node in one
# command; prints the measured milliseconds.
pr_stop_for() { # node hostpid starttime secs
  local st
  st="$(pr_state "$1" "$2" "$3")" || return 1
  [ "$st" = running ] || { pf_err "process $2 on $1 is $st, not running"; return 1; }
  # shellcheck disable=SC2016
  docker exec "$1" sh -c 'kill -STOP "$1"; a=$(date +%s%N); sleep "$2"; kill -CONT "$1"; b=$(date +%s%N); echo $(( (b - a) / 1000000 ))' _ "$2" "$4"
}

# The node loop of a periodic stop (node-loop.sh's script): stop the process
# for $2 s every $2 + $3 s, continue it on TERM, end when its pid is another's.
# shellcheck disable=SC2016,SC2034  # expanded by the node's shell; read by the steps
PR_STOP_LOOP='trap '\''kill -CONT "$1" 2>/dev/null; exit 0'\'' TERM INT
  while :; do
    t=$(sed -e "s/^.*) //" "/proc/$1/stat" 2>/dev/null | awk "{ print \$20 }") || exit 0
    [ "$t" = "$4" ] || exit 0
    kill -STOP "$1"; sleep "$2"; kill -CONT "$1"; sleep "$3"
  done'

# Record the picked process of every target in `procs` ("pod node hostpid
# nspid starttime") and its command line in `procs.cmd` ("pod cmdline").
pr_record() { # container match pid skip_init choose
  local pod node c row targets
  : > "$HAKIT_EVENT_DIR/procs"
  : > "$HAKIT_EVENT_DIR/procs.cmd"
  targets="$(hk_targets)"
  while read -r pod _ node; do
    [ -n "$pod" ] || continue
    c="$(pr_container "$pod" "$1")" || hk_die "the container of $pod cannot be read"
    row="$(pr_pick "$pod" "$c" "$2" "$3" "$4" "$5")" || hk_die "no process of $pod picked"
    read -r hp np st _ <<<"$row"
    echo "$pod $node $hp $np $st" >> "$HAKIT_EVENT_DIR/procs"
    echo "$pod ${row#* * * }" >> "$HAKIT_EVENT_DIR/procs.cmd"
  done <<<"$targets"
}

# The recorded processes as JSON: [{pod, pid (the container's), cmdline}].
pr_procs_json() {
  local pod np cmd out="[]"
  while read -r pod _ _ np _; do
    [ -n "$pod" ] || continue
    cmd="$(awk -v p="$pod" '$1 == p { sub(/^[^ ]+ /, ""); print; exit }' "$HAKIT_EVENT_DIR/procs.cmd")"
    out="$(jq -c --arg p "$pod" --argjson n "$np" --arg c "$cmd" '. + [{pod: $p, pid: $n, cmdline: $c}]' <<<"$out")"
  done < <(hk_state procs)
  echo "$out"
}
