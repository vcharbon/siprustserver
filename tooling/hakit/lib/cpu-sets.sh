# shellcheck shell=bash
# The CPU set a CPU fault confines its target to (sourced after incident.sh):
# whole cores (a CPU with its hyper-thread siblings) taken from the node's
# highest CPUs down, past the CPUs an earlier target of the event took, so two
# targets never share a CPU, and always leaving one CPU of the node outside
# every set. On kind every node lists the host's CPUs, so the sets are host
# CPUs and the rest of the host keeps the others.

# The node shell of one target's fault (args: pod cgroup dir, set, workers,
# nice, max_s): the cgroup's cpuset.cpus set to the set, `workers` busy loops
# pinned to it, each under its own timeout; on TERM (its stop, or the
# `timeout` it runs under) or once every loop ended, the loops are killed and
# the prior cpuset put back, unless the cgroup is gone with its pod.
# shellcheck disable=SC2034  # read by the incidents that source this file
read -r -d '' CS_HOG <<'SH' || true
dir="$1"; set="$2"; n="$3"; nice="$4"; max="$5"; pids=""
prior=$(cat "$dir/cpuset.cpus") || exit 1
undo() { kill $pids 2>/dev/null; [ ! -d "$dir" ] || echo "$prior" > "$dir/cpuset.cpus"; exit 0; }
trap undo TERM INT
echo "$set" > "$dir/cpuset.cpus" || exit 1
i=0
while [ "$i" -lt "$n" ]; do
  nice -n "$nice" timeout "$max" taskset -c "$set" sh -c 'while :; do :; done' &
  pids="$pids $!"
  i=$((i + 1))
done
wait
undo
SH

# The node shell (args: set, pod cgroup dir) that succeeds when the pod's
# cgroup and every cgroup under it (its containers') run on the set.
# shellcheck disable=SC2016,SC2034  # expanded by the node's shell; read by the incidents that source this file
CS_CONFINED='set="$1"; for f in "$2/cpuset.cpus.effective" "$2"/*/cpuset.cpus.effective; do
    [ "$(cat "$f")" = "$set" ] || exit 1
  done'

# The node shell (args: pod cgroup dir, prior cpuset) that puts the prior
# cpuset back and succeeds when it reads back; a cgroup gone with its pod has
# none to restore.
# shellcheck disable=SC2016,SC2034  # expanded by the node's shell; read by the incidents that source this file
CS_RESTORE='d="$1"; p="$2"; [ -d "$d" ] || exit 0
  [ "$(cat "$d/cpuset.cpus")" = "$p" ] || echo "$p" > "$d/cpuset.cpus"
  [ "$(cat "$d/cpuset.cpus")" = "$p" ]'

# The CPUs of a list ("0-3,8,10-11"), one per line.
cs_expand() { # list
  tr ',' '\n' <<<"$1" | awk -F- 'NF == 2 { for (i = $1; i <= $2; i++) print i; next } NF == 1 && $1 != "" { print $1 }'
}

# The node's layout: one "cpu siblings" line per CPU its root cgroup allows.
# shellcheck disable=SC2016  # expanded by the node's shell
cs_layout() { # node
  docker exec "$1" sh -c 'for c in $(tr , "\n" < /sys/fs/cgroup/cpuset.cpus.effective | awk -F- "NF == 2 { for (i = \$1; i <= \$2; i++) print i; next } { print \$1 }"); do
      s=$(cat "/sys/devices/system/cpu/cpu$c/topology/thread_siblings_list" 2>/dev/null) || s=$c
      echo "$c $s"
    done'
}

# `k` CPUs or more of whole cores from the layout on stdin, none of `taken`
# (CPUs, space-separated), as the kernel lists a set (cs_ranges). Fails when the
# cores left cannot give `k` CPUs and still leave one of the node outside.
cs_pick() { # k taken
  local k="$1" taken=" $2 " layout cpu sib core c all chosen=() n=0 ok
  layout="$(cat)"
  all="$(awk '{ print $1 }' <<<"$layout" | sort -n | tr '\n' ' ')"
  while read -r core; do
    [ -n "$core" ] && [ "$n" -lt "$k" ] || continue
    ok=1
    for c in $(cs_expand "$core"); do
      case " $all " in *" $c "*) ;; *) ok=0 ;; esac
      case "$taken" in *" $c "*) ok=0 ;; esac
    done
    [ "$ok" = 1 ] || continue
    for c in $(cs_expand "$core"); do chosen+=("$c"); n=$((n + 1)); done
  done < <(while read -r cpu sib; do
    [ -n "$cpu" ] || continue
    echo "$(cs_expand "$sib" | sort -n | tail -n 1) $sib"
  done <<<"$layout" | sort -u | sort -k1,1nr | awk '{ print $2 }')
  [ "$n" -ge "$k" ] || { echo "cpu-sets: no $k CPUs of whole cores left on the node" >&2; return 1; }
  local used
  used=$(( $(wc -w <<<"$2") + n ))
  [ "$used" -lt "$(wc -w <<<"$all")" ] || { echo "cpu-sets: $k CPUs would leave none of the node outside the sets" >&2; return 1; }
  printf '%s\n' "${chosen[@]}" | sort -n | cs_ranges
}

# CPUs on stdin, one per line in ascending order, as the kernel lists a set:
# runs as ranges ("2-3,6-7"), a lone CPU alone.
cs_ranges() {
  awk 'function out() { s = s (s == "" ? "" : ",") (a == b ? a : a "-" b) }
    NR == 1 { a = b = $1; next } $1 == b + 1 { b = $1; next } { out(); a = b = $1 }
    END { if (NR) out(); print s }'
}

# The CPUs a pod requests, its containers' requests summed and rounded up;
# fails when it requests none.
cs_request() { # pod
  local q
  q="$(kubectl -n "$NS" get pod "$1" -o json)" || return 1
  q="$(jq -r '[.spec.containers[].resources.requests.cpu // empty
      | if endswith("m") then (.[:-1] | tonumber) / 1000 else tonumber end] | add // 0 | ceil' <<<"$q")" || return 1
  [ "$q" -gt 0 ] || { echo "cpu-sets: $1 requests no CPU" >&2; return 1; }
  echo "$q"
}
