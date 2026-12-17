# shellcheck shell=bash
# The evidence a CPU starvation leaves (sourced after incident.sh), read on a
# target's node in one command: the node's CPU time from /proc/stat (on kind,
# the host's), the pod cgroup's CPU pressure stall and throttled periods, and
# the UDP receive-buffer and input errors of the pod's network namespace.

# One line: "busy total stall_us nr_throttled udp_rcvbuf_errors udp_in_errors"
# ("-" for a value that cannot be read: no PSI, no netns).
read -r -d '' CE_READ <<'SH' || true
c="$1"; p="$2"
set -- $(head -n 1 /proc/stat)
busy=$(( $2 + $3 + $4 + $7 + $8 + $9 )); total=$(( busy + $5 + $6 ))
stall=$(sed -n 's/^some .*total=\([0-9]*\).*/\1/p' "$c/cpu.pressure" 2>/dev/null)
thr=$(sed -n 's/^nr_throttled //p' "$c/cpu.stat" 2>/dev/null)
udp=$(awk '/^Udp:/ { if (h) { print $(i["RcvbufErrors"]), $(i["InErrors"]); exit } for (k = 2; k <= NF; k++) i[$k] = k; h = 1 }' "/proc/$p/net/snmp" 2>/dev/null)
echo "$busy $total ${stall:--} ${thr:--} ${udp:-- -}"
SH

# The evidence of a pod's cgroup and sandbox on its node.
ce_read() { # node cgroup_dir sandbox_pid
  docker exec "$1" sh -c "$CE_READ" _ "$2" "$3"
}

# The JSON of the change between two evidence lines.
ce_delta() { # before after
  jq -nc --arg b "$1" --arg a "$2" '
    def n($s; $i): ($s | split(" ")[$i]) as $v | if $v == "-" or $v == null then null else ($v | tonumber) end;
    def d($i): if n($b; $i) == null or n($a; $i) == null then null else n($a; $i) - n($b; $i) end;
    { node_busy_pct: (if (d(1) // 0) > 0 then ((d(0) * 1000 / d(1)) | floor) / 10 else null end),
      cpu_stall_ms: (if d(2) == null then null else (d(2) / 1000 | floor) end),
      throttled_periods: d(3), udp_rcvbuf_errors: d(4), udp_in_errors: d(5) }'
}
