# shellcheck shell=bash
# A RabbitMQ broker's resource limits and alarms, through rabbitmqctl in its
# container (sourced after incident.sh). A limit is kept as rabbitmqctl's
# answer: the memory watermark a fraction (`0.4`) or `{absolute,N}` bytes, the
# disk free limit bytes.

br_ctl() { # pod container args…
  local pod="$1" c="$2"
  shift 2
  kubectl -n "$NS" exec "$pod" -c "$c" -- rabbitmqctl -q "$@"
}

# The container a step acts on: `container`, or the pod's first one.
br_container() { # pod container
  local c="$2"
  if [ -z "$c" ]; then
    c="$(kubectl -n "$NS" get pod "$1" -o jsonpath='{.spec.containers[0].name}')" || return 1
  fi
  [ -n "$c" ] || { echo "broker: $1 names no container" >&2; return 1; }
  echo "$c"
}

# The current limit of a resource, one word.
br_limit() { # pod container memory|disk
  local v
  case "$3" in
    memory) v="$(br_ctl "$1" "$2" eval 'vm_memory_monitor:get_vm_memory_high_watermark().')" || return 1 ;;
    disk) v="$(br_ctl "$1" "$2" eval 'rabbit_disk_monitor:get_disk_free_limit().')" || return 1 ;;
  esac
  v="$(tr -d ' \n' <<<"$v")"
  [[ "$v" =~ ^([0-9.]+|\{absolute,[0-9]+\})$ ]] || { echo "broker: $3 limit of $1 reads '$v'" >&2; return 1; }
  echo "$v"
}

# Set the limit past what the broker holds: memory 1 byte, disk 1 PB free.
br_set_alarm() { # pod container memory|disk
  case "$3" in
    memory) br_ctl "$1" "$2" set_vm_memory_high_watermark absolute 1 ;;
    disk) br_ctl "$1" "$2" set_disk_free_limit 1000000000000000 ;;
  esac
}

# Put back a limit br_limit read.
br_restore() { # pod container memory|disk value
  local n
  case "$3" in
    memory)
      if [[ "$4" =~ ^\{absolute,([0-9]+)\}$ ]]; then
        n="${BASH_REMATCH[1]}"
        br_ctl "$1" "$2" set_vm_memory_high_watermark absolute "$n"
      else
        br_ctl "$1" "$2" set_vm_memory_high_watermark "$4"
      fi ;;
    disk) br_ctl "$1" "$2" set_disk_free_limit "$4" ;;
  esac
}

# Whether a broker's answer to `{node(), rabbit_alarm:get_alarms()}` raises
# its own alarm on a resource: `yes` or `no`. Only an alarm naming the node
# the answer states counts, so a peer's alarm a cluster-wide listing carries
# is never the broker's own. Fails on an answer that states no node.
br_own_alarm_in() { # answer memory|disk
  local out node
  out="$(tr -d ' \n' <<<"$1")"
  node="${out#\{}"
  node="${node%%,*}"
  [[ "$out" == \{*,* && -n "$node" ]] || return 1
  if grep -qF "{resource_limit,$2,$node}" <<<"$out"; then echo yes; else echo no; fi
}

# Wait up to wait_s until the broker's own alarm on a resource is raised
# (`yes`) or cleared (`no`); fails when it never is or the alarms cannot be read.
br_wait_alarm() { # pod container memory|disk yes|no wait_s
  local deadline=$(($(date +%s) + $5)) out has
  while :; do
    out="$(br_ctl "$1" "$2" eval '{node(), rabbit_alarm:get_alarms()}.')" || return 1
    has="$(br_own_alarm_in "$out" "$3")" || { echo "broker: the alarms of $1 read '$out'" >&2; return 1; }
    [ "$has" != "$4" ] || return 0
    [ "$(date +%s)" -lt "$deadline" ] || { echo "broker: $1 alarm $3 is not $4 after $5 s: $out" >&2; return 1; }
    sleep 1
  done
}
