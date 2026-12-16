# shellcheck shell=bash
# A fault repeated on a node for the event's hold (sourced after incident.sh):
# a shell loop started detached on the target's kind node (`docker exec -d`),
# so its period does not ride on a kubectl or docker round trip, under
# `timeout` so a loop whose heal never runs ends by itself. Its pid file on the
# node names it: "pid starttime", the start time read from /proc as proc.sh
# reads it, so a pid another process took since the loop ended is never the
# loop's. The event directory's `loops` lists "node pidfile" a loop.

# The pid file of the event's loop `tag` on its node.
hk_loop_pidfile() { # tag
  echo "/run/hakit-loop-${HAKIT_RUN}-${HAKIT_EVENT}-$1.pid"
}

# The node shell's `loop` function: the pid the pid file $1 names while that
# process is the loop it recorded (same start time), and fails otherwise.
# shellcheck disable=SC2016  # expanded by the node's shell
HK_LOOP_PID='loop() {
    read -r p t 2>/dev/null < "$1" || return 1
    s=$(sed -e "s/^.*) //" "/proc/$p/stat" 2>/dev/null) || return 1
    [ -n "$t" ] && [ "$(echo "$s" | awk "{ print \$20 }")" = "$t" ] || return 1
    echo "$p"
  }
'

# Start `script` (sh, its arguments after it) on `node` for at most max_s
# seconds and prove it running. The script runs in its own shell: a
# `trap ... TERM` in it is how it undoes its fault when stopped.
hk_loop_start() { # node tag max_s script [args…]
  local node="$1" pf max="$3" script="$4" i
  pf="$(hk_loop_pidfile "$2")"
  shift 4
  # shellcheck disable=SC2016  # expanded by the node's shell
  docker exec -d "$node" sh -c 'echo "$$ $(sed -e "s/^.*) //" /proc/$$/stat | awk "{ print \$20 }")" > "$1"; shift; exec timeout "$@"' \
    _ "$pf" "$max" sh -c "$script" _ "$@" || return 1
  echo "$node $pf" >> "$HAKIT_EVENT_DIR/loops"
  for i in $(seq 1 50); do
    if docker exec "$node" sh -c "${HK_LOOP_PID}"'loop "$1" > /dev/null' _ "$pf" 2>/dev/null; then
      return 0
    fi
    [ "$i" -eq 50 ] || sleep 0.1
  done
  pf_err "the loop $pf did not start on $node"
}

# Whether any loop of the event still runs (fails when a node cannot be read).
hk_loops_running() {
  local node pf out n=0
  while read -r node pf; do
    [ -n "$node" ] || continue
    out="$(docker exec "$node" sh -c "${HK_LOOP_PID}"'if loop "$1" > /dev/null; then echo running; else echo gone; fi' _ "$pf")" || return 1
    [ "$out" != running ] || n=$((n + 1))
  done < <(hk_state loops)
  echo "$n"
}

# Stop every loop of the event (TERM to its `timeout`, which passes it on),
# wait until each is gone, up to wait_s, and remove its pid file; a loop
# already ended is not signalled, whatever process holds its pid now.
# Idempotent.
hk_loops_stop() { # wait_s
  local node pf
  while read -r node pf; do
    [ -n "$node" ] || continue
    # shellcheck disable=SC2016  # expanded by the node's shell
    docker exec "$node" sh -c "${HK_LOOP_PID}"'p=$(loop "$1") || { rm -f "$1"; exit 0; }
      kill "$p" 2>/dev/null || true
      i=0
      while loop "$1" > /dev/null; do
        i=$((i + 1)); [ "$i" -le "$(($2 * 10))" ] || { echo "loop $p still runs after $2 s" >&2; exit 1; }
        sleep 0.1
      done
      rm -f "$1"' _ "$pf" "$1" || return 1
  done < <(hk_state loops)
}

# Milliseconds as the seconds `sleep` takes (0.300).
hk_ms_to_s() { awk -v ms="$1" 'BEGIN { printf "%.3f", ms / 1000 }'; } # ms
