# shellcheck shell=bash
# The routes of the front proxy's VIPs (sourced after incident.sh). Every node
# whose proxy can serve announces both VIPs to the lab's router, which routes
# each over the node of the lowest rank (ADR-0084): the router's BGP table says
# which nodes are in, the host's table which one carries the traffic. The
# internal VIP is reached over a node's internal address, the external VIP over
# its address on the callers' docker network. Every read checks itself: a
# failed read is no answer.
#
# Params read: HAKIT_PARAM_INTERNAL_VIP, HAKIT_PARAM_EXTERNAL_VIP,
# HAKIT_PARAM_NETWORK (the callers' docker network); HK_ROUTE_POLL_MS (100)
# is the polling period of a wait, TOR_NAME (sip-tor) the router's container.

# The addresses of the nodes that announce `vip`, sorted, one a line; nothing
# when none does.
hk_announcing() { # vip
  local json
  json="$(docker exec "${TOR_NAME:-sip-tor}" vtysh -c "show bgp ipv4 unicast $1/32 json")" || return 1
  jq -r '.paths[]? | select(.valid) | .nexthops[0].ip' <<<"${json:-{\}}" | sort
}

# The next hops of `vip` in the host's table, sorted, one a line: the node that
# carries its traffic, nothing when the VIP has no route of its own.
hk_next_hops() { # vip
  local json
  json="$(ip -j route show "$1/32")" || return 1
  jq -r '.[] | (.gateway // empty), (.nexthops[]?.gateway // empty)' <<<"${json:-[]}" | sort
}

# hk_pick_targets for front proxies: `one` is the proxy that carries the
# internal VIP's traffic. Refuses when that is not exactly one live proxy: a
# fault on the idle one would touch no call.
hk_pick_proxies() {
  local serving live pod uid node addr found=""
  hk_pick_targets
  [ "$HAKIT_TARGET_PICK" != all ] || return 0
  serving="$(hk_next_hops "$HAKIT_PARAM_INTERNAL_VIP")" || hk_die "the next hops of $HAKIT_PARAM_INTERNAL_VIP cannot be read"
  live="$(hk_live_pods)" || hk_die "the pods of $HAKIT_TARGET_SELECTOR cannot be read"
  while read -r pod uid node; do
    [ -n "$pod" ] || continue
    addr="$(hk_plane_addr "$node" "$HAKIT_PARAM_INTERNAL_VIP")" || hk_die "the address of $node cannot be read"
    if [ "$addr" = "$serving" ]; then found="$pod $uid $node"; fi
  done <<<"$live"
  [ -n "$found" ] || hk_die "no single live proxy carries $HAKIT_PARAM_INTERNAL_VIP: its next hops are '$(xargs <<<"$serving")'"
  echo "$found" > "$HAKIT_EVENT_DIR/targets"
}

# The node of `nodes` that carries the traffic once every worker is seen: the
# first in the proxies' ordered list (PROXY_RANK_NODES) among them. Nothing
# where the proxies rank no route.
hk_preferred_node() { # selector node…
  local order node
  order="$(kubectl -n "$NS" get pods -l "$1" -o jsonpath='{.items[0].spec.containers[*].env[?(@.name=="PROXY_RANK_NODES")].value}')" || return 1
  for node in ${order//,/ }; do
    if grep -qxF "$node" < <(printf '%s\n' "${@:2}"); then echo "$node"; return 0; fi
  done
  [ -z "$order" ] || { echo "route: none of ${*:2} is in the proxies' list $order" >&2; return 1; }
}

# The node's address on the plane of `vip`: its InternalIP for the internal
# VIP, its address on the callers' network for the external one.
hk_plane_addr() { # node vip
  local ip
  if [ "$2" = "$HAKIT_PARAM_INTERNAL_VIP" ]; then
    pf_node_ip "$1"
  else
    ip="$(docker inspect -f "{{with index .NetworkSettings.Networks \"$HAKIT_PARAM_NETWORK\"}}{{.IPAddress}}{{end}}" "$1")" || return 1
    [ -n "$ip" ] || { echo "route: $1 has no address on $HAKIT_PARAM_NETWORK" >&2; return 1; }
    echo "$ip"
  fi
}

# "vip addr" a line: each node's address on each VIP's plane.
hk_route_pairs() { # node…
  local node vip addr
  for node in "$@"; do
    for vip in "$HAKIT_PARAM_INTERNAL_VIP" "$HAKIT_PARAM_EXTERNAL_VIP"; do
      addr="$(hk_plane_addr "$node" "$vip")" || return 1
      echo "$vip $addr"
    done
  done
}

# Whether the node at `addr` announces `vip` now.
hk_announced_by() { # vip addr
  local nodes
  nodes="$(hk_announcing "$1")" || return 2
  grep -qxF "$2" <<<"$nodes"
}

# Wait until every "vip addr" pair of `pairs` is gone (`want` absent) or
# present (`want` present), at most `timeout_s`. Prints one JSON object
# {"<vip> <addr>": ms after `since_ms`} with the instant each pair turned;
# fails naming the pairs that never did.
hk_route_wait() { # want since_ms timeout_s pairs
  local want="$1" since="$2" deadline pairs="$4" vip addr rc now out="{}" left
  deadline=$(( $(hk_now_ms) + $3 * 1000 ))
  while :; do
    left=""
    while read -r vip addr; do
      [ -n "$vip" ] || continue
      jq -e --arg k "$vip $addr" 'has($k)' <<<"$out" >/dev/null && continue
      hk_announced_by "$vip" "$addr" && rc=0 || rc=$?
      [ "$rc" -le 1 ] || return 1
      now="$(hk_now_ms)"
      if { [ "$want" = absent ] && [ "$rc" -eq 1 ]; } || { [ "$want" = present ] && [ "$rc" -eq 0 ]; }; then
        out="$(jq -c --arg k "$vip $addr" --argjson ms $(( now - since )) '. + {($k): $ms}' <<<"$out")"
      else
        left="$left$vip via $addr; "
      fi
    done <<<"$pairs"
    [ -n "$left" ] || { echo "$out"; return 0; }
    [ "$(hk_now_ms)" -lt "$deadline" ] || { echo "route: still not $want after ${3}s: $left" >&2; return 1; }
    sleep "$(awk -v ms="${HK_ROUTE_POLL_MS:-100}" 'BEGIN { printf "%.3f", ms / 1000 }')"
  done
}

# Exit 75 (not yet) unless every VIP is announced by exactly the nodes of the
# live pods of `selector`, each `faulted` node among them, and routed over the
# preferred one alone. A node whose proxy is not Ready yet is not live, and its
# peer's announcement alone would pass for the recovery. Prints {"<vip>": [their addresses]}.
hk_probe_routed_over_live() { # selector [faulted node…]
  local live live_nodes=() node vip want have addr preferred out="{}"
  live="$(hk_live_pods "$1")" || exit "$HK_NOT_YET"
  for node in "${@:2}"; do
    awk -v n="$node" '$3 == n { found = 1 } END { exit !found }' <<<"$live" || exit "$HK_NOT_YET"
  done
  while read -r _ _ node; do
    if [ -n "$node" ]; then live_nodes+=("$node"); fi
  done <<<"$live"
  [ "${#live_nodes[@]}" -gt 0 ] || exit "$HK_NOT_YET"
  preferred="$(hk_preferred_node "$1" "${live_nodes[@]}")" || exit "$HK_NOT_YET"
  for vip in "$HAKIT_PARAM_INTERNAL_VIP" "$HAKIT_PARAM_EXTERNAL_VIP"; do
    want=""
    for node in "${live_nodes[@]}"; do
      addr="$(hk_plane_addr "$node" "$vip")" || exit "$HK_NOT_YET"
      want="$want$addr"$'\n'
    done
    want="$(sort <<<"$want" | awk NF)"
    have="$(hk_announcing "$vip")" || exit "$HK_NOT_YET"
    [ "$have" = "$want" ] || exit "$HK_NOT_YET"
    if [ -n "$preferred" ]; then
      addr="$(hk_plane_addr "$preferred" "$vip")" || exit "$HK_NOT_YET"
      have="$(hk_next_hops "$vip")" || exit "$HK_NOT_YET"
      [ "$have" = "$addr" ] || exit "$HK_NOT_YET"
      have="$want"
    fi
    out="$(jq -c --arg v "$vip" --arg h "$have" '. + {($v): ($h | split("\n"))}' <<<"$out")"
  done
  echo "$out"
}
