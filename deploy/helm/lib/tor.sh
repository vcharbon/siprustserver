# shellcheck shell=bash
# The kind lab's top-of-rack router (deploy/k8s/tor/): FRR in a host-network
# container that outlives the checkout (restart unless-stopped, its
# configuration copied in), peering with the edge nodes' MetalLB speakers on
# both bridges, and the reads of the host's table it installs. Sourced after
# lib/cluster.sh (log, die, the network plan).

TOR_DIR="$K8S_DIR/tor"

# frr.conf.tmpl with every @NAME@ replaced by its net-env value, on stdout.
tor_config() {
  local name text
  text="$(cat "$TOR_DIR/frr.conf.tmpl")"
  for name in TOR_NAME TOR_ASN PROXY_NODE_ASN PROXY_VIP SIPEXT_VIP SIP_GATEWAY SIP_SUBNET \
    SIPEXT_SUBNET SIPEXT_BRIDGE K8S_POD_CIDR K8S_SERVICE_CIDR BFD_INTERVAL_MS BFD_DETECT_MULTIPLIER; do
    text="${text//@$name@/${!name}}"
  done
  case "$text" in *@[A-Z]*@*) die "tor: an @NAME@ of frr.conf.tmpl is left unreplaced" ;; esac
  printf '%s\n' "$text"
}

# The router container, (re)created when absent or when its configuration
# differs from the rendered one; left alone otherwise.
tor_up() {
  local want have dir
  want="$(tor_config)"
  have="$(docker exec "$TOR_NAME" cat /etc/frr/frr.conf 2>/dev/null || true)"
  if [ "$have" = "$want" ] && [ "$(docker inspect -f '{{.State.Running}} {{index .Config.Cmd 0}}' "$TOR_NAME" 2>/dev/null)" = "true /etc/frr/start.sh" ]; then
    log "tor: $TOR_NAME up, configuration unchanged"
    return 0
  fi
  docker image inspect "$TOR_IMAGE" >/dev/null 2>&1 || docker pull "$TOR_IMAGE" >/dev/null
  docker rm -f "$TOR_NAME" >/dev/null 2>&1 || true
  dir="$(mktemp -d "${TMPDIR:-/tmp}/sip-tor.XXXXXX")"
  printf '%s\n' "$want" > "$dir/frr.conf"
  cp "$TOR_DIR/daemons" "$TOR_DIR/vtysh.conf" "$TOR_DIR/start.sh" "$dir/"
  docker create --name "$TOR_NAME" --label "sipext-run=$CLUSTER" \
    --restart unless-stopped --network host --privileged \
    "$TOR_IMAGE" /etc/frr/start.sh >/dev/null
  docker cp "$dir/." "$TOR_NAME:/etc/frr/" >/dev/null
  rm -f "$dir/frr.conf" "$dir/daemons" "$dir/vtysh.conf" "$dir/start.sh"
  rmdir "$dir"
  docker start "$TOR_NAME" >/dev/null
  log "tor: $TOR_NAME up (AS $TOR_ASN, edge nodes AS $PROXY_NODE_ASN, BFD ${BFD_INTERVAL_MS} ms x $BFD_DETECT_MULTIPLIER)"
}

tor_down() { docker rm -f "$TOR_NAME" >/dev/null 2>&1 || true; }

# The next hops of `vip` in the host's table, one address per line, sorted: the
# announcing node of the lowest rank (ADR-0084), several on equal ranks,
# nothing when no node announces it (its blackhole route has no gateway).
tor_next_hops() { # vip
  ip -j route show "$1/32" 2>/dev/null \
    | jq -r '.[] | (.gateway // empty), (.nexthops[]?.gateway // empty)' | sort
}

# The nodes that announce `vip` to the lab router, whatever their rank: one
# address per line, sorted.
tor_announced() { # vip
  docker exec "$TOR_NAME" vtysh -c "show bgp ipv4 unicast $1/32 json" 2>/dev/null \
    | jq -r '.paths[]? | select(.valid) | .nexthops[0].ip' | sort
}

# Wait up to `timeout_s` for `vip` to be routed over, or announced by, exactly
# `want` (sorted, space-separated addresses); fails naming what it read.
tor_wait_next_hops() { tor_wait tor_next_hops "is routed over" "$@"; } # vip want timeout_s
tor_wait_announced() { tor_wait tor_announced "is announced by" "$@"; } # vip want timeout_s

tor_wait() { # read what vip want timeout_s
  local read="$1" what="$2" vip="$3" want="$4" deadline have
  deadline=$(( $(date +%s) + $5 ))
  while :; do
    have="$("$read" "$vip" | tr '\n' ' ' | sed 's/ $//')"
    [ "$have" = "$want" ] && return 0
    [ "$(date +%s)" -lt "$deadline" ] || {
      log "tor: $vip $what '${have:-nothing}', want '$want'"
      return 1
    }
    sleep 1
  done
}
