#!/bin/sh
# The proxy pod's egress-routes container, on the node's network namespace
# (hostNetwork), NET_ADMIN alone. Reads EXTERNAL_INTERFACE, EXTERNAL_NEXT_HOPS
# (space-separated), PERIOD and the NEIGH_* timers from its env; the chart never rewrites this text.
#
# Keeps the external next hops in table 5060, the only table traffic from the
# external VIP uses (vip-loopback.sh, ADR-0056 §11): the kernel drops a gateway
# route when its interface goes, and they return here when it does. A turn writes
# only on a difference, so the route and the entries cached from it are not
# churned. An interface down or gone is the external face's verdict to read, not
# a failure here; with the interface up and an address on it, a third write
# failing in a row exits, so the pod reads not Ready and the node withdraws by the
# slow path.
#
# Keeps the external interface's neighbour timers too: an interface created again
# starts on the kernel's, and a dead next hop then reads failed in about 50 s. They
# are set over netlink, /proc/sys being read-only here; UNRES_QLEN_BYTES becomes the
# whole frames it holds. A refused write is said and tried again, never an exit: the
# routes are what the pod's readiness follows.
trap 'exit 0' TERM INT

# The default routes of the table, one `next-hop@interface` per line.
installed() {
  prev=""
  hop=""
  for word in $(ip -o route show table 5060 default | grep -v '^unreachable'); do
    case "$prev" in
      via) hop="$word" ;;
      dev) echo "$hop@$word" ;;
    esac
    prev="$word"
  done
}

# One frame's charge in the kernel's unresolved queue, a full Ethernet frame with its
# sk_buff and shared info: ntable counts the queue in it.
FRAME_CHARGE=2090
timers="base_reachable $NEIGH_BASE_REACHABLE_TIME_MS retrans $NEIGH_RETRANS_TIME_MS"
timers="$timers delay_probe $((NEIGH_DELAY_FIRST_PROBE_S * 1000)) queue $((UNRES_QLEN_BYTES / FRAME_CHARGE))"
timers="$timers ucast_probes $NEIGH_UCAST_SOLICIT mcast_probes $NEIGH_MCAST_SOLICIT"

# Whether the interface's timers differ from the stated ones; an interface that is
# gone has none to set.
timers_differ() {
  have_timers=" $(ip -o ntable show dev "$EXTERNAL_INTERFACE" name arp_cache 2>/dev/null | tr -s ' \\\t' ' ') "
  [ "$have_timers" != "  " ] || return 1
  set -- $timers
  while [ $# -gt 0 ]; do
    case "$have_timers" in *" $1 $2 "*) ;; *) return 0 ;; esac
    shift 2
  done
  return 1
}

routes=""
for hop in $EXTERNAL_NEXT_HOPS; do
  routes="$routes nexthop via $hop dev $EXTERNAL_INTERFACE"
done
wanted="$(for hop in $EXTERNAL_NEXT_HOPS; do echo "$hop@$EXTERNAL_INTERFACE"; done | sort)"
echo "vip-egress-routes: keeping table 5060 on$routes (period ${PERIOD}s)"

failures=0
err=""
while true; do
  if timers_differ; then
    if err="$(ip ntable change name arp_cache dev "$EXTERNAL_INTERFACE" $timers 2>&1)"; then
      echo "vip-egress-routes: $EXTERNAL_INTERFACE's neighbour timers set: $timers"
    else
      echo "vip-egress-routes: $EXTERNAL_INTERFACE's neighbour timers refused: $err"
    fi
  fi
  have="$(installed | sort)"
  if [ "$have" = "$wanted" ] || [ -z "$(ip -o -4 addr show dev "$EXTERNAL_INTERFACE" up 2>/dev/null)" ]; then
    failures=0
  elif err="$(ip route replace table 5060 default $routes 2>&1)"; then
    failures=0
    echo "vip-egress-routes: table 5060 installed on$routes"
  else
    failures=$((failures + 1))
    echo "vip-egress-routes: write $failures failed: $err"
    [ "$failures" -lt 3 ] || exit 1
  fi
  sleep "$PERIOD" &
  wait $!
done
