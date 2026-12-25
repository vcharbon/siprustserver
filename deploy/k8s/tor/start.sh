#!/bin/sh
# The lab router's start. `start.sh rules` is for a test: it does all but FRR's start,
# the removal of the VIPs' routes included. FRR leaves its routes in the host's table when it
# stops, and a zebra that finds a VIP's route of an earlier run adopts it as a
# static route at distance 1, which wins over BGP: every route of a VIP that
# frr.conf names a blackhole for is removed before FRR starts.
awk '$1 == "ip" && $2 == "route" && $4 == "blackhole" { print $3 }' /etc/frr/frr.conf | while read -r vip; do
  while ip route del "$vip" 2>/dev/null; do :; done
done
# One policy rule per `! drop from <bridge> to <cidr>` line of frr.conf, those of an
# earlier run removed first. The host holds no route to the cluster's networks, so
# without them such a packet leaves by its uplink. A rule names the bridge it comes in
# on, so what the internal plane or the host itself sends is untouched. A rule refused
# ends the start: the lab never runs without them unsaid.
while ip rule del priority 5060 2>/dev/null; do :; done
awk '$1 == "!" && $2 == "drop" && $3 == "from" { print $4, $6 }' /etc/frr/frr.conf | while read -r bridge cidr; do
  ip rule add priority 5060 iif "$bridge" to "$cidr" blackhole || exit 1
done || exit 1
[ "${1:-}" != rules ] || exit 0
exec /usr/lib/frr/docker-start
