# shellcheck shell=bash
# Pod and node fault mechanisms of the base incidents, applied from the kind
# node that hosts the pod (kind node name == its docker container name), so
# they need nothing in the pod's image and no capability on the pod:
#
#   pf_freeze / pf_thaw          cgroup v2 freeze of the whole pod (its pod-level
#                                cgroup: every container stops, sockets stay open)
#   pf_freeze_container / pf_thaw_containers  cgroup v2 freeze of one container
#                                of the pod, the others running on; the thaw
#                                undoes it on every container
#   pf_reject_tcp / pf_unreject  TCP RST to new connections on a port, in the
#                                pod's netns; the kubelet's probes still pass
#   pf_delay / pf_loss / pf_undelay  netem on the pod's eth0 (egress)
#   pf_netem / pf_netem_port     any netem spec on the pod's eth0, on every
#                                packet or on one port's packets only
#   pf_container_cgroup          the cgroup v2 directory of one container
#   pf_node_stop / pf_node_start / pf_node_wait_ready  the kind node, a machine loss
#   pf_node_flag_ip / pf_node_keep_ip / pf_node_pin_ip  its kubelet address across it
#   pf_pod_residue               every pod fault still applied, one word each
#
# Every function fails (non-zero, the reason on stderr) when it cannot do or
# read what it states; none takes an error for an answer. A network fault is
# applied and undone through the pod's sandbox netns, which outlives any
# restart of its containers. Callers provide NS and a context-pinned kubectl.

PF_REJECT_TAG="${PF_REJECT_TAG:-hakit-reject}"

pf_err() { echo "pod-faults: $*" >&2; return 1; }

pf_pod_node() { # pod
  local n
  n="$(kubectl -n "$NS" get pod "$1" -o jsonpath='{.spec.nodeName}')" || return 1
  [ -n "$n" ] || { pf_err "$1 has no node"; return 1; }
  echo "$n"
}
pf_node_ip() { # node
  local ip
  ip="$(kubectl get node "$1" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')" || return 1
  [ -n "$ip" ] || { pf_err "$1 has no InternalIP"; return 1; }
  echo "$ip"
}

# Sandbox handles pf_pin_sandbox resolved ahead of a fault's writes, by pod:
# pf_pod_sandbox answers from them with no lookup until pf_unpin_sandboxes.
declare -gA PF_PINNED_SANDBOX=()
pf_pin_sandbox() { # pod
  local h
  h="$(pf_pod_sandbox "$1")" || return 1
  PF_PINNED_SANDBOX[$1]="$h"
}
pf_unpin_sandboxes() { PF_PINNED_SANDBOX=(); }

# "<node> <pid>" of the pod's sandbox, the pid as the node sees it.
pf_pod_sandbox() { # pod
  local node uid sb pid
  if [ -n "${PF_PINNED_SANDBOX[$1]:-}" ]; then echo "${PF_PINNED_SANDBOX[$1]}"; return 0; fi
  node="$(pf_pod_node "$1")" || return 1
  uid="$(kubectl -n "$NS" get pod "$1" -o jsonpath='{.metadata.uid}')" || return 1
  sb="$(docker exec "$node" crictl pods --label "io.kubernetes.pod.uid=$uid" --state ready -q)" || return 1
  sb="${sb%%$'\n'*}"
  [ -n "$sb" ] || { pf_err "no ready sandbox for $1"; return 1; }
  pid="$(docker exec "$node" crictl inspectp --output go-template --template '{{.info.pid}}' "$sb")" || return 1
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || { pf_err "no sandbox pid for $1: '$pid'"; return 1; }
  echo "$node $pid"
}

# Run a command in the pod's network namespace, from its node.
pf_netns() { # pod command…
  local h
  h="$(pf_pod_sandbox "$1")" || return 1
  shift
  docker exec "${h% *}" nsenter -t "${h#* }" -n -- "$@"
}

# "<node> <dir>": the pod-level cgroup v2 directory on its node (the parent of
# the sandbox's own cgroup, holding every container of the pod).
pf_pod_cgroup() { # pod
  local h node rel
  h="$(pf_pod_sandbox "$1")" || return 1
  node="${h% *}"
  rel="$(docker exec "$node" cat "/proc/${h#* }/cgroup")" || return 1
  rel="$(awk -F: '$1 == "0" { print $3; exit }' <<<"$rel")"
  [ -n "$rel" ] || { pf_err "no cgroup v2 path for $1"; return 1; }
  echo "$node /sys/fs/cgroup${rel%/*}"
}

pf_set_freeze() { # pod 0|1
  local cg now
  cg="$(pf_pod_cgroup "$1")" || return 1
  docker exec "${cg% *}" sh -c "echo $2 > '${cg#* }/cgroup.freeze'" || return 1
  now="$(docker exec "${cg% *}" cat "${cg#* }/cgroup.freeze")" || return 1
  [ "$now" = "$2" ] || { pf_err "cgroup.freeze of $1 reads '$now' after writing $2"; return 1; }
}
pf_freeze() { pf_set_freeze "$1" 1; }
pf_thaw() { pf_set_freeze "$1" 0; }

# "<node> <dir>": the cgroup v2 directory of the pod's running container
# named `container`, on its node.
pf_container_cgroup() { # pod container
  local node uid id pid rel
  node="$(pf_pod_node "$1")" || return 1
  uid="$(kubectl -n "$NS" get pod "$1" -o jsonpath='{.metadata.uid}')" || return 1
  id="$(docker exec "$node" crictl ps --label "io.kubernetes.pod.uid=$uid" --name "^$2\$" --state running -q)" || return 1
  id="${id%%$'\n'*}"
  [ -n "$id" ] || { pf_err "no running container $2 in $1"; return 1; }
  pid="$(docker exec "$node" crictl inspect --output go-template --template '{{.info.pid}}' "$id")" || return 1
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || { pf_err "no pid for $2 of $1: '$pid'"; return 1; }
  rel="$(docker exec "$node" cat "/proc/$pid/cgroup")" || return 1
  rel="$(awk -F: '$1 == "0" { print $3; exit }' <<<"$rel")"
  [ -n "$rel" ] || { pf_err "no cgroup v2 path for $2 of $1"; return 1; }
  echo "$node /sys/fs/cgroup$rel"
}

# Freeze the cgroup of the pod's container named `container` and prove it.
pf_freeze_container() { # pod container
  local cg node dir now
  cg="$(pf_container_cgroup "$1" "$2")" || return 1
  node="${cg% *}" dir="${cg#* }"
  docker exec "$node" sh -c "echo 1 > '$dir/cgroup.freeze'" || return 1
  now="$(docker exec "$node" cat "$dir/cgroup.freeze")" || return 1
  [ "$now" = 1 ] || { pf_err "cgroup.freeze of $2 in $1 reads '$now' after writing 1"; return 1; }
}

# Thaw every container cgroup of the pod that reads frozen.
pf_thaw_containers() { # pod
  local cg
  cg="$(pf_pod_cgroup "$1")" || return 1
  docker exec "${cg% *}" sh -c "for f in '${cg#* }'/*/cgroup.freeze; do [ \"\$(cat \"\$f\")\" = 0 ] || echo 0 > \"\$f\"; done"
}

# The kubelet probes a pod from its node through the pod's default gateway, so
# the node's own addresses stay accepted and the pod stays Ready.
pf_reject_tcp() { # pod port
  local ip routes gw src
  ip="$(pf_node_ip "$(pf_pod_node "$1")")" || return 1
  routes="$(pf_netns "$1" ip -4 route show default)" || return 1
  gw="$(awk '{ print $3; exit }' <<<"$routes")"
  pf_netns "$1" iptables -I INPUT -p tcp --dport "$2" \
    -m comment --comment "$PF_REJECT_TAG" -j REJECT --reject-with tcp-reset || return 1
  for src in "$ip" $gw; do
    pf_netns "$1" iptables -I INPUT -p tcp --dport "$2" -s "$src" \
      -m comment --comment "$PF_REJECT_TAG" -j ACCEPT || return 1
  done
}
# Delete every rule pf_reject_tcp added.
pf_unreject() { # pod
  local rules rule
  while :; do
    rules="$(pf_netns "$1" iptables -S INPUT)" || return 1
    rule="$(awk -v t="$PF_REJECT_TAG" 'index($0, t) { print; exit }' <<<"$rules")"
    [ -n "$rule" ] || return 0
    # shellcheck disable=SC2086  # the rule's own words
    pf_netns "$1" iptables ${rule/#-A/-D} || return 1
  done
}

# Drop every packet from `ips` arriving in the pod's netns: a set of peers
# gone silent for this pod alone. pf_unreject deletes the rules.
pf_drop_from() { # pod ip…
  local pod="$1" ip
  shift
  for ip in "$@"; do
    pf_netns "$pod" iptables -I INPUT -s "$ip/32" -m comment --comment "$PF_REJECT_TAG" -j DROP || return 1
  done
}

pf_delay() { pf_netns "$1" tc qdisc replace dev eth0 root netem delay "${2}ms"; } # pod ms
pf_loss() { pf_netns "$1" tc qdisc replace dev eth0 root netem loss "${2}%"; }    # pod pct
# A netem of any spec (`delay 50ms 20ms distribution normal`, `loss 2%`, …)
# on every packet the pod sends.
pf_netem() { # pod netem-args…
  local pod="$1"
  shift
  pf_netns "$pod" tc qdisc replace dev eth0 root netem "$@"
}
# The same on the packets of one port only, from or to it (`tcp`, `udp` or
# `any` of both), every other packet untouched: a prio qdisc whose fourth band
# carries the netem, and u32 filters steering the port's packets to it. On a
# client, its requests to a server port; on a server, its answers. The tree,
# its filters and then the netem go in one exec, so both directions of the
# port are delayed from the same instant.
pf_netem_port() { # pod port proto netem-args…
  local pod="$1" port="$2" protos dir p prio=1 tree
  case "$3" in
    tcp) protos=(6) ;;
    udp) protos=(17) ;;
    any) protos=(6 17) ;;
    *) pf_err "protocol '$3' is none of tcp, udp, any"; return 1 ;;
  esac
  [[ "$port" =~ ^[0-9]+$ ]] || { pf_err "port '$port' is not a number"; return 1; }
  shift 3
  tree="tc qdisc replace dev eth0 root handle 1: prio bands 4 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1"
  for p in "${protos[@]}"; do
    for dir in sport dport; do
      tree+=" && tc filter add dev eth0 parent 1: protocol ip prio $prio u32"
      tree+=" match ip protocol $p 0xff match ip $dir $port 0xffff flowid 1:4"
      prio=$((prio + 1))
    done
  done
  tree+=" && tc qdisc replace dev eth0 parent 1:4 handle 40: netem$(printf ' %q' "$@")"
  pf_netns "$pod" sh -c "$tree"
}
# Whether a `tc qdisc show` lists a netem anywhere, or the prio root
# pf_netem_port lays before its netem (what a failed install leaves).
pf_netem_left() { # qdisc-show-output
  grep -q netem <<<"$1" || grep -q '^qdisc prio 1: root .*bands 4 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1' <<<"$1"
}

# Remove the root qdisc when it carries a netem anywhere (a netem root or a
# prio tree holding one) or is pf_netem_port's prio root, then prove neither
# is left.
pf_undelay() { # pod
  local q
  q="$(pf_netns "$1" tc qdisc show dev eth0)" || return 1
  if pf_netem_left "$q"; then
    pf_netns "$1" tc qdisc del dev eth0 root || return 1
    q="$(pf_netns "$1" tc qdisc show dev eth0)" || return 1
    if pf_netem_left "$q"; then pf_err "netem still on $1 after its removal"; return 1; fi
  fi
}

# Every pod fault still applied to the pod, one word each (netem, a port's
# prio root included; reject; frozen: the pod's cgroup or one of its
# containers'); fails when any of its state cannot be read.
pf_pod_residue() { # pod
  local q r cg f c
  q="$(pf_netns "$1" tc qdisc show dev eth0)" || return 1
  r="$(pf_netns "$1" iptables -S INPUT)" || return 1
  cg="$(pf_pod_cgroup "$1")" || return 1
  f="$(docker exec "${cg% *}" cat "${cg#* }/cgroup.freeze")" || return 1
  c="$(docker exec "${cg% *}" sh -c "cat '${cg#* }'/*/cgroup.freeze")" || return 1
  if pf_netem_left "$q"; then echo netem; fi
  if grep -q -- "$PF_REJECT_TAG" <<<"$r"; then echo reject; fi
  if [ "$f" != 0 ] || grep -qv '^0$' <<<"$c"; then echo frozen; fi
}

pf_node_stop() { docker stop -t 0 "$1" >/dev/null; } # node
pf_node_start() { docker start "$1" >/dev/null; }   # node
# Wait until the API server sees the node Ready.
pf_node_wait_ready() { kubectl wait --for=condition=Ready "node/$1" --timeout="${2}s" >&2; } # node timeout_s

# A kind node's kubelet address: the --node-ip of its kubeadm flags.
PF_KUBELET_FLAGS=/var/lib/kubelet/kubeadm-flags.env
pf_node_flag_ip() { # node
  local ip
  ip="$(docker exec "$1" sed -n 's/.*--node-ip=\([^ "]*\).*/\1/p' "$PF_KUBELET_FLAGS")" || return 1
  [ -n "$ip" ] || { pf_err "$1: its kubelet flags name no --node-ip"; return 1; }
  echo "$ip"
}
# A kind node's start rewrites its kubelet address from the one it recorded
# (/kind/old-ipv4) to the first its hostname resolves to, which on a node on
# two networks can be the other network's; with no record it rewrites nothing.
pf_node_keep_ip() { docker exec "$1" rm -f /kind/old-ipv4; } # node
# Set the kubelet address to ip and restart the kubelet.
pf_node_pin_ip() { # node ip
  docker exec "$1" sed -i "s/--node-ip=[^ \"]*/--node-ip=$2/" "$PF_KUBELET_FLAGS" || return 1
  docker exec "$1" systemctl restart kubelet
}
# Wait until the node's kubelet runs: its start's rewrites are done by then.
pf_node_wait_kubelet() { # node timeout_s
  local deadline=$(($(date +%s) + $2))
  until docker exec "$1" systemctl is-active --quiet kubelet 2>/dev/null; do
    [ "$(date +%s)" -lt "$deadline" ] || { pf_err "$1: its kubelet is not active within ${2}s"; return 1; }
    sleep 1
  done
}
# Wait until the API server reads the node's InternalIP as ip.
pf_node_wait_ip() { # node ip timeout_s
  local deadline=$(($(date +%s) + $3)) have
  until have="$(pf_node_ip "$1" 2>/dev/null)" && [ "$have" = "$2" ]; do
    [ "$(date +%s)" -lt "$deadline" ] || { pf_err "$1 reads InternalIP '${have:-}', not $2, after ${3}s"; return 1; }
    sleep 1
  done
}
