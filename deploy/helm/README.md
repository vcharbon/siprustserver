# Helm charts

Two charts deploy a cluster:

| Chart | Deploys | Namespace |
|---|---|---|
| `siprust/` | the front proxy pair (one carries the traffic, its VIPs announced by BGP through MetalLB, dual-faced), the B2BUA worker pool and its ingress NetworkPolicy, the call limiter, the CDR broker and consumer, and on kind the `masq-exempt` DaemonSet | `sip-test` on the lab |
| `siprust-observability/` | the in-cluster collectors: vmagent, kube-state-metrics, node-exporter, fluent-bit, writing to a VictoriaMetrics / VictoriaLogs pair outside the cluster | `observability` |

The stores and Grafana stay outside the cluster (`deploy/observability/stack`,
docker compose), so their history survives a cluster teardown. Every bring-up
installs both releases: a cluster never runs unobserved.

## Values

Each chart's `values.yaml` documents every key and `values.schema.json` refuses
an unknown key or a wrongly typed value. The defaults leave every runner knob
at the runner's own default and schedule on any node, the workers spread
softly across nodes. `values-kind.yaml` is the kind lab: the docker bridges
`deploy/k8s/lib/net-env.sh` lays out (the check asserts the two agree), the
`tier` node placement of `deploy/k8s/cluster.yaml` with one worker per app
node, the lab's runner env (socket buffers, keepalive, limiter, drain,
heap profiling, the loadgen relay header, the stress limiter), replication on,
traces exported with the trace header trusted, and `masq-exempt`.

The SUT chart requires its network (`network.proxyVip`, `externalVip`,
`externalInterface`, `externalNextHops`, and `externalSubnet` for `masq-exempt`) and,
with the workers' NetworkPolicy on, `worker.networkPolicy.proxyNodeCidrs`
while the proxy is enabled; the collectors chart requires `hostStack.address` and
`clusterName`. A top-level `enabled` in each chart serves a parent's
`condition:`.

Object names are fixed (`b2bua-worker`, `sip-front-proxy`, `call-limiter`,
`rabbitmq`, `cdr-consumer`, `masq-exempt`; the collectors by their component
name, their ClusterRoles and bindings prefixed by the release namespace) and
every pod carries `app: <name>`, which the HA tooling's incidents select by:
one SUT release per namespace.

## Extending the SUT chart from a product chart

A product chart depends on `siprust` and sets, per component (`worker`,
`proxy`, `callLimiter`, `cdr.consumer`):

- `image` (repository, tag, pullPolicy over the default `image`) and `command`
  / `args`: its own runner;
- `env`: plain env by name over what the chart derives (a name there wins),
  string values rendered through `tpl` (`{{ .Release.Namespace }}` works); a
  number goes in with `--set-string`. A null in user-supplied values (`-f`,
  `--set`) removes an env; a parent chart's own `values.yaml` cannot remove a
  subchart default (Helm keeps it), it overrides it;
- `extraEnv`: EnvVar entries appended (`valueFrom` and the like);
- `extraContainers`, `extraVolumes`, `extraVolumeMounts` (and
  `extraInitContainers` on the worker and the proxy): sidecars;
- on the worker and the proxy, `extraPorts`, `podSecurityContext`, `sysctls`,
  `priorityClassName`; on the worker and the call limiter, the container's
  `securityContext`;
- `resources`, `nodeSelector`, `tolerations`, `podAnnotations` (over the
  chart's `prometheus.io/*`, key by key), `podLabels` (never `app`); the worker
  also `affinity` and `topologySpreadConstraints`;
- `enabled` on the worker, the proxy, the call limiter, the CDR chain
  (`cdr.enabled`) and the consumer (`cdr.consumer.enabled`).

A component on the external plane, such as a media relay, is a sidecar of the
proxy pod: it shares the edge node's network (hostNetwork) and the proxy's
fate.

## The worker Service

The chart keeps the worker Service `b2bua-worker` (`helm.sh/resource-policy: keep`):
`helm uninstall`, or an upgrade or rollback that would delete it, leaves it in place.
Its endpoint list is the workers' membership, and its deletion empties every slice at
once (ADR-0031 D6). A reinstall under the same release name adopts it; another release
in the namespace needs it deleted first (`kubectl delete service b2bua-worker`).

## Removing the chart from a proxy node

A pod stop removes nothing from its node, so the routes hold through a restart (ADR-0056 §7, §11).
After `helm uninstall`, on each node that ran a proxy, for the VIPs and the external VIP's routing:

```bash
ip rule del priority 5060
ip route flush table 5060
ip addr del <internal VIP>/32 dev lo
ip addr del <external VIP>/32 dev lo
iptables -D OUTPUT -s <internal VIP>/32 -p icmp --icmp-type port-unreachable -j DROP
iptables -D OUTPUT -s <external VIP>/32 -p icmp --icmp-type port-unreachable -j DROP
```

With `network.externalEgressDrop` on, also:

```bash
iptables -D OUTPUT -j SIP-EXT-EGRESS
iptables -F SIP-EXT-EGRESS
iptables -X SIP-EXT-EGRESS
```

## The VIPs' announcement

Each proxy node holds both VIPs on `lo` and announces them over BGP while its
proxy is Ready (ADR-0056): `templates/proxy-announce.yaml` renders one
announce-only `LoadBalancer` Service per VIP (no SIP port, `proxy.announce.port`
with no listener, `externalTrafficPolicy: Local`), and with
`proxy.announce.metallb.enabled` `templates/proxy-metallb.yaml` renders
MetalLB's pools, advertisements, peers (`proxy.announce.metallb.peers`, one list
per face) and BFD profile into `proxy.announce.metallb.namespace`; off, the
cluster's operator keeps them. `helm template` of an enabled release needs
`--api-versions metallb.io/v1beta1 --api-versions metallb.io/v1beta2`. The
readiness probe (`proxy.readinessProbe`), `proxy.minReadySeconds` and
`PROXY_DRAIN_GRACE_MS` are checked at render against
`proxy.announce.propagationMs` (`templates/checks.yaml`). The production
requirements are `deploy/README.md`'s.

The proxy's intake knobs are values: `proxy.recvShards`
(`PROXY_RECV_SHARDS`), `proxy.selfGate.cpsRate` / `cpsSize`
(`PROXY_SELF_GATE_CPS_RATE` / `_SIZE`); null keeps the runner default.
`check/test_downstream.py` builds such a product chart and checks each point.
A rate set by hand is above the deployment's whole new-call rate: when one
proxy is lost, the other admits all of it. The overload bands, hysteresis, AIMD
factors and per-worker caps (`LB_ELU_*`, `LB_BAND_HYSTERESIS`, `LB_AIMD_*`,
`LB_CAP_*`) go through `proxy.env`; unset, they take the runner's defaults,
which are calibration starting points, not measured values (ADR-0009 X6).

`sizing` computes the capacity values from a profile and measured per-call
costs instead: the workers' call, transaction and RSS ceilings and memory,
the proxies' self-gate, branch memo and memory (`templates/_sizing.tpl`,
`docs/TUNING.md`). A product states the inputs once; a lab states a smaller
profile over them.

## The proxy's cookie key

The proxy's cookie key lives in the Secret `proxy.hmac.existingSecret` names,
which the chart requires: `helm template` and a GitOps controller render
without a cluster, so a key drawn at render would change at every render. Only
a release installed against its cluster may set `proxy.hmac.drawInCluster`
(the kind lab does): the chart then keeps the Secret `sip-front-proxy-hmac`,
its key drawn on the first install and read back by every upgrade through
`lookup`, `proxy.hmac.kid` applying to that first draw only. The proxy reads
the Secret's `key` as text of at least 32 bytes, such as the output of
`openssl rand -base64 32`, and refuses to boot on a shorter one.

## Deployment requirements

- **The internal SIP plane is isolated** (ADR-0048). The proxy trusts what
  reaches its internal socket, so only the workers and the proxies reach the
  internal VIP. The proxies are hostNetwork: no NetworkPolicy selects them, so
  a host firewall on the proxy nodes or a CNI host policy enforces it (the
  kind lab: `masq-exempt`'s drop rule and the docker bridges' isolation).
- **The workers' ingress** is the chart's NetworkPolicy
  (`templates/worker-network-policy.yaml`, `worker.networkPolicy`, on by
  default): SIP from the internal VIP and `proxyNodeCidrs`, replication from
  the worker pods, the probe port from `monitoringNamespace`; the kubelet's
  probes come from the pod's own node, which no NetworkPolicy blocks. It holds
  only where the CNI implements NetworkPolicy (kindnet does); a CNI that does
  not ignores it. The replication port has no peer authentication: this policy
  is what confines it to the workers, and what keeps its connection cap safe
  (ADR-0045).
- **`proxyNodeCidrs` holds the source address the proxy nodes use toward pod
  IPs.** The proxies' OPTIONS probes and dead notices leave from sockets bound
  to `0.0.0.0:0`, so the kernel picks the source of the route toward the
  worker's pod IP. On a routed CNI (kindnet, Calico BGP) that is the node's
  internal-plane address; on an overlay (Calico IPIP or VXLAN, flannel) it is
  the node's tunnel address, inside the pod CIDR's per-node block, not the node
  subnet. Check it on each proxy node with `ip route get <worker pod IP>` (the
  `src` field) and state a CIDR that holds every proxy node's answer. A wrong
  value drops every probe: each proxy reads every worker dead. A CNI that gives
  node addresses an identity of their own must let CIDR rules match them
  (Cilium: `policy-cidr-match-mode: nodes`).
- **The operator routes** (cordon, release-all, the live calls; ADR-0050 §10)
  listen on the worker's loopback (`B2BUA_ADMIN`, 127.0.0.1:9094), never on a
  Service, reached through `kubectl port-forward pod/<worker> 19094:9094`.

## Alert rules

`alerts.enabled` (on by default) renders the Prometheus rules of `siprust/files/alerts` as the
ConfigMap `siprust-alert-rules`, one rule file per key, for a Prometheus or a vmalert that the
operator runs; `alerts.prometheusRule` renders a PrometheusRule instead. The chart evaluates
nothing. `defects` watches the counters that stay at 0 unless the platform has a bug, `nodes` the
processes, the proxies and the clocks, `replication` the calls' second copies, `service` new calls
and their dependencies, `cdr` the CDR chain, `presence` that each component's replicas answer the
scrape. [docs/guide/ha.md § Alerts](../../docs/guide/ha.md#alerts) says how to read the HA ones.

Every rule has a case in `check/test_alert_rules.py`, run by promtool, or by its docker image where
promtool is not installed. A counter under a defect suffix (`_panics_total`,
`_poisoned_lock_recoveries_total` …) with no rule fails that suite.

## Reaching the HTTP listeners

No private HTTP route is reachable from the external plane by default. Each
listener's bind is a value (`httpBinds` in `values.yaml`):

| listener | value, default | routes | reached by |
|---|---|---|---|
| proxy scrape (`PROXY_METRICS`) | `proxy.metrics.bind`, the node's address `$(HOST_IP):9090` | `/metrics` `/healthz` `/readyz` `/fitz` | the kubelet's probes, the in-cluster Prometheus (the pod's `prometheus.io/port`), the route guard |
| route guard scrape (`ROUTE_GUARD_METRICS`) | `proxy.routeGuard.metricsBind`, `$(HOST_IP):<metricsPort>` | `/metrics` `/healthz` `/readyz` | the kubelet's probes, Prometheus (`prometheus.io/sidecar-port`) |
| worker scrape (`B2BUA_METRICS`) | `worker.metrics.bind`, every address of the pod `0.0.0.0:9091` | `/metrics` `/healthz` `/ready` | the kubelet's probes, Prometheus, the `b2bua-worker` Service, `kubectl port-forward` |
| worker operator and debug (`B2BUA_ADMIN`) | `worker.admin.bind`, `127.0.0.1:9094`, loopback only | `/admin/*`, `/debug/flamegraph`, `/debug/heap` | `kubectl port-forward` |
| proxy debug (`PROXY_DEBUG`) | `proxy.debug.bind`, `127.0.0.1:9097`, loopback only | `/debug/flamegraph` | `kubectl port-forward` |

- **Metrics** are read by the in-cluster Prometheus from the pod's address. A
  proxy or route guard scrape listener binds the node's InternalIP
  (`$(HOST_IP)`, `status.hostIP`); where that is not on the internal plane,
  set the kubelet's `--node-ip` to the node's internal-plane address. Every
  replica binds the one rendered value, so the render takes no literal
  address: a proxy pod's scrape host is `$(HOST_IP)` or, with
  `httpBinds.allowWildcard=true`, `0.0.0.0` or `[::]`. On the hostNetwork
  proxy pod a wildcard binds every interface of the node, the external one
  included, and no NetworkPolicy applies there. A worker is never
  hostNetwork: its host is `$(POD_IP)`, `0.0.0.0` (its IPv4 pod IP and
  loopback) or `[::]` (both families), and the workers' NetworkPolicy holds
  port 9091. The proxy's and the worker's `extraEnv` name no listener
  variable, nor `HOST_IP` or `POD_IP`.
- **A proxy's metrics** are read at its node's address, from any host on the
  internal plane: `curl http://<node InternalIP>:9090/metrics` (on the kind
  lab, from the host, which holds the internal bridge's gateway). A worker's
  through a port-forward: `kubectl port-forward pod/<worker> 19091:9091` then
  `curl localhost:19091/metrics`.
- **Cordon, release and profiles** go through `kubectl port-forward`, which
  connects inside the pod's network namespace, a hostNetwork pod's included:
  `kubectl port-forward pod/<worker> 19094:9094` then
  `curl -X POST localhost:19094/admin/cordon`, or
  `curl -o cpu.svg 'localhost:19094/debug/flamegraph?seconds=20'`;
  `kubectl port-forward pod/<proxy> 19097:9097` for the proxy's flamegraph.
  `deploy/k8s/flamegraph.sh` wraps the capture. A flamegraph needs a
  profiling build (`cargo build --release -p <runner> --features flamegraph`);
  a default build answers `501`. The route guard and the CDR
  consumer serve no debug route; a proxy whose debug port is taken serves
  without it and logs `debug server failed to bind`.
- **A runner outside Kubernetes** binds its debug listener on loopback too:
  reach it through an SSH tunnel, `ssh -L 19094:127.0.0.1:9094 <host>`.

## Render-time relations

`siprust/templates/checks.yaml` holds the relations that span a pod spec and a
runner's env, or two components, and fails the render naming every value
involved: the worker's and the proxy's `terminationGracePeriodSeconds` against
their drain bounds, replication and its connection cap against the worker
count, the CDR queue's `x-max-length` on both sides, the worker's RSS ceilings and the proxy's
branch memo against their memory limits, the workers' consult deadline against
the proxy's dead verdict, the limiter lease against the workers' refresh, the
one INVITE bound of workers and proxies, and the cookie key above. Each runner
checks its own relations at startup on its final configuration. A value set
through `extraEnv` is outside the render relations: keeping it consistent is
the operator's responsibility. [docs/TUNING.md](../../docs/TUNING.md) says how
to change each variable safely.

## The kind lab

`kind-lab.sh` wraps the bring-up:

```bash
deploy/helm/kind-lab.sh up       # cluster, sipext bridge, host preflight, images kind-loaded
deploy/helm/kind-lab.sh images   # the images of `up` rebuilt from the tree and kind-loaded, cluster kept
deploy/helm/kind-lab.sh image <tag> [docker build args]   # one more image, built and kind-loaded
deploy/helm/kind-lab.sh deploy   # both releases, Chaos Mesh, SIPp UAS (hakit uas-basic.xml), image roll, VIP, isolation and policy smokes, series check
deploy/helm/kind-lab.sh deploy-connections   # deploy, the proxy and the worker of crates/connections-lab: peers on TCP and TLS
deploy/helm/kind-lab.sh template # the SUT release as deploy would install it, rendered
deploy/helm/kind-lab.sh chaos-mesh   # Chaos Mesh alone, pinned, chaos-mesh-values-kind.yaml
deploy/helm/kind-lab.sh down
```

A product chart that depends on `siprust` is the SUT release instead with
`SUT_CHART` (its directory), `SUT_RELEASE` (its release name) and
`SUT_SUBCHART` (the name of its `siprust` dependency): `deploy` and `template`
build its dependencies, pass the siprust kind values nested under that name,
then the product chart's own `values-kind.yaml` when it has one, then the helm
args (`lib/sut.sh`). A namespace
holds one SUT release: `deploy` refuses one another release owns. The VIP,
isolation and policy smokes run when the release deploys the front proxy.

The stock proxy and worker speak UDP alone: which addresses take TCP and TLS is
stated in the code of the program that hosts them (ADR-0090). `deploy-connections`
runs the lab's own, with `values-kind-connections.yaml`: two addresses for each
transport, a port each on the external VIP. It draws the certificates once, into
`.connections-lab-tls/` (`LAB_TLS_DIR`), which the profile `connections-tour`
gives the load generator.

`up` and `down` are `lib/cluster.sh`, the smokes `lib/smokes.sh`; `deploy`
needs the host stack up (`deploy/observability/install.sh --bootstrap`) and is
the two helm invocations:

```bash
helm upgrade --install siprust-observability deploy/helm/siprust-observability \
  --kube-context kind-sip-e2e -n observability --create-namespace \
  -f deploy/helm/siprust-observability/values-kind.yaml --set clusterName=kind-sip-e2e --wait
helm upgrade --install siprust deploy/helm/siprust \
  --kube-context kind-sip-e2e -n sip-test --create-namespace \
  -f deploy/helm/siprust/values-kind.yaml --wait [--set worker.replicas=3 ...]
```

Every deploy passes the full value set: the values files and every `--set` the
run needs. A `--set` of an earlier deploy that the next one omits is gone
(`-f` without `--reuse-values` starts from the chart defaults); the runner
passes the whole set from its run profile.

`--wait` makes every workload's readiness part of the deploy, the CDR broker
and consumer included. The series check after it is `hakit obs-check` on the
`proxy` scope, or `sut` when the release runs no proxy. Load and incidents are
the HA tooling's runs (`tooling/hakit`, deploy/README.md).

A reloaded image keeps its tag, so the pod templates do not change and helm
rolls nothing. After the SUT release, `deploy` compares each live pod's
`imageID` with the digests its image's tag names on the pod's node (`crictl
inspecti` in the kind node) and restarts every Deployment, StatefulSet and
DaemonSet with a pod on a replaced image, then waits for each rollout
(`lib/image-roll.sh`). It logs the workloads it rolled, or that nothing rolled.
An unchanged image reloads at the same digest, so a redeploy with nothing
rebuilt restarts nothing. A StatefulSet's pods below its partition are left to
the partition; a workload updated `OnDelete` is named and left; a node that
answers no image for a live pod on it fails the deploy.

## Checks

`just helm-check` (a few seconds, needs `helm` and PyYAML): `helm lint
--strict` of both charts, the render contracts (`check/test_*.py`), the
downstream chart, the cookie key's `lookup` against a fake API server, the kind
values against `net-env.sh`, the lab's SUT helpers (`lib/sut.sh`) and the golden
renders of the kind values (`check/golden/`). A change to a render is reviewed
in the golden diff: `just helm-golden` rewrites them.
