#!/usr/bin/env bash
# The kind lab from the charts: the cluster, the external SIP plane, the lab
# router that routes both VIPs (lib/tor.sh), the host preflight (cgroups, the
# sysctls of ADR-0033, the one-time routing setup of
# deploy/k8s/lab-host-setup.sh) and the images (lib/cluster.sh); MetalLB, the
# SUT and the in-cluster collectors are helm releases on the kind values
# (deploy/helm/README.md).
#
#   kind-lab.sh up                   cluster (kube-proxy in KUBE_PROXY_MODE,
#                                    iptables or nftables) + sipext bridge +
#                                    lab router + images, kind-loaded
#   kind-lab.sh images               the images of `up` rebuilt from the tree and
#                                    kind-loaded, on the running cluster
#   kind-lab.sh image <tag> [docker build args]
#                                    build one more image with the lab's build
#                                    wrapper (proxy settings) and kind-load it
#   kind-lab.sh deploy [helm args]   the lab router, MetalLB, the collectors,
#                                    Chaos Mesh, the SIPp UAS, the images' nft
#                                    written on every edge node, the SUT, the
#                                    restart of every SUT workload whose pod runs
#                                    an image a reload replaced, then the route,
#                                    VIP and isolation smokes (when the SUT runs a
#                                    proxy) and the series check; helm args go to
#                                    the SUT release (e.g. --set worker.replicas=3)
#   kind-lab.sh deploy-connections [helm args]
#                                    deploy, with peers on TCP and TLS too
#                                    (values-kind-connections.yaml): draws the
#                                    certificates of the proxies and of the
#                                    generator's parties, once
#   kind-lab.sh template [helm args] the SUT release as deploy would install it,
#                                    rendered, nothing applied
#   kind-lab.sh chaos-mesh           Chaos Mesh alone (chaos-mesh-values-kind.yaml)
#   kind-lab.sh metallb              MetalLB alone (BGP, frr-k8s; lib/metallb.sh)
#   kind-lab.sh tor                  (re)start the lab router when its
#                                    configuration changed (lib/tor.sh)
#   kind-lab.sh routes               the next hops of both VIPs in the host's table
#   kind-lab.sh uas                  (re)start the SIPp callees (the hakit base UAS)
#   kind-lab.sh down                 the cluster and the sipext plane
#
# The SUT release is the siprust chart by default. A product chart that
# depends on it is deployed instead with SUT_CHART (its directory), SUT_RELEASE
# (its release name) and SUT_SUBCHART (the name it gives the siprust
# dependency): the siprust kind values are passed nested under that name, then
# the product chart's own values-kind.yaml, then the helm args.
#
# Env: CHAOS_MESH_VERSION=2.8.4 (the pinned chart and images); CHAOS_MESH=0
# skips it (the runner then sees no `chaos-mesh` capability)
# The host stack (VictoriaMetrics :8428, VictoriaLogs :9428, Grafana :3333) is
# deploy/observability's docker compose stack, outside the cluster: `deploy`
# needs it up and never starts it.
#
# Env: CLUSTER=sip-e2e NS=sip-test OBS_NS=observability ROLLOUT_TIMEOUT=300s
set -euo pipefail
HELM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OBS_NS="${OBS_NS:-observability}"
# shellcheck source-path=SCRIPTDIR source=lib/cluster.sh
source "$HELM_DIR/lib/cluster.sh"
# shellcheck source-path=SCRIPTDIR source=lib/smokes.sh
source "$HELM_DIR/lib/smokes.sh"

helm_release() { # <release> <chart dir> <namespace> [helm args]
  local release="$1" chart="$2" ns="$3"; shift 3
  log "helm upgrade --install $release ($ns)"
  helm upgrade --install "$release" "$chart" --kube-context "kind-$CLUSTER" \
    -n "$ns" --create-namespace -f "$chart/values-kind.yaml" "$@" \
    --wait --timeout "$ROLLOUT_TIMEOUT"
}

# The SUT release, the siprust chart or a product chart (lib/sut.sh).
# shellcheck source-path=SCRIPTDIR source=lib/sut.sh
source "$HELM_DIR/lib/sut.sh"
# The restart of the SUT's pods on a replaced image (lib/image-roll.sh).
# shellcheck source-path=SCRIPTDIR source=lib/image-roll.sh
source "$HELM_DIR/lib/image-roll.sh"

# One more image, built with the lab's build wrapper and loaded into the cluster.
lab_image() { # <tag> [docker build args]
  [ $# -ge 1 ] || die "usage: $0 image <tag> [docker build args]"
  local tag="$1"; shift
  docker_build -t "$tag" "$@"
  log "loading $tag into kind"
  kind_load "$tag"
}

require_host_stack() {
  local url
  for url in http://127.0.0.1:8428/health http://127.0.0.1:9428/health; do
    curl -fsS --noproxy '*' -m 2 "$url" >/dev/null \
      || die "host stack down ($url): bring deploy/observability's compose stack up first"
  done
}

# Chaos Mesh, the backend of the partition, IO and clock incidents, pinned.
CHAOS_MESH_VERSION="${CHAOS_MESH_VERSION:-2.8.4}"
chaos_mesh_release() {
  log "helm upgrade --install chaos-mesh $CHAOS_MESH_VERSION (chaos-mesh)"
  helm upgrade --install chaos-mesh chaos-mesh --repo https://charts.chaos-mesh.org \
    --version "$CHAOS_MESH_VERSION" --kube-context "kind-$CLUSTER" -n chaos-mesh --create-namespace \
    -f "$HELM_DIR/chaos-mesh-values-kind.yaml" --set "images.tag=v$CHAOS_MESH_VERSION" \
    --wait --timeout "$ROLLOUT_TIMEOUT"
}

# The SIPp callees: the HA tooling's base UAS (tooling/hakit/content/scenarios)
# with the key defaults it declares, at SIPEXT_UAS_IP upward, so every catalog
# shape (a callee that re-INVITEs among them) is served. The scenario is copied
# into each container, never mounted: a callee outlives the checkout that
# started it. A callee neither swaps nor writes to disk (its error file is on
# tmpfs): SIPp's one thread would stall every call it serves.
# Env: SIPP_UAS_REPLICAS=2 SIPP_UAS_CPUS=4 SIPP_UAS_MEM=2g (per container)
SIPP_UAS_REPLICAS="${SIPP_UAS_REPLICAS:-2}"
SIPP_UAS_CPUS="${SIPP_UAS_CPUS:-4}"
SIPP_UAS_MEM="${SIPP_UAS_MEM:-2g}"
HAKIT_DIR="$(cd "$HELM_DIR/../../tooling/hakit" && pwd)"
hakit() { uv run --quiet --locked --project "$HAKIT_DIR" hakit "$@"; }
hakit_uas_up() {
  local prefix="${SIPEXT_UAS_IP%.*}" base="${SIPEXT_UAS_IP##*.}" i ip keys
  docker network inspect "$SIPEXT_NET" >/dev/null 2>&1 || die "sipext network missing: '$0 up' creates it"
  mapfile -t keys < <(hakit sipp-keys uas-basic.xml) || die "hakit sipp-keys failed (needs uv)"
  for i in $(seq 0 $(( SIPP_UAS_REPLICAS - 1 ))); do
    ip="${prefix}.$(( base + i ))"
    docker rm -f "sipp-uas-$i" >/dev/null 2>&1 || true
    docker create --name "sipp-uas-$i" --label "sipext-run=$CLUSTER" \
      --restart unless-stopped \
      --network "$SIPEXT_NET" --ip "$ip" \
      --cpus "$SIPP_UAS_CPUS" --memory "$SIPP_UAS_MEM" --memory-swap "$SIPP_UAS_MEM" \
      --tmpfs /work:size=256m -w /work \
      sipp:dev sipp -sf /scenarios/uas-basic.xml "${keys[@]}" -i "$ip" -p 5060 \
        -l 60000 -recv_timeout 900000 \
        -trace_err -ringbuffer_files 1 -ringbuffer_size 16777216 >/dev/null
    docker cp "$HAKIT_DIR/content/scenarios" "sipp-uas-$i:/scenarios" >/dev/null
    docker start "sipp-uas-$i" >/dev/null
    log "sipp-uas-$i up at $ip (docker, sipext, hakit uas-basic.xml)"
  done
}

lab_deploy() {
  lab_preflight
  require_infra_node
  require_own_release
  require_host_stack
  tor_up
  metallb_release
  helm_release siprust-observability "$HELM_DIR/siprust-observability" "$OBS_NS" \
    --set "clusterName=kind-$CLUSTER"
  if [ "${CHAOS_MESH:-1}" = 1 ]; then chaos_mesh_release; else log "Chaos Mesh skipped (CHAOS_MESH=0)"; fi
  # The UAS containers first: the first one is the workers' scripted callee.
  hakit_uas_up
  nft_smoke
  sut_release "$@"
  roll_stale_images
  sut_smokes
  hakit obs-check "$(sut_obs_scope)" --namespace "$NS" \
    || die "observability: series missing after deploy (kubectl -n $OBS_NS get pods)"
  log "lab ready"
  kubectl -n "$NS" get pods -o wide
}

# The certificates of the lab's outside names and of the generator's parties,
# drawn once by the image that reads them, for the proxies in a Secret. The
# generator reads the directory itself (hakit `tls_dir`); never committed. Their
# checksum is a pod annotation: a proxy restarts with those drawn anew.
LAB_TLS_DIR="$HELM_DIR/.connections-lab-tls"
lab_certificates() {
  if [ ! -f "$LAB_TLS_DIR/ca.pem" ]; then
    log "drawing the lab's certificates into $LAB_TLS_DIR"
    mkdir -p "$LAB_TLS_DIR"
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$LAB_TLS_DIR:/out" "$SUT_IMAGE" \
      /usr/local/bin/connections-lab certificates /out sip1.example sip2.example alice bob charlie \
      || die "the certificates were not drawn: rebuild the image ('$0 images')"
  fi
  kubectl get namespace "$NS" >/dev/null 2>&1 || kubectl create namespace "$NS" >/dev/null \
    || die "cannot create namespace $NS"
  kubectl -n "$NS" create secret generic connections-lab-tls --dry-run=client -o yaml \
    --from-file="$LAB_TLS_DIR/ca.pem" \
    --from-file="$LAB_TLS_DIR/sip1.example.pem" --from-file="$LAB_TLS_DIR/sip1.example.key" \
    --from-file="$LAB_TLS_DIR/sip2.example.pem" --from-file="$LAB_TLS_DIR/sip2.example.key" \
    | kubectl apply -f - >/dev/null || die "cannot write secret connections-lab-tls in $NS"
}

case "${1:-}" in
  up) up ;;
  images) lab_preflight; lab_images ;;
  image) shift; lab_image "$@" ;;
  deploy) shift; lab_deploy "$@" ;;
  deploy-connections)
    shift
    lab_certificates
    lab_deploy -f "$HELM_DIR/siprust/values-kind-connections.yaml" \
      --set-string "proxy.podAnnotations.certificates=$(sha256sum < "$LAB_TLS_DIR/ca.pem" | cut -c1-16)" "$@" ;;
  template) shift; sut_template "$@" ;;
  chaos-mesh) chaos_mesh_release ;;
  metallb) metallb_release ;;
  tor) tor_up ;;
  routes)
    for vip in "$PROXY_VIP" "$SIPEXT_VIP"; do
      echo "$vip via $(tor_next_hops "$vip" | tr '\n' ' ')"
    done ;;
  uas) hakit_uas_up ;;
  down) down ;;
  *) die "usage: $0 {up|images|image <tag> [build args]|deploy [helm args]|deploy-connections [helm args]|template [helm args]|chaos-mesh|metallb|tor|routes|uas|down}" ;;
esac
