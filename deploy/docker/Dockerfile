# syntax=docker/dockerfile:1
# (the `syntax` line is REQUIRED for `RUN --mount=type=cache` below — it pins the
# BuildKit frontend that understands cache mounts. No daemon change needed;
# modern Docker runs BuildKit by default.)
#
# Multi-stage build for the containerized Rust SIP SUT.
# Produces ONE image carrying all runner binaries; the chart (deploy/helm/siprust)
# picks which one to run via the container `command`:
#   - sip-proxy-runner     (front proxy + load balancer)
#   - route-guard          (the proxy node's fast withdrawal: nftables over
#                           the node's BFD and BGP, beside the proxy)
#   - b2bua-runner         (B2BUA worker)
#   - call-limiter-runner  (shared call limiter, keyed by the call)
#   - cdr-consumer-runner  (drains the RabbitMQ CDR queue -> Prometheus metrics)
#   - loadgen              (multiplexed SIP load generator — the HA tooling's
#                           functional-perf streams beside SIPp)
#
# Build context is the repo root:
#   docker build -f deploy/docker/Dockerfile -t siprustserver:dev .
#
# Only the runner packages are compiled (`-p ...`), so the workspace's
# dev-only parity-oracle path dep is never pulled.
#
# BuildKit cache mounts persist the cargo registry/git caches and cargo's target
# directory across builds, so an edit triggers an INCREMENTAL recompile instead
# of a cold rebuild of the whole dependency graph. The caches are host-local
# BuildKit state (inspect: `docker buildx du`; clear: `docker buildx prune`) —
# they do NOT ship inside the image, so the produced image (and `kind load`) is
# unchanged.
#
# The target directory is one for every checkout built on the host, held by one
# build at a time. `tooling/siprig/content-mtimes` runs before cargo and gives
# each source the time its content was first built at, so cargo rebuilds a crate
# whose content differs from the one the cache holds, whatever time the
# checkout's copy carries. Every build into that cache runs it.
#
# A release is compiled from nothing, on an empty target directory outside the
# cache (deploy/README.md § Image):
#   docker build --build-arg COMPILE_FROM=nothing \
#     -f deploy/docker/Dockerfile -t siprustserver:<tag> .

FROM rust:1-slim-bookworm AS builder
WORKDIR /src
# `make`: tikv-jemalloc-sys (the jemalloc global allocator linked into the
# runner binaries) builds the bundled C jemalloc with `./configure && make`,
# and the slim Rust image ships cc but not make.
# `mold`: the workspace linker, set unconditionally in `.cargo/config.toml`.
# Both are discarded with the builder stage — no effect on the runtime image.
# Drop docker-clean (it wipes downloaded .debs post-install) and cache the apt
# dirs so the package index + .debs survive across builds — hence no
# `rm -rf /var/lib/apt/lists/*` here (the cache mount holds it instead).
RUN rm -f /etc/apt/apt.conf.d/docker-clean
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends make mold
# Materialize the workspace toolchain in its own layer, keyed on the pin file
# alone, so editing sources does not re-resolve it.
COPY rust-toolchain.toml ./
RUN rustup show active-toolchain
# Copy the cargo workspace (.dockerignore names what enters the context).
COPY . .
# `cache` (the default) compiles in the cache mount, `nothing` in an empty
# directory beside it, dropped once the binaries are out.
ARG COMPILE_FROM=cache
ENV CARGO_TARGET_DIR=/target/${COMPILE_FROM}
# Cache the cargo registry/git + the target directory. GOTCHA: a cache mount is
# NOT part of the image filesystem, so a later `COPY --from=builder /target/...`
# would find nothing — copy the binaries OUT of the mount into a plain dir
# (/out) in the SAME RUN.
# Each production binary is built by a cargo command of its own, so no feature
# a test tool turns on (`testkit`, tokio `test-util`) is unified into it: its
# resolution is the one `just purity` checks (ADR-0051 §1). The lab binaries
# share the last command, which turns tokio `test-util` on: most of the tree
# compiles a second time.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,id=siprustserver-target-by-content,target=/target/cache,sharing=locked \
    tooling/siprig/content-mtimes /src "$CARGO_TARGET_DIR" \
 && cargo build --release -p sip-proxy-runner \
 && cargo build --release -p route-guard \
 && cargo build --release -p call-limiter-runner \
 && cargo build --release -p b2bua-runner -p cdr-consumer-runner -p loadgen -p connections-lab \
 && mkdir -p /out \
 && cd "$CARGO_TARGET_DIR/release" \
 && cp sip-proxy-runner route-guard b2bua-runner call-limiter-runner \
       cdr-consumer-runner loadgen connections-lab /out/ \
 && rm -rf /target/nothing

# Trixie, not the builder's bookworm: its nft (1.1) writes on a node whose
# ruleset holds kube-proxy's nftables tables, where bookworm's 1.0.6
# segfaults. The binaries built on bookworm's glibc run on trixie's.
FROM debian:trixie-slim AS runtime
# ca-certificates for TLS; nftables for the route guard, the one container of
# the proxy pod with NET_ADMIN. Network faults are injected from the node into
# the pod's namespace, so the image carries no `tc`.
RUN rm -f /etc/apt/apt.conf.d/docker-clean
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates nftables
COPY --from=builder /out/sip-proxy-runner    /usr/local/bin/sip-proxy-runner
COPY --from=builder /out/route-guard         /usr/local/bin/route-guard
COPY --from=builder /out/b2bua-runner        /usr/local/bin/b2bua-runner
COPY --from=builder /out/call-limiter-runner /usr/local/bin/call-limiter-runner
COPY --from=builder /out/cdr-consumer-runner  /usr/local/bin/cdr-consumer-runner
COPY --from=builder /out/loadgen              /usr/local/bin/loadgen
COPY --from=builder /out/connections-lab      /usr/local/bin/connections-lab
# Default to the worker; the chart sets `command` for every other runner.
ENTRYPOINT []
CMD ["/usr/local/bin/b2bua-runner"]
