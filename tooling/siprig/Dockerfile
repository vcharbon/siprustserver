# syntax=docker/dockerfile:1
#
# The siprig base image, `siprig:<tag>` (README.md beside this file): the
# rig's binaries, node with this repository's TypeScript packages and the
# viewer app's build, a postgres for the store, and the s6 services that run
# a workspace (`s6-rc.d/`). No Python. Built by `kit base` from the
# repository root with `Dockerfile.dockerignore` and one named context,
# `stamp`: this checkout's provenance (`siprig.env`), read off git on the
# host since the context carries no `.git`.
#
# Layout: /opt/siprig mirrors this checkout for everything that runs (`ts/`
# as source under tsx), the binaries in /opt/siprig/bin (SIPRIG_BIN_DIR),
# first on PATH; the base's commands in /opt/siprig/image/bin after it, so a
# pack's binary of the same name replaces a base command.

ARG NODE_IMAGE=node:26.8.1-trixie-slim
ARG RUST_IMAGE=rust:1.98.1-slim-trixie

# ── Rust release binaries ──────────────────────────────────────────────────
# One cargo per binary, at most 4 rustc jobs; the caller caps the build's
# memory. The target dir and the registry are cache mounts, so a rebuild
# compiles only what moved. Every checkout built here is copied to /src, so
# the target dir is one for all of them, held by one build at a time, and
# `content-mtimes` gives each source the time its content was first built at:
# cargo then rebuilds a crate whose content differs from the one it holds,
# whatever time the checkout's copy carries. Every build into that cache runs
# it. The plain replay binary ships as `replay`.
FROM ${RUST_IMAGE} AS rust
ENV CARGO_BUILD_JOBS=4 RUSTUP_TOOLCHAIN=1.98.1
RUN rm -f /etc/apt/apt.conf.d/docker-clean
RUN --mount=type=cache,id=siprig-apt-rust,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=siprig-apt-lists-rust,target=/var/lib/apt,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends make mold
WORKDIR /src
COPY . /src
RUN --mount=type=cache,id=siprig-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=siprig-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=siprig-target-by-content,target=/src/target,sharing=locked \
    tooling/siprig/content-mtimes /src /src/target \
 && cargo build --release -p sip-pcap --bin sipflow \
 && cargo build --release -p pivot-schema --bin pivot-schema \
 && cargo build --release -p pivot-replay --bin pivot-replay \
 && cargo build --release -p callfuzz-load --bin callfuzz-loadgen \
 && cargo build --release -p callfuzz --bin callfuzz-out \
 && mkdir -p /out \
 && cp target/release/sipflow target/release/pivot-schema target/release/callfuzz-loadgen target/release/callfuzz-out /out/ \
 && cp target/release/pivot-replay /out/replay
# The line tables stay (file:line in panic backtraces), zlib-compressed.
RUN for bin in /out/*; do objcopy --compress-debug-sections=zlib-gabi "$bin"; done

# ── The reference pack's system ────────────────────────────────────────────
# The B2BUA runner the reference pack's lane stands, exported by
# `--target reference-binaries --output` into the directory that pack's
# `[image] binaries` names (`just reference-image`). The base image holds none.
FROM rust AS reference-runner
RUN --mount=type=cache,id=siprig-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=siprig-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=siprig-target-by-content,target=/src/target,sharing=locked \
    tooling/siprig/content-mtimes /src /src/target \
 && cargo build --release -p b2bua-runner --bin b2bua-runner \
 && mkdir -p /reference \
 && objcopy --compress-debug-sections=zlib-gabi target/release/b2bua-runner /reference/b2bua-runner

FROM scratch AS reference-binaries
COPY --from=reference-runner /reference/ /

# ── Downloaded parts: s6-overlay and the docker CLI ────────────────────────
FROM debian:trixie-slim AS fetch
ARG S6_OVERLAY_VERSION=3.2.1.0
ARG DOCKER_CLI_VERSION=29.7.2
ADD https://github.com/just-containers/s6-overlay/releases/download/v${S6_OVERLAY_VERSION}/s6-overlay-noarch.tar.xz /tmp/
ADD https://github.com/just-containers/s6-overlay/releases/download/v${S6_OVERLAY_VERSION}/s6-overlay-x86_64.tar.xz /tmp/
ADD https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_CLI_VERSION}.tgz /tmp/docker.tgz
RUN apt-get update && apt-get install -y --no-install-recommends xz-utils \
 && mkdir -p /root-s6 /root-docker/usr/local/bin \
 && tar -C /root-s6 -Jxpf /tmp/s6-overlay-noarch.tar.xz \
 && tar -C /root-s6 -Jxpf /tmp/s6-overlay-x86_64.tar.xz \
 && tar -C /root-docker/usr/local/bin --strip-components=1 -xzf /tmp/docker.tgz docker/docker

# ── TypeScript: the pnpm workspace and the viewer app's build ──────────────
# Installed with dev dependencies: tsx, which runs here, is one.
FROM ${NODE_IMAGE} AS ts
RUN npm install -g pnpm@12.15.0
ENV CI=1
WORKDIR /opt/siprig
COPY ts /opt/siprig/ts
RUN --mount=type=cache,id=siprig-pnpm,target=/pnpm-store \
    pnpm -C ts install --frozen-lockfile --store-dir /pnpm-store --package-import-method copy
# The app's build stamp: the context ships no repository, so the kit states the commit.
ARG SIPRIG_BUILD_COMMIT
RUN pnpm -C ts/viewer-app build

# ── Runtime ────────────────────────────────────────────────────────────────
FROM ${NODE_IMAGE}
ARG PG_MAJOR=17
LABEL org.siprig.pg-major=${PG_MAJOR}
RUN rm -f /etc/apt/apt.conf.d/docker-clean
# postgresql-common makes no cluster: the workspace's pgdata/ is the only one.
RUN --mount=type=cache,id=siprig-apt,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=siprig-apt-lists,target=/var/lib/apt,sharing=locked \
    mkdir -p /etc/postgresql-common/createcluster.d \
 && echo "create_main_cluster = false" > /etc/postgresql-common/createcluster.d/no-main.conf \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      postgresql-${PG_MAJOR} postgresql-client-${PG_MAJOR} \
      bash ca-certificates curl git iproute2 jq libnss-wrapper procps zstd
RUN npm install -g pnpm@12.15.0
COPY --from=fetch /root-s6/ /
COPY --from=fetch /root-docker/ /

COPY --from=ts /opt/siprig/ts /opt/siprig/ts
COPY --from=rust /out/ /opt/siprig/bin/
COPY tooling/siprig/image /opt/siprig/image
COPY tooling/siprig/s6-rc.d /etc/s6-overlay/s6-rc.d
COPY --from=stamp . /opt/siprig/image/stamp/

# Every process runs as the uid/gid the wrapper passes (`--user`), with /run a
# tmpfs it owns. PGUSER names the store's superuser, the one initdb makes. No
# systemd user session runs here: the container caps every child. The image
# runs offline: the installed node_modules trees are root's and record a
# build-time store the image does not ship, so pnpm's install before `run` and
# `exec` (verify-deps-before-run) is off; it would purge them and refetch.
ENV SIPRIG_BIN_DIR=/opt/siprig/bin \
    pnpm_config_verify_deps_before_run=false \
    SIPFLOW=/opt/siprig/bin/sipflow \
    PIVOT_SCHEMA_BIN=/opt/siprig/bin/pivot-schema \
    REPLAY_BIN=/opt/siprig/bin/replay \
    SIPRIG_USER_SESSION=none \
    PGUSER=siprig \
    HOME=/tmp \
    PATH=/opt/siprig/bin:/opt/siprig/image/bin:/usr/lib/postgresql/${PG_MAJOR}/bin:/command:$PATH \
    S6_KEEP_ENV=1 \
    S6_BEHAVIOUR_IF_STAGE2_FAILS=2 \
    S6_CMD_WAIT_FOR_SERVICES_MAXTIME=0 \
    S6_SERVICES_GRACETIME=30000 \
    S6_KILL_GRACETIME=5000 \
    S6_VERBOSITY=1
ENTRYPOINT ["/init"]
