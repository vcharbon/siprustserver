# Every recipe is a plain cargo call: the toolchain, linker, jobs cap and
# profile shape come from `rust-toolchain.toml`, `.cargo/config.toml` and
# `Cargo.toml`, so a hand-typed `cargo nextest run` or `cargo test` builds
# exactly what `just test` builds — bounded to 4 jobs, which is what keeps a
# whole-workspace link from exhausting memory (ADR-0029 X5). Nothing here sets
# RUSTFLAGS or --jobs: the first would silently drop the workspace flags, the
# second raise the cap.
#
# The test lanes run under cargo-nextest (`.config/nextest.toml`): one process
# per test, 16 at once across every binary. nextest skips doc tests, so
# `just test` runs them with `cargo test --doc`.
#
# Test lanes follow docs/testing/lanes-and-build.md: the default lane is every
# test on the fake clock (paused tokio), whatever its length, and every
# real-clock test under 1 s; real-clock tests of 1 s or more and every loadgen
# test are `#[ignore]`d into the slow lane. One crate's tests: `cargo nextest
# run --workspace -E 'package(=<crate>)' <filter>`, which reuses the workspace
# build (a `-p` build resolves other features and recompiles). A filtered run
# skips an ignored test without a word: add `--run-ignored all` (`cargo test`:
# `-- --include-ignored`).

default:
    @just --list --unsorted

# ── inner loop ─────────────────────────────────────────────────────────

# Type-check everything, tests included — no codegen, no linking.
check:
    cargo check --workspace --all-targets

# Compile libraries and binaries (no test targets).
build:
    cargo build --workspace

# Default lane. Optional filter: `just test cancel_hold`. Both lanes first check
# the one-test-binary-per-crate layout (ADR-0030, `test-binaries.allow`).
test filter='':
    scripts/check-test-layout.sh
    cargo nextest run --workspace --no-tests=warn {{ filter }}
    cargo test --doc --workspace {{ filter }}

# The no-panic property lanes (ADR-0051 §8): the slow-lane tests of every
# module named `no_panic_lane`, run in the test profile so overflow checks and
# debug assertions hold while they run.
property_lane := "test(/(^|::)no_panic_lane::/)"

# Slow lane: the real-clock >= 1 s, loadgen and property-lane tests `#[ignore]`d
# out of `test`, under nextest's `slow` profile, in a release build but for the
# property lanes. Optional nextest filterset: `just test-slow 'package(=loadgen)'`
# runs one crate's slow lane.
test-slow *filter:
    scripts/check-test-layout.sh
    cargo nextest run --workspace --release -P slow --run-ignored only --no-tests=warn -E {{ quote("(not " + property_lane + ")" + if filter == "" { "" } else { " & (" + filter + ")" }) }}
    @{{ just_executable() }} --justfile {{ quote(justfile()) }} property-lanes {{ quote(filter) }}
    @{{ just_executable() }} --justfile {{ quote(justfile()) }} test-connections {{ quote(filter) }}
    @{{ just_executable() }} --justfile {{ quote(justfile()) }} test-restarts {{ quote(filter) }}

# The default lane of every crate that runs scenarios, its SIP carried over
# connections instead of UDP, then over TLS. A run that needs datagrams keeps UDP by itself
# (docs/testing/lanes-and-build.md). Part of `test-slow`, under the same
# optional filterset.
test-connections *filter:
    scripts/test-connections.sh {{ quote(filter) }}
    SCENARIO_TRANSPORT=tls scripts/test-connections.sh {{ quote(filter) }}

# The default lane of every crate that runs the B2BUA of `b2bua-harness`, its
# worker backed up and restarted in place at each quiet instant of each call
# (docs/testing/lanes-and-build.md). Part of `test-slow`, under the same
# optional filterset.
test-restarts *filter:
    scripts/test-restarts.sh . "rdeps(=b2bua-harness)" {{ quote(filter) }}

# The property lanes alone, in the test profile `test` builds, under the same
# optional filterset: `just property-lanes 'package(=sip-message)'`. A
# filterset that holds no property-lane test passes.
property-lanes *filter:
    cargo nextest run --workspace -P slow --run-ignored only --no-tests=pass --no-fail-fast -E {{ quote(property_lane + if filter == "" { "" } else { " & (" + filter + ")" }) }}

# The failover sweep (ADR-0055 §11): every shape of the catalogue cut at every
# turn point by every incident at both sync levels, one test per shape,
# incident and level, held to each crate's `failover-sweep.ratchet`. Its own
# lane, out of `test`: about an hour of CPU. Optional filter: `just sweep
# reinvite`.
sweep filter='':
    cargo nextest run --workspace -P sweep --no-tests=fail {{ filter }}

# The last sweep's cells added together per window-table row and per tier,
# and its failing Guaranteed cells. Gates nothing.
sweep-report:
    scripts/sweep-report.py target/sweep-report

# Both lanes.
test-all: test test-slow

# Coverage-guided fuzzing (ADR-0051 §8): discovery only, never a gate; its own
# workspace on a pinned nightly (fuzz/), cargo-fuzz installed
# (`cargo install cargo-fuzz`). When to run it: docs/testing/fuzzing.md.
#
# Fuzz one target: `just fuzz b2bua_turn --minutes 60 --jobs 8`.
fuzz target *args:
    scripts/fuzz.sh run {{ target }} {{ args }}

# The fuzz targets, in blast-radius order.
fuzz-list:
    @scripts/fuzz.sh list

# Minimise one target's corpus to the inputs that keep its coverage.
fuzz-min target:
    scripts/fuzz.sh min {{ target }}

# Line coverage one target's corpus reaches, per file.
fuzz-cov target:
    scripts/fuzz.sh cov {{ target }}

# The parity oracle (ADR-0001): sip-message's test targets built under its
# `rvoip-oracle` feature, which no workspace build turns on, and its
# differential tests run. A branch touching sip-message passes it.
parity-oracle:
    cargo nextest run -p sip-message --features rvoip-oracle --no-tests=fail -E 'test(/^rvoip_parity::/)'

# The profiling build: probe-http under its `flamegraph` feature, which no
# workspace build turns on, linted with the panic set of ADR-0051 §3, and the
# flamegraph route's test run, the one slow-lane test (1 s of real clock) any
# environment runs. A branch touching probe-http or flamegraph-util passes it.
flamegraph-build:
    cargo clippy -p probe-http --features flamegraph -- -D warnings
    cargo nextest run -p probe-http --features flamegraph --run-ignored all --no-tests=fail -E 'test(/flamegraph/)'

# The live ELU under a real one-core cgroup CPU quota (a transient systemd
# user scope): the one `overload::quota_tests` case no other lane can run,
# from the workspace's test build.
test-cpu-quota:
    cargo nextest run --workspace --no-run
    systemd-run --user --wait --pipe --quiet --same-dir -p CPUQuota=100% -E PATH -E HOME \
        cargo nextest run --workspace --run-ignored only --no-tests=fail \
        -E 'package(=b2bua) & test(=overload::quota_tests::live_signal_sheds_under_a_real_one_core_quota)'

# ── review gates ───────────────────────────────────────────────────────

lint: file-size doc-size locks comments purity purity-check branch-check panic-sites audit-gate media-off
    cargo clippy --workspace --all-targets

# The engine without the `media` feature (docs/glossary/media-relay.md), the
# build of an embedder that gives the worker no media relay. The workspace's
# own runs unify the feature on (media-anchor asks for it), so these packages
# run alone, and the recipe first fails when their graph, dev-dependencies
# included, turns the feature on anyway. Then the libraries of the three
# crates that gate it are checked, clippy with every warning denied (but
# too_many_lines, the ratchet) runs over them and the harness, and their
# tests run. The libraries of the failover harness and of the runner kit,
# which another workspace may link, are linted alone without it too: the
# tests of each turn its `media` feature on through a dev-dependency on
# itself, so their graph is read and linted without dev edges, in a run of
# their own that no test target joins.
media-off:
    #!/usr/bin/env bash
    set -euo pipefail
    engine=(-p sip-message -p b2bua-core -p b2bua)
    linted=("${engine[@]}" -p b2bua-harness)
    linked=(-p failover-harness -p b2bua-runner-kit)
    tree="$(cargo tree -e features "${linted[@]}")"
    harness="$(cargo tree -e features,no-dev "${linked[@]}")"
    if grep -F 'feature "media"' <<<"$tree"$'\n'"$harness"; then
        echo 'media-off: the graph above turns the media feature on; the build would not be the one without it' >&2
        exit 1
    fi
    cargo check "${engine[@]}" --lib
    cargo clippy "${linted[@]}" --all-targets -- -D warnings -A clippy::too_many_lines
    cargo clippy "${linked[@]}" --lib -- -D warnings -A clippy::too_many_lines
    cargo nextest run "${engine[@]}" --no-fail-fast

# The public API of the engine's crates built without the `media` feature
# against `base`'s (scripts/api-off.py, scripts/api-off.allow): every item
# that differs is printed, and an item the allow list does not name fails.
# rustdoc's JSON output needs the nightly the fuzz workspace pins
# (fuzz/rust-toolchain.toml; `rustup toolchain install <that channel>
# --profile minimal`), so the recipe is no gate step. Two cold builds under
# target/api-off take minutes.
api-off base="origin/develop":
    scripts/api-off.py --base {{ base }}

# The API diff's normaliser and allow list on hand-written rustdoc JSON (under
# a second).
api-off-check:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/api-off-check

# In-body comment ban on the modules comments.clean lists, those the
# delete-comment skill swept: a comment is a doc comment stating its item's
# contract; every other comment is banned but a lone one-line `// SAFETY:` over
# unsafe code or a bare ADR pointer (scripts/comments.py). The pre-commit hook
# checks the staged files.
comments:
    scripts/comments.py

# The banned comment lines the branch adds, in any Rust file, listed module or not.
comments-added base="develop":
    scripts/comments.py --added --base {{ quote(base) }}

# Clippy, every warning failing; `too_many_lines` only over a line the branch adds.
clippy-new base="develop":
    scripts/clippy-new.py --base {{ quote(base) }}

# Every tracked Cargo.lock current (scripts/locks.sh).
locks:
    scripts/locks.sh

# The size caps of the documents agents load (doc-size.caps, scripts/doc-size.py).
doc-size:
    scripts/doc-size.py

# The sizes of b2bua's async futures against a base, two builds
# (scripts/future-sizes.sh --help).
future-sizes *args:
    scripts/future-sizes.sh {{ args }}

# The gates on what a branch adds, on throwaway repositories (under a second).
branch-check:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/branch-check

# Lowers each comments.clean entry to its file's count and removes the entries
# of files at 0; never raises nor adds one.
comments-update:
    scripts/comments.py --update

# Every file holding banned comments, most first, with its budget.
comments-report:
    @scripts/comments.py --report

# The comment lexer, its ratchet and the delete-comment skill's tool on
# throwaway repositories (under a second).
comments-check:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/comments-check
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s .claude/skills/delete-comment -p 'test_*.py'

# The RustSec audit of Cargo.lock (scripts/audit.py, .cargo/audit.toml): a
# vulnerability not ignored there fails when the branch touches Cargo.lock or
# .cargo/audit.toml, and is a warning otherwise.
audit-gate:
    scripts/audit.py

# The full `cargo audit` report, then the outdated direct dependencies
# (`cargo upgrade --dry-run --incompatible allow`); it prints, it never fails.
audit:
    @scripts/audit.py --report

# The audit script on throwaway repositories, one real cargo-audit run on a
# vulnerable lockfile included (under a few seconds).
audit-check:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/audit-check

# File-size budget: a first-party .rs file has at most 800 lines, a test file
# too, a file `file-size.allow` lists at most its listed size
# (scripts/file-size.py). The pre-commit hook checks the staged files.
file-size:
    scripts/file-size.py

# Lowers each allowlist entry to its file's size and removes the entries of
# files under the limit; never raises nor adds one.
file-size-update:
    scripts/file-size.py --update

# Every file over its limit, largest first, with its budget.
large-files:
    @scripts/file-size.py --report

# The file-size lint on throwaway repositories, this repository's settings
# included (under a second).
file-size-check:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/file-size-check

# The tiers of the production closure (scripts/purity.py, purity.toml,
# ADR-0051 §1): each production binary's closure, built alone, reaches no
# `testkit`/`test-util` feature and no first-party crate without a tier, and
# the listed Dockerfiles build it by a cargo command of its own; a pure crate
# depends on pure crates and `pure-deps` only; every member's lint table is the
# workspace's; every member states its HA side, and a blind one depends on
# blind crates only and passes the word net (scripts/ha_side.py, ADR-0055 §11).
# The pre-commit hook checks the staged known entries.
purity:
    scripts/purity.py

# The panic-sites ratchet (scripts/panic-sites.py, panic-sites.allow,
# ADR-0051 §2-§3): one clippy pass with the panic set over the tiered crates;
# a file holds at most its listed count, a site inside the branch's hunks
# fails, a crate at zero carries the deny attribute. The pre-commit hook checks
# the staged allowlist.
panic-sites:
    scripts/panic-sites.py

# Lowers each entry to its file's count and removes the entries at zero; raises
# or adds one only by the sites moved into its file or revealed by a rule the
# base did not count.
panic-sites-update:
    scripts/panic-sites.py --update

# The counts per crate, then every file with a site in allowlist form, then
# each reasoned expect of a listed method in a tiered or paused-clock crate.
panic-sites-report:
    @scripts/panic-sites.py --report

# Both checks on throwaway cargo workspaces, real clippy passes under this
# repository's clippy.toml included (about 40 s); `lint` runs it.
purity-check:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/purity-check

# Rewrites every file outside Rust that restates the RFC rule list (the token
# fixture, the TypeScript `RFC_RULES`) from the rule registry. pivot-schema's
# `every_rule_list_copy_is_current` names a stale one.
rule-copies:
    cargo run -q -p pivot-schema -- rule-copies --write

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all --check

# Rustdoc of every workspace crate, warnings denied: a broken or private
# intra-doc link, or unclosed HTML in prose, fails. Every lib and bin is
# documented under the test build's features, a bin named like its package's
# lib in a run of its own (scripts/doc-all.sh).
doc-check:
    RUSTDOCFLAGS="-D warnings" scripts/doc-all.sh --keep-going

# Point git at the versioned hooks (pre-commit: staged Rust must be fmt-clean;
# prepare-commit-msg: no amend on develop). A hooks path already set is left
# alone: an embedding checkout may run its own hooks that call these.
hooks:
    #!/usr/bin/env bash
    set -euo pipefail
    if current="$(git config --local --get core.hooksPath)"; then
        echo "hooks: core.hooksPath is already $current; left as is" >&2
    else
        git config core.hooksPath .githooks
    fi

# ── deploy ─────────────────────────────────────────────────────────────

# Build the k8s image: every runner binary, `--release`, fully optimized.
image tag='siprustserver:dev':
    docker build -f deploy/docker/Dockerfile -t {{ tag }} .

# The helm charts (deploy/helm): lint, the render contracts, the extension
# points through a downstream chart, the kind values against net-env.sh, the
# lab's SUT helpers and the golden renders (needs `helm` and PyYAML, a few
# seconds).
helm-check:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s deploy/helm/check

# Rewrites the golden renders of the kind values from the current charts.
helm-golden:
    HELM_GOLDEN_UPDATE=1 PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s deploy/helm/check -k Golden

# The SIPp stat exporter against a large stat CSV under a memory cap, its disk trimmer
# and its error-file follower across SIPp's rotation (the last needs `sipp`).
sipp-exporter-check:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s deploy/k8s/sipp/exporter-check

# The HA tooling runner (tooling/hakit, ADR-0049): pyright strict and its tests
# under the toolchain its uv lockfile pins (needs `uv`, and `sipp` for the
# record checks, which fail without it).
hakit-check:
    cd tooling/hakit && uv run --locked pyright && uv run --locked pytest

# The reference pack's suite (ts/reference-pack, ADR-0060 item 17): its two
# cases on its simulated lane and on its reference lane (the B2BUA runner on
# loopback) through the base's campaign run, the recorded captures ingested,
# cut and replayed, and the vendored ones ingested and cut; the plain replay
# binary, the B2BUA runner, pivot-schema, the extractor sipflow and the node of
# the connections suite built first,
# recorded in a scratch database of the postgres STORE_TEST_URL names
# (`pnpm -r test` runs the same suite with the binaries it finds).
reference-campaign:
    cargo build -p pivot-replay -p pivot-schema -p b2bua-runner -p sip-pcap -p connections-lab
    REPLAY_BIN={{ justfile_directory() }}/target/debug/pivot-replay B2BUA_RUNNER_BIN={{ justfile_directory() }}/target/debug/b2bua-runner PIVOT_SCHEMA_BIN={{ justfile_directory() }}/target/debug/pivot-schema SIPFLOW_BIN={{ justfile_directory() }}/target/debug/sipflow CONNECTIONS_LAB_BIN={{ justfile_directory() }}/target/debug/connections-lab pnpm -C ts/reference-pack exec vitest run

# The reference pack's image, reference-rig:<sha> (tooling/siprig/README.md): the
# base image, the B2BUA runner its reference lane stands, then the pack.
reference-image:
    tooling/siprig/kit base
    docker build -f tooling/siprig/Dockerfile --target reference-binaries --resource memory=${SIPRIG_IMAGE_BUILD_MEMORY:-12g} --output type=local,dest=ts/reference-pack/image/build .
    tooling/siprig/kit pack ts/reference-pack

# The recorded captures recorded again (ts/reference-pack/README.md, "The
# reference capture" and "The recorded samples"): each recorded case played on
# the reference lane, the B2BUA runner's capture of it replacing its own file
# under ts/reference-pack/capture/.
reference-capture:
    cargo build -p pivot-replay -p pivot-schema -p b2bua-runner
    REFERENCE_CAPTURE_WRITE=1 REPLAY_BIN={{ justfile_directory() }}/target/debug/pivot-replay B2BUA_RUNNER_BIN={{ justfile_directory() }}/target/debug/b2bua-runner PIVOT_SCHEMA_BIN={{ justfile_directory() }}/target/debug/pivot-schema pnpm -C ts/reference-pack exec vitest run reference-capture

# ── environment ────────────────────────────────────────────────────────

# Check this machine can build the workspace (toolchain, mold, a real compile);
# the audit tools are reported, a missing one does not fail.
doctor:
    @echo "toolchain: $(rustc -vV | sed -n 's/^release: //p') ($(rustup show active-toolchain | cut -d' ' -f1))"
    @command -v mold >/dev/null \
        && echo "mold:      $(mold --version | cut -d' ' -f2)" \
        || { echo "mold:      MISSING -> apt-get install mold"; exit 1; }
    @command -v jq >/dev/null \
        && echo "jq:        $(jq --version)" \
        || { echo "jq:        MISSING -> apt-get install jq (scripts/check-test-layout.sh)"; exit 1; }
    @command -v cargo-audit >/dev/null \
        && echo "audit:     $(cargo audit --version | cut -d' ' -f2)" \
        || echo "audit:     MISSING -> cargo install cargo-audit (just audit, just audit-gate)"
    @command -v cargo-upgrade >/dev/null \
        && echo "upgrade:   $(cargo upgrade --version | cut -d' ' -f2)" \
        || echo "upgrade:   MISSING -> cargo install cargo-edit (just audit's outdated report)"
    @cargo build -p sip-clock --quiet && echo "build:     ok"

# ── disk ───────────────────────────────────────────────────────────────

# What the build tree currently costs.
disk:
    @du -sh target/* fuzz/target 2>/dev/null | sort -rh

# Drop incremental state, keep compiled artifacts — cheapest GB back mid-session.
clean-incremental:
    rm -rf target/debug/incremental target/release/incremental

# Drop the dev tree, keep `--release` (slow lane + local bench binaries need it).
clean-dev:
    cargo clean --profile dev
