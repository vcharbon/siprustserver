# `tooling/siprig/` — the image kit

The rig's images (ADR-0060 item 16): the base image `siprig:<tag>`, built from this
repository, and a pack's image `<name>-rig:<tag>`, built from the base one and the pack's
`pack.toml`. The front door is `kit`:

```
kit base [--tag T] [--stamp F]                                  siprig:<T>; default the short sha, -dirty for a dirty tree
kit pack <dir> [--tag T] [--base IMAGE] [--stamp F]             <name>-rig:<T> from the pack at <dir>, FROM IMAGE
kit tar <dir> [--tag T] [--base IMAGE] [--stamp F] [--out DIR]  the pack's image saved as DIR/<name>-rig-<T>.tar.zst, its wrapper beside it
kit stamp <dir> [--full]                                        SHA=, DIRTY=, DIFF= of the checkout holding <dir>, as an image's labels state them; --full adds BRANCH=
```

What a new version asks of a workspace, a pack or a program built on the rig is
[Upgrade the test rig](../../docs/guide/rig-upgrade.md): a change that asks something of one adds
its entry there.

`kit pack` defaults `T` to the short sha of the checkout holding the pack and `IMAGE` to
`siprig:<this checkout's short sha>`. It needs this repository's TypeScript installed
(`pnpm -C ts install`): it reads the manifest with `ts/siprig/src/kit-cli.ts`.

## The base image

| Path | Holds |
|---|---|
| `/opt/siprig/ts` | this repository's `ts/` workspace, installed, the viewer app built |
| `/opt/siprig/bin` | `sipflow`, `pivot-schema`, the generator of drawn calls and its reader (`callfuzz-loadgen`, `callfuzz-out`), and the plain replay binary as `replay` (`SIPRIG_BIN_DIR`, first on `PATH`) |
| `/opt/siprig/image/bin` | the base's commands, after `/opt/siprig/bin` on `PATH` |
| `/opt/siprig/image/stamp` | one `<component>.env` per checkout built in: `SHA`, `BRANCH`, `DIRTY`, `DIFF`, `DIR` |

The labels `org.siprig.base.commit`, `org.siprig.base.dirty` (`1` for uncommitted changes)
and `org.siprig.base.diff` (their digest, the stamp's `DIFF`) state the checkout the base is
built from; a pack's image inherits them. A stamp is the whole checkout's, whatever
directory of it is named: `DIFF` digests its diff against `HEAD`, binary files included, and
each untracked file that git does not ignore, hashed from the checkout's top level with its
mode (a link by its text). A nested repository is walked as plain files: each of its files
that the checkout's ignore rules do not leave out, its `.git` left out. Untracked files count
whatever the checkout's settings hide from `git status` (`status.showUntrackedFiles`, a
submodule's `ignore`). `kit stamp <dir>` prints the same values for a checkout, so a caller
can hold an image to the tree it runs from.

A build is not atomic: the tree can change between the first step and the last. So a caller
that builds in several steps takes the stamp once, before its first step (`kit stamp <dir>
--full > F`), and hands it to each build (`--stamp F`): the labels and the image's stamp then
state F, not the tree as it is when the kit runs. After its last step the caller takes the
stamp again, and removes the image where the two differ. `--stamp` refuses, exit 2 before any
build, a file that lacks one of `SHA`, `BRANCH`, `DIRTY`, `DIFF`, states another key, or whose
`DIRTY` and `DIFF` do not agree.

The binaries are built in the Rust stage, every checkout copied to `/src`, cargo's target
directory a BuildKit cache mount (`siprig-target-by-content`) that every checkout shares and
one build at a time holds (`sharing=locked`). Cargo takes a crate as built when none of its
files is newer than its last build, and the copy keeps the checkout's file times: a checkout
whose files are older than another checkout's last build would link that checkout's crates.
`content-mtimes <tree> <target>` runs before cargo. It gives each file and directory of the
tree the time at which the target first held a build of its present content, from a record it
keeps in the target (`.content-mtimes`); a path whose content changed gets a time later than
every file of the target. No link is an input: it first replaces each link of the tree by a
copy of the file it names, and refuses, naming it, a link that dangles, names a directory, or
leads out of the tree or into the target. Cargo then rebuilds what differs and keeps the rest, whatever
checkout it comes from. Every build into that cache runs it first; a Dockerfile of another
repository that builds the same way runs it from its copy of this one.

Node, postgres (its major in the label `org.siprig.pg-major`), s6-overlay and the docker
CLI; no Python. The image needs no network once built: the viewer app loads nothing from
another origin, and pnpm's install before `run` and `exec` is off
(`pnpm_config_verify_deps_before_run=false`), since the installed trees are root's and record
a build-time store the image does not ship. The s6 services run a workspace mounted at its
own path (`SIPRIG_WORKSPACE`): `workspace` checks its `rig.toml` (`check --config-only`),
prepares it (`init`), checks the whole of it (`check`) and writes the store's and the site's
environment to `/run/siprig/workspace.env`, `postgres` runs the workspace's own cluster in
`pgdata/` on a private socket, `migrate` brings the store to the image's schema, `site`
serves.

The site binds `SIPRIG_SITE_BIND` (default `127.0.0.1`). Every link the tooling prints is
built under `SIPRIG_SITE_URL` where it is stated, else under the bound address and port; a
wildcard bind (`0.0.0.0`, `::`) is named by the machine's `hostname -f`
(`ts/workspace/src/public-url.ts`). On a docker network other than the host's
(`SIPRIG_NETWORK`), a wildcard-bound site whose URL nothing states is named by the
container's address there, which the host reaches; the machine's name would be the
container's id.

The start never waits on the site. A site that exits before it ever answered stops the
container with status 3, its line naming the site's log; once it has answered, s6 restarts
it. Each service runs a base command by name:

| Command | Contract | The base's |
|---|---|---|
| `siprig-workspace init <dir> [--mcp]` | makes what the workspace lacks, the lines of its `.gitignore` included, keeps the rest; `--mcp`, which follows the directory, turns the `[mcp]` table on in a `rig.toml` it writes, and names the line to add to one it finds | `@sip/workspace` over `rig.toml`'s generic sections |
| `siprig-workspace check [--config-only] [<dir>]` | `<file>: valid`, then `KEY=value` lines: `SIPRIG_SITE_PORT`, `SIPRIG_SITE_BIND`, `DATABASE_URL` among them, `SIPRIG_SITE_URL` where `rig.toml` states it; exit 2 on a refused file, naming it, so the container stops at start; `--config-only` reads `rig.toml` alone (run before `init`) | `rig.toml`, and the rig path over the pack and the workspace |
| `siprig-store migrate` | the store `DATABASE_URL` names (exported, else the workspace's `[database] url`) created and migrated, dumped into the workspace's `backups/` first; with no workspace, the store `DATABASE_URL` names migrated where it is missing, empty or current, one holding data with a pending migration refused, nothing migrated, and none named refused, exit 2 | the store's own migrations |
| `siprig-store migrate` (the current population) | a store stating no current population is given `(SIPRIG_ENV, every branch)`, `siprig` where `SIPRIG_ENV` names none, the environment the base's runs are recorded under; one it states is kept | `@sip/store` `Current` |
| `siprig-site` | the site, on the workspace's port and bind address, listing the lanes a campaign run reads (the workspace's in place of the pack's), the first the default, none where a lane file or a preparer is refused, said in its log; a capture dropped on it lands in the workspace's `inbox/` and an `inbox` job (`siprig-inbox`) takes it; its Campaign page lists each campaign the pack's manifest or the workspace's `rig.toml` declares (`[campaign.<name>]`), even never run, beside those the store holds, and offers its start on every lane, its declared lanes the default: the `campaign` job runs the pack's own `siprig-campaign` where its `[image] binaries` hold one, else the base's, as `run --job <id> --campaign <name> --lanes <a,b> …`; where neither declares one, no start is offered | `@sip/site` over a site pack with the manifest's campaigns and no rule, and the base's deployment |
| `siprig-inbox --job <id> --file <path>…` | an inbox job's entry point: the capture's files taken from `inbox/` into `pcaps/` unchanged, then an ingest job launched over the landed file with `--cut`; a capture stated at any level but `none` (its sidecar, else the workspace's `[anonymise] level`, `keep-all-ips` by default) refused, the base shipping no anonymiser, its files left in the inbox | `@sip/lab-host` `InboxTake`, `@sip/corpus` `JobStart.ingest` |
| `siprig-source add <pcap>… [--cut] [--wait]`, `siprig-source list` | the corpus route's ingest: a capture of the workspace's `pcaps/` extracted by `sipflow` with the identity extraction (its flows document the capture's own, never leaving the workspace), added to the population, and with `--cut` cut by the base's case generator under the workspace's `[cut] call_id_derivation` (`none` by default) and its `sut-statement.json` where it holds one, a capture keyed there by its file name (`capture_a.pcap.gz`, extension and all; a leading `-` read as `_`, so no command takes the name for a flag); an ingest job's entry point | `@sip/cli` `Commands.Source` over the base's deployment (`ts/siprig/src/base-deployment.ts`) |
| `siprig-replay --lane <lane> <capture>…`, `siprig-request`, `siprig-compare`, `siprig-evidence` | the corpus route's replay of a capture's current cut on one lane of the workspace's (the pack's where no workspace is named), one run row per capture, each call in the current population with its outcome; each cell placed, its overlay compiled and its probes classified as a campaign cell on that lane is (the b-leg at the first endpoint the case dials, the lane's timer tolerance and endpoint rebinding, its delta list); a case the lane cannot place skipped, naming why; a failed cell whose every failure the lane states (its `[differences]`, or a rule its delta list accepts) with no gating RFC charge restated as passed, naming the differences; a lane binding its called endpoints at fixed addresses one cell at a time; a lane a preparer of the pack or the workspace is wired on (`preparers/<name>/preparer.toml`, `preparer.v1`: its `needs`, the part kinds a lane names for it, one per lane; `[run] prepare`; `routes`; `[params]`) has each batch prepared before its system stands: `prepare` reads the batch's cells and case directories from `SIPRIG_CONTEXT`, and its `params`, the replay's `--param key=value` over a request's (`siprig-request create --param key=value`, kept on the request's row for each job of it, a restart's included) over the manifest's, a key the manifest does not declare a string of, or any on a lane no preparer is wired on, failing the batch by name; it writes into `SIPRIG_OUT` `runner.env` (the system's variables), `overlays/<case id>.json` (a partial run overlay merged over the cell's) and `unrunnable/<case id>.json` (`{ "reason" }`, the cell skipped with it), a failed `prepare` failing the batch with its log's last line; a file there naming no cell of the batch fails it too; a batch two of whose cells share a case id is refused before `prepare` runs, naming both case directories; a lane whose preparer `routes` has `scripted-routing`, so the site's Pcaps page replays a capture on it; a replay job's entry point | `@sip/cli` `Commands.Replay`, `Request`, `Compare`, `Evidence` over the base's deployment (`ts/siprig/src/base-corpus-lanes.ts`, `base-cell-host.ts`) |
| `siprig-cut <capture>…`, `siprig-job start\|stop\|list\|wait\|restart\|reap`, `siprig-retire`, `siprig-delete` | the corpus route's cut, jobs, retirement and deletion; each job kind runs the base's own entry point by path, so a pack's binary of the same name never stands in for it, but a campaign job, which runs the pack's own campaign verb where it ships one, as the wrapper's verb `campaign` does | `@sip/cli` `Commands.Cut`, `Job`, `Retire`, `Delete` over the base's deployment |
| `siprig-campaign run [--campaign <name>] [--lanes] [--out] [--junit] [--job] [--collection] [--setup] [--sources] [--overlays <dir>] [--audio none\|failing\|all] [--case <ref> [--subcase <id>]] [--allow <tags>] [--recreate]` | every cell the pack's case sources yield, on the workspace's lanes in place of the pack's (the pack's where no workspace is named), recorded in the store as the campaign named after the pack, or under `--campaign`, a campaign the manifest or the workspace's `rig.toml` declares, its sources, lanes and setup where the line names none (a name neither declares refused); `--case` keeps one case's cells, the run recorded partial under that scope; `--allow` the tags taken on the lanes that exclude them; `--recreate` rebuilds nothing, the base provisioning nothing; its `summary:` and delta links to the site `SIPRIG_SITE_URL` or `SIPRIG_SITE_PORT` states (the workspace's `[site]` applied, the container's own site's port in the image), none where neither does; `--overlays` a directory of partial run overlays a pack writes, `<lane>/<cell id>.json`, each merged over its cell's run overlay on that lane (the headers of one call's dial, `call_headers`, say), a name that is no directory refused; `--audio` what each listener of a cell played in shape mode heard, kept as one WAV per stream and one per listener under its bundle's `media/` and named in its `media.json` (`none` by default; under `failing`, those of a cell whose final status passes removed once the run's collectors answered), another word refused; exit 0 all passed, 1 one failed, 2 an error; the wrapper's verb `campaign` | `@sip/campaign-runner` over the base's lane hosting: the simulated lane by the plain `replay` |
| `siprig-fuzz --lane <id> [--calls <n>] [--cps <n>] [--cells <words>] [--seed <seed>] [--audio \| --no-audio] [--job <id>]` | calls drawn from a seed on a lane whose file states `[fuzz]`, judged, their audio too as the line says, else as the lane's `audio` does, a `fuzz` job; the ways they failed in its log, the run in the job's `fuzz/` directory; exit 0 none failed, 1 one failed, 2 an error | `callfuzz-out`, and `callfuzz-loadgen` or the program a simulated lane names (`docs/testing/callfuzz.md`) |
| `siprig-campaign validate [--out <dir> [--expand]] [--sources]` | the cells a run would compile, compiled and checked with no lane, store or call: one line per problem (`compile`, `schema`, `consistency`), what only a run settles as `note:` lines; `--out` keeps each compiled document under `<dir>/cells/` with `cells.json` and `validation.json`, `--expand` each cell's `expanded.json` (its legs' messages and checks, step graph, timers, claims); exit 0 none, 1 a problem, 2 the line refused | `@sip/campaign-runner` `validate.ts` over the run's own compile phase |

A pack replaces a base command by shipping an executable of the same name among its
binaries: they land in `/opt/siprig/bin`, ahead on `PATH`. A pack's `replay` replaces the
plain one the same way. A pack's `siprig-<verb>` is the wrapper's verb `<verb>`, run in the
running container with the store's environment, marked busy while it runs; a pack's
`siprig-busy` adds its own lines to what `down` and `restart` refuse over. The base's
commands (`in`, `site`, `store`, `workspace`, `busy`) are no verb.

The image's `git` answers the provenance questions of `@sip/toolchain` `git.ts` in a stamp's
`DIR` from that stamp, read as data (a value is never run; a missing key fails, naming it),
and is the real git outside `/opt/siprig`. A commit there is by `siprig <siprig@localhost>`
(`image/gitconfig`) unless the repository states its own `user.name` and `user.email`: the
caller's global configuration is not in the container. No gc there prunes a worktree's record: the
repository's other worktrees are not in the container either.

## An agent on the site

The site serves `/mcp`, an MCP server through which an AI agent runs TypeScript and shell
commands in the workspace (ADR-0092). How to turn it on, connect to it, use it and stop it is
[Test with an AI agent](../../docs/guide/agent-on-the-rig.md).

It is off until `rig.toml` has an `[mcp]` table; `init --mcp` writes one, and the commented one that
`init` writes lists its keys. The first start with it makes the token, states its file in the site's log and adds that
file to the workspace's `.gitignore`. A session is a process of the container, which `down` and
`restart` end without a question: they refuse over the wrapper's verbs and what the pack's
`siprig-busy` adds, which `--force` cuts.

## A pack's image

The kit stages the pack's tree as the image receives it, reads its `pack.toml` (`@sip/rig`
`Pack`, ADR-0060 appendix §16) there and refuses, before any build, exit 2, naming the key:
a key the schema does not name; a path the manifest names that the staged tree does not
hold as that key needs it (an ignored file, or one of a nested repository, is not staged),
or that leads out of it once its links are followed; an `[image] binaries` directory the
pack does not hold (it is read where the pack lies: build output its checkout may ignore),
or a link in it to nothing; an `[image] packages` entry that is no Debian package name.
It then builds:

- the pack's tree at `/opt/siprig/pack` (`SIPRIG_PACK`): the files its checkout tracks or
  holds untracked, ignored files left out (the whole directory where it is in no checkout);
- `[image] packages` installed with `apt-get`;
- `[image] binaries`, the directory's files with every link followed, into `/opt/siprig/bin`;
- `[image] setup`, run once in `/opt/siprig/pack` as root, the packages and the tree in
  place, `SIPRIG_BUILD_CACHE` a directory kept between builds;
- the pack's stamp `<component>.env` (`DIR=/opt/siprig/pack`), `SIPRIG_COMPONENT`, and the
  labels `org.siprig.pack`, `org.siprig.wrapper`, and, for a pack in a checkout,
  `org.siprig.pack.commit`, `org.siprig.pack.dirty` and `org.siprig.pack.diff`, the stamp's
  values (`kit stamp <dir>` prints them);
- the wrapper named by `wrapper`, written from `wrapper` here naming the image by
  `render-wrapper <wrapper> <image:tag>` (which a pack's own tests run too): at
  `/opt/siprig/image/wrapper` in the image, and beside the tarball `kit tar` writes.

The wrapper (`<wrapper> --help` lists its verbs) loads the image, makes a workspace
(`init`, the directory that holds all the image keeps), and starts one container per workspace (`up`), as the caller's uid, on the host's
network or on the docker network `SIPRIG_NETWORK` names. An `--internal` network holds a
run off every other machine; `--lab` and `--compose` are refused there. Every container it
starts gets the variables of the docker env file `SIPRIG_ENV_FILE` names, such as a proxy's.

The container holds the workspace alone. Where the repository of the workspace reaches outside it (a
subdirectory, a worktree, a submodule), git does not work there, and `up` says so and names what
`up --repository` mounts, at their own paths: the top of the work tree, in place of the workspace it
holds, and the git directory where it lies outside that top. It is refused where the workspace is in no
repository, and never the default: the holder of the MCP token then writes in the whole repository
([Tests for another project](../../docs/guide/agent-on-the-rig.md#tests-for-another-project)).

## Proof

`test/minimal-pack/` is a throwaway pack: one package, one verb, a setup. With the base
built:

```
kit pack test/minimal-pack --tag <t> --base siprig:<tag>
docker run --rm --entrypoint cat minimal-rig:<t> /opt/siprig/image/wrapper > minirig
./minirig init <empty dir> && ./minirig -w <dir> up && ./minirig -w <dir> hello && ./minirig -w <dir> down
```

`up` answers with the site's URL, whose `/api/config` names the pack's title.
