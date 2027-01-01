# Upgrade the test rig

What a new version of the rig asks of a workspace, of a pack and of a program built on it, newest
first. A change that asks nothing is not here.

Each section names the last version it is for, by its commit. Read each section whose commit is your
version or a later one. The version of an image is a label:

```
docker image inspect -f '{{index .Config.Labels "org.siprig.base.commit"}}' <image>
```

Each section starts with who has nothing to change. `rigref` is the wrapper of the reference pack:
use the name of yours.

## How to upgrade

With an image, get the wrapper from the new image, because a wrapper names its image. Keep the old
image until you are sure of the new one: the old wrapper is in it.

```
rigref down
docker run --rm --entrypoint cat <new image> /opt/siprig/image/wrapper > rigref.new
install -m 755 rigref.new "$(command -v rigref)"   # over the old one: else `up` starts the old image
rigref up
rigref status                                      # names the image that runs
```

With a checkout, install the packages, build the replay binary again, then migrate the store:

```
pnpm -C ts install --frozen-lockfile
SIPRIG_WORKSPACE=<workspace> ts/siprig/node_modules/.bin/tsx ts/siprig/src/store-cli.ts migrate
```

## For a version up to d5398af33 (2026-12-31)

**You have nothing to change** if you use the image with its wrapper, no case file of yours exports
the name `checks` or imports a package that your workspace does not have, no two of your lanes state the same address, and you wrote no collector, no part
and no program that starts or stops a run. [The workspace and its store](#the-workspace-and-its-store)
tells what the first start does.

### The workspace and its store

**The store takes one migration, `28_fuzz_jobs`.** `up` applies it. It first writes a dump,
`backups/<time>-before-28_fuzz_jobs.dump`. Runs, jobs and captures stay. In a checkout, each command
that reads the store refuses until you migrate it:

```
the run store has 1 pending migration(s), the last 28_fuzz_jobs: apply its migrations first
```

A migration goes forward only. [Go back](#go-back) tells how to return to the old version.

**Each start completes `.gitignore`.** It adds a line for each directory that a run writes, such as
`/runs/`, `/pgdata/` and `/pcaps/`, and for the token of the MCP server. Your lines stay. In a
workspace that is a git repository, the file shows as changed: commit it. A line that you delete comes
back at the next start. To commit one of these directories, replace its line with the opposite,
such as `!/pcaps/`.

**The base reads `[campaign.<name>]` of `rig.toml`.** It ignored the table before. The campaign shows
on the site, and it replaces a campaign of the pack that has the same name. Look for such a table in
your `rig.toml`. Its `cases` start from the workspace, and one that finds no file stops the run with
`cases/*.ts names no file under <workspace>`.

### Case files

**A case source can check its calls in code, by an export named `checks`.** A file that already
exported this name for its own use does not compile now. Rename your export. `rigref campaign
validate` names the file, with one of:

```
its `checks` is no plain record of functions by case: write `export const checks: Checks = { "<case>": (call) => [] }`
its `checks` names <x>, which is no case of it: its cases are …
its check of <case> is no function
```

**A case file of the workspace gets the packages that the rig offers.** They are `effect`,
`@sip/basic-case`, the modules that the pack names in `[modules] imports`, and those of node. This has two
effects on a file that imports by name.

- `effect` is the rig's, also where your workspace has its own. Yours is used only for a module that
  the rig's does not have. If you need a function of another version, import it by a relative path.
- A package that only the rig has, not offered, is refused. Install it in your workspace, or import what
  is offered:

  ```
  Cannot find <name>. A case file imports by name effect, @sip/basic-case, … and node's own modules
  ```

An import of your own packages and of an alias of your `tsconfig.json` does not change.

### Lanes and parts

**A run locks the addresses of its lane, no longer the name of the lane.** On a real clock, a lane
takes a lock on each address that its file or one of its parts states as `host:port`. It holds them only
while a batch runs. This has three effects.

- Two lanes that state the same address wait for each other. The second run says for whom, waits 15
  minutes, then fails:

  ```
  [lock] waiting for lane <id> (127.0.0.1:8080), held by pid <n> (<run>, since <time>)
  ```

  If the address is that of a system that several lanes use at the same time, set `"shared": true` in
  the `x-siprig` of the part's schema. All the lanes of one job must then name the same file of that
  part, or none.
- Two lanes that share no address run at the same time, on a real clock too. A run no longer has the
  machine for itself. If your cells are sensitive to the load, start one run after the other. A red
  cell says it in its report: `the box: ran at the same time: …`.
- A port that your system listens on is locked only if a part states it as `host:port`. A port number
  alone and a URL are not read. Nothing tells you: the second system stops because it cannot bind. If
  two of your lanes stand a system on one such port, write the port as `host:port`.

Do not run the old and the new version at the same time on one directory of locks. The locks of a lane
have other names, thus neither sees the lanes of the other.

### Collectors

**The reference collectors lock the file, not a name.** `call-records` and `sut-log` had
`locks = ["reference-cdr-file"]` and `locks = ["reference-sut-log"]`. They now have
`locks_on = ["cdr-file.file"]` and `locks_on = ["runner-log.file"]`: the lock is on the value that the
part holds on the lane. If your collector used one of these names to keep off the same file, it does not
any more, and nothing tells you. Use the same `locks_on`. The part must be in `needs`, else the
manifest is refused:

```
locks_on: <part>.<field> is a field of a part it does not need
```

**The lane is not held for the whole job.** A batch collector still runs while its lane is held. These
do not:

- a pre-check (`at = "before"`), of a batch or of a job;
- a job collector, between two batches and after the last.

If one of yours changes or empties something that another run uses, give it a lock: `locks`, or
`locks_on`. Nothing tells you.

**A packet capture holds one batch.** The base deletes the file of the `sip-capture` part each time it
starts the runner. A job collector that reads this file, such as a copy of the old reference `capture`,
sees only the calls of the last batch. Set `scope = "batch"` and remove its `open` step, as the
reference one does.

### Programs that stop a run

**A stop ends the calls first.** The system under test receives a CANCEL or a BYE for each call, and an
INVITE that it sends after the stop gets a 480. A stop takes up to 12 seconds. This touches a script
that sends a signal and does not wait:

- `replay batch` ends its calls on SIGTERM, SIGINT or SIGHUP, or when the process that started it dies.
  It writes the line of each cell, writes no `end` line, and exits 143. The exit code of a stopped cell is 5.
- `callfuzz-loadgen` ends its calls on SIGTERM or SIGINT in 10 seconds at most, then writes its report,
  as at the end of its duration.

Wait 15 seconds before you send SIGKILL. A second signal ends each of them at once.

### Programs of a pack

This part is for a pack that ships its own commands, its own site or its own replay binary.

**The pack's own `siprig-workspace`** must accept `init <dir> --mcp`. Without it, `init --mcp` of the
wrapper fails on an unknown flag.

**The pack's own `siprig-campaign`** receives `--campaign <name>` for the campaigns of the workspace
too: the base's site offers their start. If it looks for the name in `pack.toml` only, it refuses them.
Read them with `definedOf` of `ts/siprig/src/base-campaigns.ts`.

**The pack's own site** serves `/mcp` only if it mounts `McpRoute.layer(modules)` of
`@sip/site/mcp-route`. The base's site does it.

**A script that took the lock of a lane by its name** (`Locks.exclusive("lane-<id>", …)`) keeps no run
away now. Use `Session.forLane({ lane, patience }, what)`. Nothing tells you.

**`run(...)` of a session and a fuzz job go through no command of the pack.** `run(...)` starts the
runner and the replay binary itself, a fuzz job the generator of calls. If your `siprig-replay` or
`siprig-campaign` prepares a lane, prepare it in the runner and in the replay binary too. Else
`run(...)` fails on that lane. `campaign.start` does use the pack's campaign command: it starts
`siprig-campaign run`.

**A fuzz job puts the caller, the called party and the transfer target on one IP address**, on three
ports. A system that tells its trunks by the source address refuses these calls. Give the caller and the
transfer target their own address in the `[fuzz]` table of the lane file, beside `called`:

```toml
caller = "127.0.0.2:5171"
transfer = "127.0.0.3:5171"
```

**A `fuzz` job names `--audio` or `--no-audio` on the line of its command.** A command of the pack's own
for that kind takes both.

**TypeScript.** Run the typecheck of the pack. It names each of these:

| Message | Edit |
|---|---|
| `Property 'fuzz' is missing in type …` on a record by `JobKind` | Give the command of a `fuzz` job. If the pack has none, use `Exclude<JobKind, "fuzz">` and fail with `Launcher.LaunchUnstated` |
| `'session' does not exist` on `replay/build` | `ReplayBuild.ready(options)`. It takes no lock |
| `'forReplay' does not exist` on `session` | `Session.forLane` for the lane, `Session.forLoad` for a run of more than 100 cells |
| `Expected 4 arguments, but got 5` on `asJob` | Remove the lock argument. Give it to the run's phases as `environment` |
| `Expected 3 arguments, but got 2` on `exclusively` | Add `{ patience: { waitMs } }`. It waits for the other run, it does not refuse at once |
| The object given to the phases is not assignable | Add `environment`, and `environmentFree`: the job collectors that use nothing of the environment after the calls |
| `ready` of a `LaneHosting` is not assignable | Make it a function, `(lanes, watch) => Effect` |
| `missing the following properties from type 'BatchHost': gates, hangup` | In a test double, add both. The gates of the end line are `endGates` |

`Session.Held` holds the name of the holder in `held`, and the full sentence in `message`. Print
`message`.

**Rust.** A replay binary on `pivot-replay` does not build until:

- each `HostedLane` states `hangup`: `host.hangup(&spec_path)` for a cell of a batch,
  `HangUp::default()` for a cell alone;
- each `HostedLane` states `on_call_state`: `host.on_call_state(&spec_path)` for a cell of a batch,
  `None` for a cell alone. With it, a run in progress counts the calls that ring and that are up;
- a `match` on `Failure` without a `_` arm has `Failure::Stopped`;
- nothing calls `Host::placed`. `Registered::end` receives the cells;
- a program that builds a `Lane` of `pivot-interpreter` states its `hangup`, and one that calls
  `Bound::release` gives it a `Duration`: zero where it gave `true`, `sip_mux::RELEASE_HOLD` where it
  gave `false`.

`Registered::end` can run more than one time in a batch: at each request for the gates, then at the end.
It receives the cells since the last time, and they can be none. If yours does something that must
occur only one time, move it.

### Go back

1. `rigref down`.
2. In `rig.toml`, remove the table `[mcp]`. The old version refuses it: `mcp: not a key of rig.toml`.
3. Get the wrapper from the old image, as in [How to upgrade](#how-to-upgrade), and use
   `rigref up`.
4. Put back the dump that the upgrade wrote. All that ran after the upgrade is lost. `siprig` is the
   default name of the database. If `[database] url` in `rig.toml` names another, use it.

   ```
   rigref exec dropdb --force siprig
   rigref exec createdb siprig
   rigref exec pg_restore -d siprig <workspace>/backups/<time>-before-28_fuzz_jobs.dump
   rigref restart
   ```
