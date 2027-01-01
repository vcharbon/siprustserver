# `tooling/siprig/` — the image kit

The rig's images: the base image `siprig:<tag>`, built from this repository, and a pack's image
`<name>-rig:<tag>`, built from the base one and the pack's `pack.toml`. `kit --help` has the
verbs, the options and what the images' labels state; the wrapper beside a pack's image loads it
and runs it over a workspace (`<wrapper> --help`).

What a new version asks of a workspace, a pack or a program built on the rig is
[Upgrade the test rig](../../docs/guide/rig-upgrade.md): a change that asks something of one adds
its entry there.

## The base image

| Path | Holds |
|---|---|
| `/opt/siprig/ts` | this repository's `ts/` workspace, installed, the viewer app built |
| `/opt/siprig/bin` | `sipflow`, `pivot-schema`, the generator of drawn calls and its reader (`callfuzz-loadgen`, `callfuzz-out`), and the plain replay binary as `replay` (`SIPRIG_BIN_DIR`, first on `PATH`) |
| `/opt/siprig/image/bin` | the base's commands, after `/opt/siprig/bin` on `PATH` |
| `/opt/siprig/image/stamp` | one `<component>.env` per checkout built in: `SHA`, `BRANCH`, `DIRTY`, `DIFF`, `DIR` |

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
it. Each service runs a base command by name.

A pack replaces a base command by shipping an executable of the same name among its
binaries: they land in `/opt/siprig/bin`, ahead on `PATH`. A pack's `replay` replaces the
plain one the same way. A pack's `siprig-<verb>` is the wrapper's verb `<verb>`, run in the
running container with the store's environment, marked busy while it runs; each line
`#   <verb> <args>  <what>` of its header is a line of `<wrapper> --help`. A pack's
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
`Pack`) there and refuses, before any build, exit 2, naming the key:
a key the schema does not name; a path the manifest names that the staged tree does not
hold as that key needs it (an ignored file, or one of a nested repository, is not staged),
or that leads out of it once its links are followed; an `[image] binaries` directory the
pack does not hold (it is read where the pack lies: build output its checkout may ignore),
or a link in it to nothing; an `[image] packages` entry that is no Debian package name.
It then builds:

- the pack's tree at `/opt/siprig/pack` (`SIPRIG_PACK`): the files its checkout tracks or
  holds untracked, ignored files left out (the whole directory where it is in no checkout);
- what its `[image]` table adds;
- the pack's stamp `<component>.env` (`DIR=/opt/siprig/pack`), `SIPRIG_COMPONENT`, and the
  labels `org.siprig.pack`, `org.siprig.wrapper`, and, for a pack in a checkout,
  `org.siprig.pack.commit`, `org.siprig.pack.dirty` and `org.siprig.pack.diff`, the stamp's
  values (`kit stamp <dir>` prints them);
- the wrapper named by `wrapper`, written from `wrapper` here naming the image by
  `render-wrapper <wrapper> <image:tag>` (which a pack's own tests run too): at
  `/opt/siprig/image/wrapper` in the image, and beside the tarball `kit tar` writes.

## Proof

`test/minimal-pack/` is a throwaway pack: one package, one verb, a setup. With the base
built:

```
kit pack test/minimal-pack --tag <t> --base siprig:<tag>
docker run --rm --entrypoint cat minimal-rig:<t> /opt/siprig/image/wrapper > minirig
./minirig init <empty dir> && ./minirig -w <dir> up && ./minirig -w <dir> hello && ./minirig -w <dir> down
```

`up` answers with the site's URL, whose `/api/config` names the pack's title.
