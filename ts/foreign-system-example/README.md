# An example pack on a foreign system

A pack of the rig (ADR-0060) against a system the rig neither builds nor starts: FreeSWITCH, in a
container someone brings up by hand. It shows that nothing in the rig requires the system to be
one of this repository's: the lane states where the system takes SIP and where the called
endpoint binds, and every call is judged by what the rig's endpoints saw and heard. FreeSWITCH
is not what is tested; it is configured as plainly as it allows, and the cases hold nothing of
it.

| What | Where | What it shows |
|---|---|---|
| the lane | `lanes/freeswitch.toml` | a standing lane (ADR-0060 appendix §11): FreeSWITCH at `127.0.0.1:5380` for both sides, media through it, the callers on loopback at ports the OS places, the called endpoint at the fixed `127.0.0.1:5382`, the cells at once by the dialled number, its media judged by audio, no runner part |
| the cases | `cases.ts` | two basic calls written with the reference pack's call kit (`../reference-pack/calls/shared/call.ts`): INVITE with an offer, 180 with no description, 200 with the answer, ACK, 600 ms of synthetic PCMU each way, BYE; Alice hangs up the call to `5550101`, the called party the call to `5550102` |
| the collector | `collectors/container-log/`, `parts/container.schema.json`, `targets/container/freeswitch.toml` | a batch collector of the pack's own: what docker logged of the container over each call's time window, attached to the cell as a `log`; informative, it adds no verdict line |
| the system | `freeswitch/conf/freeswitch.xml`, `freeswitch/container` | FreeSWITCH's whole configuration, hand-written, and the script that brings its container up and down |

## The system

The image is `safarov/freeswitch:1.10.12`, pinned by its digest in `freeswitch/container`: a
public, minimal and widely pulled build of FreeSWITCH, at a fixed release tag rather than
`latest`, so that every run meets the same FreeSWITCH. The script runs FreeSWITCH itself as the
entrypoint, so that the image's own start script neither writes its stock configuration nor
starts anything beside it (it starts an Erlang port mapper on every address), on the host's
network, with `conf/` mounted read-only as `/etc/freeswitch`, and with the image's health
check off (it asks an event socket this configuration does not load).

The configuration loads four modules (the log, SIP, the XML dialplan, the bridge) and one SIP
profile, `example`:

- SIP and RTP on `127.0.0.1`, SIP at port 5380 (UDP and TCP), RTP on ports 30000 to 30039,
  below the range the OS places ports in;
- no authentication, no registration, no presence: any caller reaching the address is served;
- PCMU alone, both ways, with telephone events (`dtmf-type` `none`) and comfort noise
  (`suppress-cng`) set off: its descriptions offer payload type 0 alone, as the cases' do;
- session timers and reliable provisionals (`enable-timer`, `enable-100rel`) set off: its
  INVITE supports neither (`Supported: path, replaces`), so it asks for no refresh and no PRACK
  the cases would have to answer;
- every SIP message it sends and receives in its log (`sip-trace`, which logs at the `console`
  level, so the log's map takes `console` beside the others), which goes to standard output, so
  to `docker logs` and to each cell's log;
- a dialplan with one extension: the dialled number `5550101` or `5550102` is bridged to
  `sip:<number>@127.0.0.1:5382`, the lane's called address. No other number matches it.

What it sends that a case handles: a 100 Trying to each INVITE, which the kit records on the
caller's leg. Nothing else of its own reaches an endpoint: no re-INVITE, no UPDATE, no early
media. The RFC audit of the endpoints' wire found nothing on either call. Its descriptions state
`127.0.0.1` in every `c=` line; the `o=` line of its answer to the caller states an address of
the host other than loopback, which `ext-sip-ip` and `ext-rtp-ip` set to `127.0.0.1` do not
change. An `o=`
line identifies the session (RFC 4566 §5.2): no endpoint sends media to it.

## Running it

Prerequisites: docker; a node that runs a TypeScript file with its types stripped by default
(the collector's `run` is `node main.ts`); the TypeScript workspace installed (`pnpm -C ts install`); the replay binary and
`pivot-schema` built from this tree (`cargo build -p pivot-replay -p pivot-schema`); a
postgres server for the store.

Bring the system up, run the campaign, bring it down:

```bash
FREESWITCH_CONTAINER=freeswitch-example ts/foreign-system-example/freeswitch/container up
# ... the campaign, below ...
FREESWITCH_CONTAINER=freeswitch-example ts/foreign-system-example/freeswitch/container down
```

`up` refuses a container of that name that exists, labels the one it starts
`siprig.example=foreign-system-example`, and returns once the SIP profile runs. `down` removes
only a container of that name bearing that label.
The lane's `container` part reads the same variable (`siprig-freeswitch-example` where unset),
so the collector reads the log of the container the script started.

The campaign is the base's campaign run (`ts/siprig/src/campaign-cli.ts`, `siprig-campaign run`
in an image of the base), with the replay binary and `pivot-schema` built from this tree, on the
store `DATABASE_URL` names, brought to its schema by `siprig-store migrate`. Neither names a
workspace:

```bash
cd ts
export SIPRIG_PACK=$PWD/foreign-system-example DATABASE_URL=postgres://…
siprig/node_modules/.bin/tsx siprig/src/store-cli.ts migrate
REPLAY_BIN=../target/debug/pivot-replay PIVOT_SCHEMA_BIN=../target/debug/pivot-schema \
SIPRIG_SESSIONS=<dir> SIPRIG_LOCKS=<dir> FREESWITCH_CONTAINER=freeswitch-example \
siprig/node_modules/.bin/tsx siprig/src/campaign-cli.ts run --lanes freeswitch --out <dir>
```

With no workspace, `migrate` creates and migrates a missing or empty store and refuses one
that holds data and has a pending migration, since its dump goes into a workspace's
`backups/`. `SIPRIG_SESSIONS` (the cells' bundles) and `SIPRIG_LOCKS` (the run's lock) are
under the checkout's `rig-work/` where unset. The run prints its `summary:` link only to a site
something states: `SIPRIG_SITE_URL` or `SIPRIG_SITE_PORT`, or a named workspace's `[site]`. With the
container stopped, every cell is refused at once, before any call, naming `127.0.0.1:5380` and
the lane's `up`.

The manifest declares that campaign (`[campaign.foreign-system-example]`: its sources, the lane
`freeswitch`), so `run --campaign foreign-system-example` takes its lane with no `--lanes`, and
the base's site (`siprig-site`, `ts/siprig/src/site-main.ts`) over this pack lists it on its
Campaign page, even never run, with its start: the job it starts is the same campaign run.

A run naming a workspace (`SIPRIG_WORKSPACE`) reads the workspace's lanes in place of the
pack's: the pack's `lanes/` holds its default lane and part files (ADR-0060 appendix §16), and
a workspace states its own or none. To run this pack's lane from a workspace, copy
`lanes/freeswitch.toml` and `targets/container/freeswitch.toml` into it.

`test/pack.test.ts`, in this repository's checks, needs no container and no database: it loads
the lane as the campaign run reads it, the cases, and holds FreeSWITCH's configuration to both.

## What the rig does not do here

- It starts, stops and restarts nothing: the lane is `standing`, and it names no runner part.
- It reads no gauge and no call record of the system. A lane's `[not_checked]` names only a check
  a collector, a judge or an in-process gate of the pack's rig answers (ADR-0060 appendix §11),
  and nothing of this pack answers `cleanup` or `call-records`: the lane names no runner part
  and the pack defines no `call-records` collector. So the lane states nothing, its cells carry
  no `cleanup` and no `call-records` line, those claims are not judged, and no line says so:
  that is the limit of this lane.
- It sends no `X-Api-Call`: FreeSWITCH routes each call by its own dialplan.
- It ties no log line to its call: a cell's log is what docker logged of the container over the
  cell's time window, from its start to a second past its end, so it carries whatever else the
  system did then, the lines of a call before or after it included.

## Calls at once on one called address

Both calls reach the one called address, `127.0.0.1:5382`, and run at once. The dialplan keeps
the dialled number in the Request-URI of the INVITE it sends the called endpoint, so the lane
states `[correlation] strategy = "ruri-user"` (ADR-0060 appendix §11): each arrival there goes
to the cell that dials its number, and a request tied to no running cell is answered as an
endpoint knowing no such call answers it, logged, and fails nothing. Each case dials a number of
its own; two cases dialling one number would run in turn.

## Media through FreeSWITCH

FreeSWITCH relays each party's audio under an RTP source of its own, another SSRC than the
endpoint sent, with numbering of its own. Judged by packets (a packet heard where its SSRC,
sequence number and timestamp are the ones its endpoint sent), each stream would be heard by no
endpoint. So the lane states the other model, `[media] judged_by = "audio"` (ADR-0060 appendix
§11): each listener's packets go through a playout receiver, and the audio sent is compared with
the audio played out. On this lane each direction is heard from its first frame, with 28 of its
30 frames played out: 40 ms lost, inside the 200 ms the judgement takes as normal, and each cell
passes its `media` line.
