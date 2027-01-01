# An example pack on a foreign system

A pack of the rig (ADR-0060) against a system the rig neither builds nor starts: FreeSWITCH, in a
container someone brings up by hand. It shows that nothing in the rig requires the system to be
one of this repository's: the lane states where the system takes SIP and where the called
endpoint binds, and every call is judged by what the rig's endpoints saw and heard. FreeSWITCH
is not what is tested; it is configured as plainly as it allows, and the cases hold nothing of
it.

| What | Where | What it shows |
|---|---|---|
| the lane | `lanes/freeswitch.toml` | [a lane in the short form](#a-lane): FreeSWITCH at `127.0.0.1:5380` for both sides, media through it, the callers on loopback at ports the OS places, the called endpoint at the fixed `127.0.0.1:5382`, the cells at once by the dialled number, its media judged by audio, no runner part |
| the cases | `cases.ts` | two basic calls written with the reference pack's call kit (`../reference-pack/calls/shared/call.ts`): INVITE with an offer, 180 with no description, 200 with the answer, ACK, 600 ms of synthetic PCMU each way, BYE; Alice hangs up the call to `5550101`, the called party the call to `5550102` |
| the media matrix | `media-matrix.ts` | the reference pack's 36 media cases for a system that answers a re-INVITE itself, on `5550201` to `5550299`, the campaign `foreign-system-media`; [four of them fail](#the-media-matrix) |
| the collector | `collectors/container-log/`, `parts/container.schema.json`, `targets/container/freeswitch.toml` | a batch collector of the pack's own: what docker logged of the container over each call's time window, attached to the cell as a `log`; informative, it adds no verdict line |
| the system | `freeswitch/conf/freeswitch.xml`, `freeswitch/container` | FreeSWITCH's whole configuration, hand-written, and the script that brings its container up and down |

## A lane

A lane says where the system is, where the callers are and where the called parties are. The
shortest one:

```toml
system = "192.0.2.10:5060"     # or { caller_side = "…", called_side = "…" }
caller = "192.0.2.20"          # the callers' host; the system's own where it is on loopback
called = "192.0.2.21:5060"     # a list: the n-th called party at the n-th; a host alone: any port
```

A party whose SIP goes over TCP or TLS is a table in place of the string. A customer over TLS that
the system never connects to, calling a core on UDP:

```toml
system = { caller_side = "192.0.2.10:5061", called_side = "192.0.2.10:5060" }
called = "192.0.2.21:5060"

[caller]
at = "192.0.2.20:5061"
transport = "tls"
listens = false                    # the system never connects to it
certificates = "../certificates"   # ca.pem, customer.pem and customer.key
name = "customer"                  # the name its own certificate is for
system_name = "sbc.example"        # the name the system's certificate is for

[correlation]                      # its calls share one connection: what tells them apart
strategy = "to-user"
```

The calls of the core to the customer are a second file, its ends swapped. `help("lane")` in a
session ([Test with an AI agent](../../docs/guide/agent-on-the-rig.md)) gives every other key with
its default.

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

- SIP and RTP on `127.0.0.1`, SIP at port 5380 (UDP and TCP), RTP on ports 30000 to 31999,
  below the range the OS places ports in, an even one for each of the 1000 channels;
- no authentication, no registration, no presence: any caller reaching the address is served;
- PCMU alone, both ways, with telephone events as RFC 4733 states them (`dtmf-type` `rfc2833`)
  and comfort noise set off (`suppress-cng`);
- session timers set off (`enable-timer`), so it asks for no refresh the cases would have to
  answer, and reliable provisionals on (`enable-100rel`), which only a case whose endpoints use
  them sees;
- every SIP message it sends and receives in its log (`sip-trace`, which logs at the `console`
  level, so the log's map takes `console` beside the others), which goes to standard output, so
  to `docker logs` and to each cell's log;
- a dialplan with two extensions: a dialled number `55501xx` or `55502xx` is bridged to
  `sip:<number>@127.0.0.1:5382`, the lane's called address, and a drawn call to the user of its To
  there ([Drawn calls](#drawn-calls)). Nothing else matches it;
- up to 1000 channels and 200 new ones a second, two channels a call: a fuzz job holds many calls at once.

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
`backups/`. `SIPRIG_SESSIONS` (the cells' bundles) and `SIPRIG_LOCKS` (the runs' locks) are
under the checkout's `rig-work/` where unset. The run prints its `summary:` link only to a site
something states: `SIPRIG_SITE_URL` or `SIPRIG_SITE_PORT`, or a named workspace's `[site]`. With the
container stopped, the run warns that nothing takes SIP at `127.0.0.1:5380`, with the lane's
`up`, and its calls time out.

The manifest declares that campaign (`[campaign.foreign-system-example]`: its sources, the lane
`freeswitch`), so `run --campaign foreign-system-example` takes its lane with no `--lanes`, and
the base's site (`siprig-site`, `ts/siprig/src/site-main.ts`) over this pack lists it on its
Campaign page, even never run, with its start: the job it starts is the same campaign run.

A run naming a workspace (`SIPRIG_WORKSPACE`) reads the workspace's lanes in place of the
pack's: the pack's `lanes/` holds its default lane and part files, and
a workspace states its own or none. To run this pack's lane from a workspace, copy
`lanes/freeswitch.toml` and `targets/container/freeswitch.toml` into it.

## What the rig does not do here

- It starts, stops and restarts nothing: the lane is `standing`, and it names no runner part.
- It reads no gauge and no call record of the system: the lane names no part to read them from,
  so its cells carry no `cleanup` and no `call-records` line.
- It sends no `X-Api-Call`: FreeSWITCH routes each call by its own dialplan.
- It ties no log line to its call: a cell's log is what docker logged of the container over the
  cell's time window, from its start to a second past its end, so it carries whatever else the
  system did then, the lines of a call before or after it included.

## Calls at once on one called address

Both calls reach the one called address, `127.0.0.1:5382`, and run at once. The dialplan keeps
the dialled number in the Request-URI of the INVITE it sends the called endpoint, so the lane
states `[correlation] strategy = "ruri-user"`: each arrival there goes
to the cell that dials its number, and a request tied to no running cell is answered as an
endpoint knowing no such call answers it, logged, and fails nothing. Each case dials a number of
its own; two cases dialling one number would run in turn.

## Drawn calls

The lane's `[fuzz]` table lets a fuzz job run on it (`docs/testing/callfuzz.md`): the generator is
the called party at `127.0.0.1:5382`, and tells its calls apart by the user of the To, `lg` and 32
hexadecimal digits. FreeSWITCH writes the To of the call it places from the user it dials, so the
dialplan dials that one, whatever the caller's Request-URI names. `black_box = true` leaves out the
calls that a compliant system may fail.

`cells` and `rates` leave out what this FreeSWITCH does not pass, so that a run that fails says
something new. `cells` holds these:

| Left out | What FreeSWITCH does |
|---|---|
| a second fork (`win=`) | it sends no PRACK to a reliable provisional of a second early dialog |
| an UPDATE (`early=update`, `then=update` and the like) | it answers with the description of before, or a stream the offer did not have |
| an `OPTIONS` in the call | it answers for the peer |
| `end=bye-crossing-ack`, `end=ack-withheld` | it does not end the call in time, or its BYE has no Contact the audit asks for |

`rates` holds these, each at 0:

| Rate | What FreeSWITCH does |
|---|---|
| `payload` | a display name that holds an escaped line end reaches the called party with the line end itself, and the message no longer parses |
| `info` | it answers 400 to some bodies of an INFO |
| `offer` | an INVITE with no offer gets 480, a multipart body 400 or 406 |
| `codec` | it states PCMU alone to each party, so the codecs one of them offers beside it never reach the other |

## Media through FreeSWITCH

FreeSWITCH relays each party's audio under an RTP source of its own, another SSRC than the
endpoint sent, with numbering of its own. Judged by packets (a packet heard where its SSRC,
sequence number and timestamp are the ones its endpoint sent), each stream would be heard by no
endpoint. So the lane takes the other model, `audio`, the default of a lane in the short form:
each listener's packets go through a playout receiver, and the audio sent is compared with
the audio played out. On this lane each direction is heard from its first frame, with 28 of its
30 frames played out: 40 ms lost, inside the 200 ms the judgement takes as normal, and each cell
passes its `media` line.

## The media matrix

`siprig-campaign run --campaign foreign-system-media` plays `media-matrix.ts`: sources and
numberings that change, ports that move, digits, early media, strangers, lossy and translated
paths, each stated as a timeline. Four cells fail, and stay failed: each
names a behaviour of FreeSWITCH, in this configuration, that its case rules out.

| cell | what fails it | what FreeSWITCH does |
|---|---|---|
| a new source in mid call, clean numbering | `media-leapt` | it sends under one SSRC of its own for the whole call and lets the new source's timestamps through under it, where RFC 3550 §5.1 has one SSRC's timestamp follow one clock |
| a stranger before the party | `media-lost`, `media-heard`, `media-diverted` | it takes the first source that reaches its port as the party: the stranger is heard, and is sent the other party's audio |
| behind a filtering translator that rebinds | `media-lost` both ways | it learns a party's address at the start of the call only, so a public port that changes later is not followed |
| two reliable early dialogs talking at once | `expect-timed-out` | it relays the first fork's 183 and not the second's |
