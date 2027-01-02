# An example pack on a foreign system

This pack runs the rig against a system that the rig neither builds nor starts. Here it is FreeSWITCH, in
a container that you bring up by hand. Nothing in the rig asks the system to be this repository's. The
lane says where the system takes SIP and where the called party answers, and each call is judged by
what the rig's parties saw and heard. FreeSWITCH is not under test.

Copy `lanes/freeswitch.toml` to start a lane of your own.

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

A system that relays audio under a source of its own, as FreeSWITCH does, is judged by what each
party would hear. That is the default of a lane in this short form.

## Run it

You need docker, node 22.18 or later, a postgres server, the TypeScript workspace
(`pnpm -C ts install`) and two binaries of this tree
(`cargo build -p pivot-replay -p pivot-schema`).

Bring the system up. `down` removes only a container that `up` made.

```bash
ts/foreign-system-example/freeswitch/container up
```

Make the store, then run the campaign. `DATABASE_URL` names a database that is missing, empty or
already the rig's.

```bash
cd ts
export SIPRIG_PACK=$PWD/foreign-system-example DATABASE_URL=postgres://…
siprig/node_modules/.bin/tsx siprig/src/store-cli.ts migrate
REPLAY_BIN=../target/debug/pivot-replay PIVOT_SCHEMA_BIN=../target/debug/pivot-schema \
siprig/node_modules/.bin/tsx siprig/src/campaign-cli.ts run --campaign foreign-system-example
```

It places two calls, one that the caller ends and one that the called party ends, and prints `PASS`
or `FAIL` for each with its directory. What FreeSWITCH logged during a call is attached to it. If
each call times out, the container is not up. The run says so at its start.

`--campaign foreign-system-media` plays the media cases instead. Four of them fail on FreeSWITCH, and
`media-matrix.ts` says why.

```bash
ts/foreign-system-example/freeswitch/container down
```

A workspace has its own lanes and does not read the pack's. To use this lane there, copy
`lanes/freeswitch.toml` and `targets/container/freeswitch.toml` into it.
