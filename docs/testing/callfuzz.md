# Fuzzed calls at a system you do not run

`callfuzz-loadgen` places calls drawn from a seed at any element that routes a call to the
generator's callee: a B2BUA, a proxy, a gateway. Each draw is legal SIP, and the calls are judged
on the wire and on their endings alone, so a failing call is the element's or the fuzzer's own
defect. `--help` has every flag.

## Run

The element under test is at `192.0.2.5:5060`, the generator's host at `192.0.2.1`. The caller
sends from port 6000 (`--base-port`) and the callee listens on the next one, so route the calls to
`192.0.2.1:6001` first. Give that route no second destination and no no-answer time. A callee whose
`PRACK` is withheld rings past 64·T1 (32 s), and an element that gives up sooner fails the call.

```bash
cargo build --release -p callfuzz-load -p callfuzz

mkdir run
CALLFUZZ_DRAWS=run/draws.jsonl ./target/release/callfuzz-loadgen \
  --target 192.0.2.5:5060 --bind-ip 192.0.2.1 --correlate to-user \
  --scenario fz_cell=1 --fuzz-black-box \
  --cps 5 --duration 60 --background-record-every 1 \
  --out-dir run --message-records run/message-log.jsonl --message-records-whole
```

- `--fuzz-seed` picks the calls. Two runs of one seed place the same ones.
- `--system-address 192.0.2.6:5060`, repeatable, is for an element that calls the callee from another
  address than `--target`. A ladder then reads `sut` there too.
- `--correlate header` instead of `to-user` is for an element that rewrites the called number and
  relays the `X-Loadgen-Id` header.
- Give each run a new directory. A run appends to the files it finds.
- `--fuzz-rate lost-message=100` loses one named message a call, `--drop-rate`, `--late-rate`,
  `--dup-rate` and `--echo-rate` any datagram by chance. The parties send again what is lost, so a
  call fails only where the element does not recover.

`--fuzz-black-box` leaves out the calls a compliant element may fail. Its help lists them, and how to put
each back for an element that passes it.

On a lane of the rig whose file has a `[fuzz]` table (`help("lane")` in a session has its keys), the same
calls run as a job. Its directory is a run as below.

```bash
siprig-fuzz --lane reference --calls 100 --cps 5 --seed 1
```

### A program that hosts the element

A lane on the simulated clock names in `[fuzz]` a `generator` in place of an address. It is a program that
hosts the element in its own process, on a paused clock, and binds nothing. It is judged, replayed and
reduced as `callfuzz-loadgen` is, and keeps to this:

- It takes the flags that `ts/reference-pack/test/fixtures/programs/places-calls.mjs`, the smallest such
  program, lists, each as `callfuzz-loadgen` does; it may ignore `--metrics-addr`. `--cps` times
  `--duration`, rounded, is the number of calls; the rate paces nothing.
- It writes under `--out-dir` `call-outcomes.jsonl`, a line as each call ends, `audio.jsonl` where asked,
  though no call talks, and `load-result.json`, whose `meta` holds `target`, `cps` and `commandLine`, its
  own path first, and may hold `systemAddresses`, the system's addresses beside `target`, each `host:port`.
  The draws go to the file `CALLFUZZ_DRAWS` names, the messages to `--message-records`.
  It makes the directories that are not there.
- `--list-shapes`, beside `--lane` and the words of a draw, places nothing: exit 0, or a line
  `error: <why>` and another exit where they leave no call.
- It exits 0 once every call is over, whatever they came to, else with another code. SIGTERM ends it.

## A second destination

For an element that tries a second destination when the first one fails. Route the calls to
`192.0.2.1:6001`, then to `192.0.2.1:6002`, whatever user the Request-URI names, with a no-answer
time on the first route (20 s or so), and draw `fz_failover` in place of `fz_cell`:

```bash
--scenario fz_failover=1 --fuzz-failover-on 408,480,500,502,503,504
```

`--fuzz-failover-on` lists the refusals the element fails over on, these by default. It must relay any
other, and fail over on a first destination that rings too long or answers nothing. Every other flag
keeps its meaning. A node of the reference worker does it with `B2BUA_DEST2`.

## Read

```bash
./target/release/callfuzz-out judge run         # the verdict, and run/TRIAGE.md
```

Start with `TRIAGE.md`. It has a row per failure mode, one call's ladder for each, the words of the draw
that tell its calls from the passing ones, and the command that places the call again.

A ladder reads `sut` at the `target` of the run and at each of its `systemAddresses`, in
`load-result.json`. Any other address reads as a leg, so a system that calls from an address the run does not
state reads `bob -> bob`. On a lane whose target is a chain of several elements, `sut` is the whole chain,
its first element at the caller's side and its last at the called parties'.

`prack-after-invite-failure` may not be the element's fault. When a reliable provisional and the failure
arrive together, an element whose transaction layer ACKs first may still send its PRACK.

## Reduce

Both verbs place calls. Keep the element up, and let the generator's run end first.

```bash
./target/release/callfuzz-out replay run <seed> --times 5
./target/release/callfuzz-out minimise run <seed>
```

- `replay` says how many of the 5 calls failed, and how. With fewer than 5, the failure needs a race
  or a state the call alone does not make.
- `minimise` names what the failure needs, then prints the shortest `replay` and the generator's own
  command, for a report to whoever runs the element. `callfuzz-out --help` says how to read its
  `needs:` line.

After a fix, `callfuzz-out compare run-a run-b` tells two runs of one seed apart.
