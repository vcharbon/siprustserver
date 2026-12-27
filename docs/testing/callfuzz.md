# Fuzzed calls at a system you do not run

`callfuzz-loadgen` places calls drawn from a seed at any element that routes a call to the
generator's callee: a B2BUA, a proxy, a gateway. Each draw is legal SIP, and the calls are judged
on the wire and on their endings alone, so a failing call is the element's or the fuzzer's own
defect. Every flag is in `--help`; this page is the order of work.

## Run

The element under test is at `192.0.2.5:5060`, the generator's host at `192.0.2.1`. The caller
sends from port 6000 (`--base-port`) and the callee listens on the next one: route the calls to
`192.0.2.1:6001` first.

```bash
cargo build --release -p callfuzz-load -p callfuzz

mkdir run
CALLFUZZ_DRAWS=run/draws.jsonl ./target/release/callfuzz-loadgen \
  --target 192.0.2.5:5060 --bind-ip 192.0.2.1 --correlate to-user \
  --scenario fz_cell=1 --fuzz-black-box --fuzz-cells xfer=none \
  --cps 5 --duration 60 --auto-retransmit --background-record-every 1 \
  --out-dir run --message-records run/message-log.jsonl --message-records-whole
```

- `--fuzz-seed` picks the calls: two runs of one seed place the same ones.
- `--fuzz-cells xfer=none` leaves out the calls a REFER transfers. Drop it for an element that
  relays REFER.
- `--correlate header` instead of `to-user` for an element that rewrites the called number and
  relays the `X-Loadgen-Id` header.
- A new directory per run: its files are appended to.

## What `--fuzz-black-box` leaves out

What a compliant element may fail. A `--fuzz-rate`, or a dimension `--fuzz-cells` names, holds
over it.

| Left out | Why | Put it back when |
|---|---|---|
| `end=keepalive-unanswered` | a callee silent in the talk phase ends the call only where the element pings its dialogs, which no RFC asks for | it pings: `--fuzz-cells end=keepalive-unanswered` |
| `end=prack-unanswered` | when an unanswered PRACK ends the call, and how, is the element's choice | it ends the call: `--fuzz-cells end=prack-unanswered` |
| `copy` | the copies are timed off transaction holds, which a compliant element may free at another instant | its transaction holds are the RFC's own: `--fuzz-rate copy=5` (0 in any run unless stated) |
| `nat` | a Via names a port nobody listens on, with `rport`: RFC 3261 §18.2.2 alone answers at that port, RFC 3581 at the right one | it implements RFC 3581: `--fuzz-rate nat=20` |
| `origin-break` | a party breaks its own `o=` line (RFC 3264 §8), and an element that relays descriptions passes the breach on | it writes its own `o=` line: `--fuzz-rate origin-break=5` |
| the probes | an `OPTIONS` in the dialog asks which party took it: an element may answer in the peer's place | no flag does: state the other rows without the preset |

A caller in code starts from the same draw, `callfuzz::FuzzConfig::black_box()`.

## Read

```bash
./target/release/callfuzz-out judge run         # the verdict, and run/TRIAGE.md
```

Start with `TRIAGE.md`: a row per failure mode, one call's ladder for each, the words of the draw
that tell its calls from the passing ones, and the command that places the call again.

## Reduce

Both verbs place calls: the element is still running, the generator's run has ended.

```bash
./target/release/callfuzz-out replay run <seed> --times 5
./target/release/callfuzz-out minimise run <seed>
```

- `replay` says how many of the 5 calls failed, and how. Fewer than 5: the failure needs a race
  or a state the call alone does not make.
- `minimise` holds the failure the call showed first and takes away what it drew, one dimension
  at a time. A dimension kept is part of the cause; the cell (who hangs up, how it ends) is never
  reduced. Allow the length of the call per dimension, half a minute or more where a request goes
  unanswered.
- It ends on the shortest `replay` that still fails and on the generator's own command, for a
  report to whoever runs the element.

## Compare

```bash
./target/release/callfuzz-out compare run-a run-b                   # the same seed, before and after a fix
./target/release/callfuzz-out signatures run-b --baseline run-a     # only the failure modes run-a lacks
```
