# The pivot: one call, as a document that replays

A pivot (`pivot_version: 3`, `scenario.json` beside its `resources/`) is the document between a
capture and a test. It lists every message of a call in order, each leg's party and number, and
what the run must check. One interpreter replays it against any lane.

- **Captured**: generated from a capture. It holds what the packets show and nothing else, so lint
  refuses in it what a person decides: an alternative, a field check, a fault, or an
  absence tolerated without the cut naming why.
- **Authored**: written by hand. It may use the whole format.

The generator decides and the interpreter obeys. A corner case is a field of the document. Where the
document does not say what to do, the run refuses by name.

```sh
cargo run -p pivot-schema -- schema pivot        # every field and what it means
cargo run -p pivot-schema -- lint scenario.json  # what a document may not say, and the fix
cargo run -p pivot-schema -- fmt scenario.json   # its one byte form
```

The structs of `crates/pivot-schema` are the format, and their worked examples its
`tests/fixtures/`. `crates/pivot-interpreter` runs a document, `ts/pipeline` cuts one from a capture.

## What it does not carry

- A REFER with `Replaces` (attended transfer): the generator refuses such a call.
- Loops, conditions or jumps. The code that writes the document unrolls what repeats.
- The system, the network and the faults a case needs. It names them as tokens (`case.requires`), and the
  lane meets them.
- HTTP bodies. The tooling compiles a lane's routing from `calls` before the run.
- A captured stream's audio and digits. `media` holds its shape, and the packets stay in the raw capture.
