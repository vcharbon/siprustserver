# E2E test-management architecture

An end-to-end test is pulled apart into four axes, each written and read on its own.

- **Callflow shape**, compiled Rust in a registry: the message sequence, written on the harness's
  `Agent` DSL over a declared input (From, To, Request-URI, headers, timers, and a shape's own
  extras).
- **Infra shape**, compiled Rust: the topology and the clock. Simulated, every element is in one
  process on a paused clock. Real, the agents hold sockets and the system under test is external.
- **Endpoint config**, JSON: the addresses, the clock and the receive timeout of an infra shape's
  roles.
- **Test case**, JSON: the input, the checks ([ADR-0019](0019-e2e-check-model-and-anchors.md)) and
  the callflow shapes it can drive.

One callflow shape runs unchanged over any infra shape. A shape therefore never names an address, a
registered AOR or a header that only one topology needs. The layout resolves each callee role and
turns the shape's logical INVITE into the one on the wire (the egress policy). Signalling and media
both pass through `SignalingNetwork`, and a paused clock advances while a receive waits, so the same
send and expect lines run on both clocks.

Topology, sequence, addresses and assertions written in one test function cannot be run over two
topologies, and their results cannot be read by a tool.

The campaign runner, the results and the site are the rig's
([ADR-0060](0060-the-rig-is-a-pluggable-base.md)).

## Rejected

- **A subprocess or `cargo test` per run.** Passing the configuration in is awkward, scenarios cannot
  be listed or parameterised, and results come back by reading files.
- **Sequences as JSON steps in place of Rust.** They lose what the DSL generates (Via, tags, CSeq),
  and a fork, a PRACK or a re-INVITE is awkward as flat data.
