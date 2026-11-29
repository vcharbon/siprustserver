# A call pins the config generation it was created under

**Status:** accepted.

**Owner:** the identity, the slot and its reading in
`crates/b2bua-core/src/config_generation.rs`; the source and the pin at creation in
`crates/b2bua/src/generation_source.rs`; the seam in `crates/b2bua/src/node/deps.rs`
(`B2buaDeps::generations`); the pin's site in `crates/b2bua/src/router/initial_turn.rs`; the
generation values in `crates/b2bua-sdk/src/config/generation_values.rs`; what a node keeps of
them in `crates/b2bua/src/generation_source/kept.rs`; what a turn reads in
`crates/b2bua/src/router/pinned.rs`; the decision's side in `crates/b2bua-decision/src/engine.rs`.
Each field's kind and each read: [appendix](appendix/0073-a-call-pins-the-config-generation-it-was-created-under.md).

Applies ADR-0016 (the core slots of a call's ext), ADR-0052 §2 (what a turn takes) and
ADR-0055 §1 (services are HA-blind).

## Context

An embedder changes its configuration while calls live: a rolling restart with a changed file
is already such a change. A takeover, a handback and a drain move the call record alone, and a
turn reads the configuration of whichever node serves it. A call can then read one
configuration at its setup, another after a takeover and the first again after a handback: its
routing, its trunk's attributes and its header rules change under it, and two nodes serve the
same call differently.

A **config generation** is one whole, validated, immutable configuration. Its identity is the
embedder's: the engine needs only to name it in the record and ask for its values.

## Decision

1. **The identity.** `ConfigGenerationId`, 64 bits, opaque to the engine and the same on every
   node that holds the generation (an embedder may name a generation by a hash of its validated
   content, so that nodes agree without coordinating). The engine compares identities for
   equality only.
2. **The source.** An embedder gives a node its generations through the shell's dependencies
   (`B2buaDeps::generations`, a `ConfigGenerationSource`), never inside the configuration the
   core borrows: the core takes values, and the shell asks the source. The source answers which
   generation is current and the values of a generation it holds.
3. **The pin.** The initial INVITE's turn writes the source's current identity into the core
   slot `@generation` of the call it builds, before the creation write and before the routing
   decision. The slot rides the record, so every node that serves the call reads the same pin,
   and it is a core slot: no service takes it, no rule's merge writes it, no decision is sent it
   as a slot or writes it (ADR-0016); the decision is handed the pin itself (§5). `config_generation::pinned` reads it from the record alone. It
   costs the record 13 to 21 bytes by the identity's magnitude: 21 for a content hash.
4. **Inert without a source.** A node given no source writes no slot: its records are byte for
   byte those of an engine with no pin, and every turn reads the node's own configuration. The
   positional record codec makes a typed field on the call a change to every record's bytes;
   the slot is absent when unused. A test compares the bytes of a scene's records with the bytes
   the engine wrote before the pin.
5. **Node values and generation values.** The engine's configuration is split in two. Node
   values (the addresses a node binds, its own limits, timers and caps) are the node's and are
   never pinned. Generation values are read under the call's pin in every turn of the call: the
   rules, the re-asked decision, the endings made off the wire, and the decision engine is given
   the pin. A field whose kind is in doubt stays a node value. Each node resolves a generation's
   values once and keeps them; the entry goes when the source no longer holds the generation.
   - *The two types.* `GenerationValues` holds the generation values, and the source answers
     them by identity (`ConfigGenerationSource::values`). `B2buaConfig` stays the whole a turn
     reads, flat: a service reads `ctx.config` whole, its node values and generation values
     alike, and passes it on. A node composes a generation's whole configuration once, its own
     node values with the generation's (`B2buaConfig::with_generation`), and every turn of a
     call that pins it shares that one.
   - *Kept and dropped.* A node keeps a composed configuration by identity. Each time it
     resolves a generation it does not keep, it asks the source of every one it keeps and drops
     those the source no longer holds.
   - *The decision.* The new-call consult, the first and a re-ask, is handed the call's pin
     and its INVITE's transport source, both read from the record (`NewCallOrigin`), beside its
     request (`CallDecisionEngine::new_call_under`, whose default asks `new_call`);
     every other consult carries it in its snapshot (`CallSnapshot::generation`). The pin goes
     beside the new-call request, not in it, because embedders build that request whole in
     their tests, and a defaulted method keeps every engine compiling and deciding as before.
     A decision backend reads its own values of the generation: the engine knows the identity
     only.
6. **A generation the node does not hold.** A node never serves a call under a configuration
   it was not created under. A node asked to serve a call whose generation it does not hold
   ends the call cleanly and counts it once (`b2bua_config_generation_missing_total`), under
   `Admission` while it is set up and `Supervisor` once established, a CDR event naming
   `generation-missing`: only the counter tells these from the causes' other ends. A backstop: an embedder installs a
   generation on every node before it becomes current on any, and retires it only after the
   calls that may pin it have ended.
   - *Missing.* The node's source does not hold the pinned identity, or the node has no source
     (a cluster that gives some nodes a source and others none), or the slot names no
     identity: no node can name what such a call was created under. A call with no slot pins
     nothing and reads the node's own values on any node.
   - *What ends it.* The turn that meets the call: a live call's next event, the re-ask of an
     undecided call, or the initial INVITE when the source does not hold its own current
     generation. No rule of the call runs. A request in hand is answered (a peer's BYE 200, any
     other request the bare 500, a 2xx to an INVITE this stack sent is ACKed before its BYE),
     the caller still unanswered gets a 503, every confirmed leg a BYE and every ringing leg a
     CANCEL; a re-ask and an initial INVITE dial no one.
   - *Under which values.* The ending reads the node's own, the only ones it holds, as does
     an ending made off the wire, which keeps its own cause. A terminating call's turn reads the
     generation the node keeps, else the node's own, and asks the source nothing. Each turn's
     kind and site: the
     [appendix](appendix/0073-a-call-pins-the-config-generation-it-was-created-under.md).
7. **Services stay HA-blind.** A service reads its configuration and never the pin (ADR-0055
   §1).

## Consequences

- `B2buaDeps` gains a field: an embedder that builds its literal adds `generations: None`, and
  one that takes the runner kit's dependencies changes nothing.
- `CallSnapshot` gains a field, absent from its serialized form when `None`; an embedder that
  builds one from `Default` changes nothing. `DeadlineDecisionEngine::new_call_within` takes the
  origin. An engine that wraps another forwards `new_call_under`, or the pin stops there.
- A node given no source reads its own configuration in every turn, as an engine with no pin.
- A record names the generation it was created under; a node that receives it learns the
  generation, not its values.
- The new-call refusals gain `GenerationMissing`; `TerminationCause` is unchanged.
- Every `Call.ext` key starting with `@` stays the engine's in both builds.
