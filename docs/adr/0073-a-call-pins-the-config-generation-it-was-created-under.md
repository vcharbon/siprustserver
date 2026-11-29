# A call pins the config generation it was created under

**Status:** accepted.

**Owner:** the identity, the slot and its reading in
`crates/b2bua-core/src/config_generation.rs`; the source and the pin at creation in
`crates/b2bua/src/generation_source.rs`; the seam in `crates/b2bua/src/node/deps.rs`
(`B2buaDeps::generations`); the pin's site in `crates/b2bua/src/router/initial_turn.rs`.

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
   or writes it (ADR-0016). `config_generation::pinned` reads it from the record alone. It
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
6. **A generation the node does not hold.** A node asked to serve a call whose generation it
   does not hold ends the call cleanly: a BYE on both legs of an established call, the
   caller's final on a call being set up, a termination cause of its own, and a counter. It is
   a backstop: an embedder installs a generation on every node before it becomes current on
   any, and retires it only after the calls that may pin it have ended.
7. **Services stay HA-blind.** A service reads its configuration and never the pin (ADR-0055
   §1).

## Consequences

- `B2buaDeps` gains a field: an embedder that builds its literal adds `generations: None`, and
  one that takes the runner kit's dependencies changes nothing.
- A record names the generation it was created under; a node that receives it learns the
  generation, not its values.
- Every `Call.ext` key starting with `@` stays the engine's in both builds.
