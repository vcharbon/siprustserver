# A B2BUA's legs live on homes

**Status:** accepted

**Owner:** `crates/b2bua-sdk/src/config/homes.rs` (`Home`, `home_index`, `home_address`,
`home_at`, `validate_homes`); `crates/b2bua-core/src/rules/relay/home.rs` (a leg's home);
`leg_via_on` and `allocate_leg_contact_on` in `crates/b2bua-core/src/rules/relay/identity.rs`;
`SipDestination::on_home` in `crates/b2bua-core/src/decision/schemas.rs`; `NewCallOrigin::home`;
`crates/b2bua/src/router/commit/send_home.rs`; `crates/b2bua/src/router/wrong_home.rs`;
`held_on_trip_home` in `crates/b2bua/src/router/message_budget.rs`; `B2buaCore::spawn_homed` in
`crates/b2bua/src/node.rs`.

Builds on ADR-0076 (a transaction layer serves several homes).

## Context

A node facing two networks reaches each from a local address of its own (ADR-0076 §1). A call
across them has a leg on each: the caller's on the network it called from, the dialled one on
the network its route reaches. RFC 3261 ties each message to an address: a request leaves from
the address its top Via names (§18.1.1) and a dialog's peer reaches the Contact it was given
(§12.1). Each leg therefore states, and sends from, one address of the node: its home.

## Decision

### 1. A leg's home and who names it

`B2buaConfig::homes` lists the node's homes, each a name, an IP address that is no wildcard and
a port, addresses compared as addresses; the first is the node's own address. A leg records the
name of its home (`Leg::home`), none for the first. The caller's leg lives on the home its
INVITE arrived on, and the decision layer reads that home (`NewCallOrigin::home`). A dialled
leg lives on the home its route names (`SipDestination::on_home`), else on its caller's leg's
home. A transfer's target lives on the home the REFER decision names, else on the home of the
leg the REFER arrived on. A name no home bears refuses the route, the re-route or the transfer
(its NOTIFY reports 503): no leg is dialled.

### 2. What a leg states of the node

Every Via and Contact this stack writes for a leg, and the host of a Call-ID it mints for one,
name its home's address; so does the `icid-generated-at` of a charging vector minted for it,
every `c=` of a description this stack writes on that leg's account (a rejecting answer, the
held description a transfer offers its target), and the `o=` address of an origin this stack
owns: the relay's where the call is anchored, else the host of the leg's Contact. The node's
identity stays one: its ordinal, the call mark and the dialog tags.

What the caller wrote is relayed as written: the To of its dialog, and its Request-URI where the
route keeps it, whatever address of the node they name. Keeping them from the other network is
the route's (a new Request-URI) and the header rules' above this layer.

### 3. Where each send leaves from

A request leaves from the home its top Via names, else from its leg's home. A response leaves
from the home its request arrived on: the B2BUA names the arrival home on every answer; the
layer's rule (ADR-0076 §3) makes the name immaterial where a server transaction exists. An
answer drawn by a response no call holds (an ACK and a BYE of an unheld 2xx) leaves from the
home that response arrived on and states its address. A send naming a home the worker does not
serve fails as an emission that cannot leave (`CannotLeave::UnservedHome`).

### 4. The wrong home

On a node of several homes a message belongs to the home it arrived on only when it names a
live leg of its call there, by its mark's leg or its Call-ID. A live leg is being set up,
confirmed, or being ended by this stack with an answer still owed (its BYE or CANCEL in
flight); a leg whose INVITE took a non-2xx final, or whose dialog a BYE ended, is not.

- An in-dialog request naming no live leg on its arrival home (its leg on another home, failed
  or ended, or a mark naming no leg of the call) is answered 481 from that home (RFC 3261
  §12.2.2), an ACK dropped, and counted (`b2bua_wrong_home_requests_total`).
- Such a response no client transaction of its arrival home owns is dropped and counted
  (`b2bua_wrong_home_responses_total`); a 2xx among them is owed no ACK (RFC 6026 §7.2), as
  the dialog gate of a live call drops one whose round ended. Once the call is released, a
  failed leg's late 2xx is ACKed and BYEd from the home it arrived on (§3).
- A new INVITE on a resident call's identity that no live leg on its arrival home holds is
  refused 500 with a Retry-After from that home, as an identity in use; the caller's setup
  CANCEL stays marked.

The layer files a marked request's server transaction under the call its Request-URI's mark
names before the gate judges it (ADR-0014): that transaction holds the call's self-release
watch for its life. The gate keeps the rest from the call: the message ends no leg, refreshes no
liveness the reaper reads, spends nothing of the lifetime cap and reaches no rule. Each case and
the test holding it: the [appendix](appendix/0077-a-b2buas-legs-live-on-homes.md).

### 5. The budget trip

A per-Call-ID budget trip names the home it tripped on (ADR-0076 §4). It ends the resident calls
one of whose live legs holds that Call-ID and lives on that home; on a node of one home, every
call holding it. A call reached only through its mark under a Call-ID no live leg holds is not
ended by the trip: its lifetime cap ends it.

## Limits

- Homes serve a standalone node: `validate_homes` refuses a second home behind the front proxy,
  whose Contact names the proxy, and the spawn refuses several homes with replication wired
  (`HomesRefused::Replicated`), and an endpoint bound to another port, or another address but a
  wildcard, than its home's (`HomesRefused::Bound`).
- `Leg::home` rides the replicated call body; a seed names no home, so a call opened from a seed
  opens on the first home. The paths replication alone reaches (a release committing a CANCEL,
  a seeded or deferred re-offer, a non-2xx ACK an unheld chain builds on another node's Via) are
  unreachable on a node the spawn accepts.
- The refusal memo is shared by the homes (ADR-0076 appendix).
- The call mark (a Via's `cr`, a Contact's `callRef`) and the dialled leg's Call-ID carry the
  caller's Call-ID and From-tag to the other leg's network; the caller's branch never crosses.

## Consequences

- A node of one home writes no home on any leg and judges no message by its home.
- A route that names no home dials on its caller's home.
- A test of a leg's writer runs with the leg on the second home: on the first, the home and the
  node's own address are the same.
