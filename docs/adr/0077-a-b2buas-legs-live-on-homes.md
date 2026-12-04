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

`B2buaConfig::homes` lists the node's homes, each a name, an IP and a port; the first is the
node's own address. A leg records the name of its home (`Leg::home`), none for the first.
The caller's leg lives on the home its INVITE arrived on, and the decision layer reads that home
(`NewCallOrigin::home`). A dialled leg lives on the home its route names
(`SipDestination::on_home`), else on its caller's leg's home. A leg the stack originates on a
call (a transfer's target) lives on its caller's leg's home.

### 2. What a leg states of the node

Every Via and Contact this stack writes for a leg, and the host of a Call-ID it mints for one,
name its home's address; so does the `icid-generated-at` of a charging vector minted for it, and
every `c=` of a description this stack writes on that leg's account (a rejecting answer, the
held description a transfer offers its target). The node's identity stays one: its ordinal, the
call mark, the dialog tags and the SDP origin's `o=` line, which is call-wide.

### 3. Where each send leaves from

A request leaves from the home its top Via names, else from its leg's home. A response leaves
from the home its request arrived on: the B2BUA names the arrival home on every answer; the
layer's rule (ADR-0076 §3) makes the name immaterial where a server transaction exists. An
answer drawn by a response no call holds (an ACK and a BYE of an unheld 2xx) leaves from the
home that response arrived on and states its address. A send naming a home the worker does not
serve fails as an emission that cannot leave (`CannotLeave::UnservedHome`).

### 4. The wrong home

On a node of several homes:

- An in-dialog request whose dialog's leg lives on another home than the one it arrived on is
  answered 481 from that home (RFC 3261 §12.2.2), an ACK dropped, and counted
  (`b2bua_wrong_home_requests_total`), whatever call mark its Request-URI bears.
- A response no client transaction of its arrival home owns, bearing the call mark or the
  Call-ID of a leg of another home, is dropped and counted
  (`b2bua_wrong_home_responses_total`).
- A new INVITE on a live call's identity that no leg on its arrival home holds is refused 500
  with a Retry-After from that home, as an identity in use.

Each is judged at ingress before the call is touched: it ends no leg, refreshes no liveness the
reaper reads, spends nothing of the call's lifetime cap and attributes no transaction to the
call. Each case and the test holding it: the
[appendix](appendix/0077-a-b2buas-legs-live-on-homes.md).

### 5. The budget trip

A per-Call-ID budget trip names the home it tripped on (ADR-0076 §4). It ends the resident calls
one of whose legs holds that Call-ID and lives on that home; on a node of one home, every call
holding it. A call reached only through its mark under a Call-ID no leg holds is not ended by the
trip: its lifetime cap ends it.

## Limits

- Homes serve a standalone node: `validate_homes` refuses a second home behind the front proxy,
  whose Contact names the proxy.
- A seed names no home: a call materialised or failed over lives on the first home.
- The refusal memo stays shared by the homes until the socket hook is made per home
  (ADR-0076 appendix).
- The SDP origin's `o=` address is call-wide.
- The call mark (a Via's `cr`, a Contact's `callRef`) and the dialled leg's Call-ID carry the
  caller's Call-ID and From-tag to the other leg's network; the caller's branch never crosses.

## Consequences

- A node of one home writes no home on any leg and judges no message by its home.
- A route that names no home dials on its caller's home.
- A test of a leg's writer runs with the leg on the second home: on the first, the home and the
  node's own address are the same.
