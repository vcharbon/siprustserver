# A B2BUA's legs live on homes

**Status:** accepted. ADR-0085 §2 adds a home's transport.

**Owner:** `crates/b2bua-sdk/src/config/homes.rs` (`Home`, `home_index`,
`home_at`, `validate_homes`); `crates/b2bua-core/src/rules/relay/home.rs` (a
leg's home); `leg_via_on` and `allocate_leg_contact_on` in
`crates/b2bua-core/src/rules/relay/identity.rs`; `SipDestination::on_home` in
`crates/b2bua-core/src/decision/schemas.rs`; `NewCallOrigin::home`;
`crates/b2bua/src/router/commit/send_home.rs`; `crates/b2bua/src/router/wrong_home.rs`;
`held_on_trip_home` in `crates/b2bua/src/router/message_budget.rs`; the spawns of
`crates/b2bua/src/node.rs` and their refusals (`node/homes_refused.rs`).

Builds on ADR-0079 (one layer, several homes).

## Context

A node facing two networks reaches each from its own address there (ADR-0079 §1). A call
across them has a leg on each: the caller's on the network it called from, the dialled one on
the network its route reaches. RFC 3261 ties a request to its top Via's address (§18.1.1) and a
dialog to its Contact (§12.1). A leg states and sends from one address of the node, its home.

## Decision

### 1. A leg's home and who names it

`B2buaConfig::homes` lists the node's homes, each a name, a port and an IP address read once
(`HomeAddress`) and compared canonically, an IPv4-mapped IPv6 address being the IPv4 one: no
wildcard, multicast or broadcast address, no address twice over one transport. The first is the node's own
address; a host that is the node's own address in any spelling is the node's own. A leg
records the name of its home (`Leg::home`), none for the first. The caller's leg lives on the
home its INVITE arrived on, and the decision layer reads that home (`NewCallOrigin::home`). A
dialled leg lives on the home its route names (`SipDestination::on_home`), else by transport from
its caller's leg's home (ADR-0085 §2). A transfer's target lives on the home the REFER decision names, else on the home of
the leg the REFER arrived on. A name no home bears refuses the route, the re-route or the
transfer (its NOTIFY reports 503): no leg is dialled.

### 2. What a leg states of the node

Every Via and Contact this stack writes for a leg, and the host of a Call-ID it mints for one,
name its home's address; so does the `icid-generated-at` of a charging vector minted for it,
every `c=` of a description this stack writes on that leg's account (a rejecting answer, the
held description a transfer offers its target), and the `o=` address of an origin this stack
owns: the relay's where the call is anchored, else the host of the leg's Contact. A leg on a
further home states that home's canonical text; a leg on the first, the node's own address as
the node writes it. A home may state another host for its Contacts alone
(`Home::contact_host`): a certificate's name, or a public address before a NAT. The node's identity stays one: ordinal, call mark, dialog tags.

The stack never writes another home's address. What a party wrote crosses as written, whatever
home's address it names: any header the stack relays, the Request-URI a
route keeps, a Refer-To URI that becomes a target's Request-URI where the decision gives none.
Hiding it is the embedder's: a rewrite point, or a decision's new Request-URI, From or To.

### 3. Where each send leaves from

A request leaves from the home its top Via names, else from its leg's home. A response leaves
from the home its request arrived on: the B2BUA names the arrival home on every answer; the
name is immaterial where a server transaction exists. An answer another node's request is owed
(an ACK and a BYE of an unheld 2xx) leaves from the home the response arrived on and states its
address; a response whose top Via names a home of this node draws two such answers, from that
home: the ACK of a held call's unmatched non-2xx to a re-INVITE, and the ACK and BYE of a 2xx on
a leg the held call lacks (ADR-0055 §4). Once a call is released, a failed leg's late 2xx is ACKed
and BYEd from its arrival home. Every home a spawned worker's configuration states is served
(Limits): an emission whose leg names no home of the configuration, which no leg this node
writes does, or that names no leg of its call on a node of several homes, cannot leave
(`CannotLeave::UnservedHome`).

### 4. The wrong home

A leg lives on its home for the whole life of its record, whatever its state. On a node of
several homes a message names its call on the home it arrived on by its mark's leg, a leg of
that home where it bears a mark, and, where legs hold its Call-ID, by one of them on that home;
a message bearing no mark needs such a leg. It is then judged as on a node of one home. Off its
home is one whose mark names no leg of the call or a leg of another home, whose Call-ID
only legs of other homes hold, or that bears no mark and whose Call-ID no leg holds:

- an in-dialog request is answered 481 from that home (RFC 3261 §12.2.2), an ACK dropped, and
  counted (`b2bua_wrong_home_requests_total`);
- a response no client transaction of that home owns is dropped and counted
  (`b2bua_wrong_home_responses_total`);
- a new INVITE on a resident call's identity is refused 500 from that home,
  as an identity in use, bare: no rewrite point is handed the call, and the caller's setup
  CANCEL stays marked. One that queued before that call was resident is judged so by its own
  turn, first. On its own home it takes the one-home path (a merged copy's 482, a retry on an
  ending identity), whatever its leg's state.

The layer files a marked request's server transaction under the call its Request-URI's mark
names before the gate judges it (ADR-0014): that transaction holds the call's self-release
watch for its life. The gate keeps the rest from the call: the message ends no leg, refreshes no
liveness the reaper reads, spends nothing of the lifetime cap and reaches no rule. Each case and
the test holding it: the [appendix](appendix/0080-a-b2buas-legs-live-on-homes.md).

### 5. The budget trip

A per-Call-ID budget trip names the home it tripped on (ADR-0079 §4). It ends the resident calls
one of whose legs, live or not, holds that Call-ID and lives on that home; on a node of one
home, every call holding it. A call reached only through its mark under a Call-ID no leg holds
is not ended by the trip: its lifetime cap ends it.

## Limits

- Behind the front proxy the first home takes the datagrams, and each further one stands for an
  outside address the proxy holds connections at, which it states (`Home::contact_port`);
  `validate_homes` refuses any other. A spawn of one endpoint refuses several homes
  (`HomesRefused::OneEndpoint`); a spawn of one per home refuses them replicated with no front
  proxy (`HomesRefused::Replicated`), and an endpoint bound elsewhere than its home
  (`HomesRefused::Bound`).
- `Leg::home` rides the replicated call body; a seed names no home, so a call opened from a seed
  opens on the first home. What replication alone reaches (a release committing a CANCEL, a
  seeded or deferred re-offer, a non-2xx ACK an unheld chain builds on another node's Via) is so
  wrong on a further home behind the proxy, which the runner kit refuses.
- A party once dialled for a call, its leg failed or ended, still refreshes that call's stamps
  and spends its lifetime cap from its own home, as on a node of one home; the call's maximum
  duration still ends it.
- The refusal memo is shared by the homes (ADR-0079 appendix). The runner kit binds the address
  each home of a node of several homes states, no private one (appendix).
- The call mark (a Via's `cr`, a Contact's `callRef`) and the dialled leg's Call-ID carry the
  caller's Call-ID and From-tag to the other leg's network; the caller's branch never crosses.

## Consequences

- A node of one home writes no home on any leg and judges no message by its home.
- A test of a leg's writer runs with the leg on the second home: on the first, the home and the
  node's own address are the same.
