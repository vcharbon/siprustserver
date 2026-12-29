# ADR-0080 appendix: what each leg writes and sends, and the wrong home

The tables behind §1 to §4 of [ADR-0080](../0080-a-b2buas-legs-live-on-homes.md). Each row names
the test holding it: a two-homes scenario (`b2bua-harness`, `two_homes::`), or a test at the
writer's own level with the leg on the second home (`b2bua-core`, `b2bua`, `b2bua-sdk`).

## What a leg states, and where it is written

| what | written by | held by |
| --- | --- | --- |
| a leg's home | `relay::home` (`leg_home`, `dialled_home`) | `two_homes::across`, `sides` |
| the Via and Contact of a leg | `leg_via_on`, `allocate_leg_contact_on` | `two_homes::across`, `in_dialog` |
| a further home's canonical text; the first home, named, the node's own | `config::homes` (`HomeAddress`, `home_address`) | `two_homes::spelling`, `config::homes::tests` |
| a minted Call-ID's host | `build_b_leg_on` | `rules::relay::home_tests` |
| a charging vector's `icid-generated-at` | `build_b_leg_on` | `rules::relay::home_tests` |
| the stack's own PRACK and its rejecting answer | `actions/prack.rs`, `originate.rs` | `two_homes::prack` |
| a PRACK a bare ACK leaves owed, its answer | `actions/prack.rs` (`prack_deferred_offer`) | `it::homes` |
| an owned origin's `o=` address | `relay/owned_origin.rs` | `two_homes::owned_origin` |
| what a party wrote, relayed as written | relayed | `two_homes::party_text`, `transfer` |
| a fork straggler's ACK, its answer and BYE | `actions/straggler.rs` | `two_homes::straggler` |
| a NOTIFY, a realigning re-INVITE, a keepalive | `actions/originate.rs` | `two_homes::transfer`, `in_dialog` |
| a transfer target's home and held description | `refer_transfer/machine/authorizing.rs` | `two_homes::transfer` |
| a route's or re-route's unknown home: no leg | `relay::dialled_home`, `actions/create_leg.rs` | `two_homes::sides` |
| an ACK's answer to the callee's offer | `actions/ack_leg.rs` | `two_homes::released`, `it::homes` |
| an evidence ACK's answer | `actions/evidence.rs` | `it::homes` |
| an ended dialog's ACK of a 2xx | `rules/ended_dialog_2xx.rs` | `it::homes` |
| an unheld 2xx's ACK and BYE | `unheld_response.rs` | `two_homes::released`, `it::homes` |

## Where each send leaves from

| send | home | held by |
| --- | --- | --- |
| a request of a leg | its top Via's home, else its leg's (`send_home.rs`) | `two_homes::across`, `send_home::tests` |
| an emission naming no leg of its call, on several homes | none: counted, a new client request failing at once, the call going on | `send_home::tests`, `commit::turn_entry::tests` |
| a leg on a home the configuration does not state, a home the layer does not serve | none; unreachable on every node a spawn accepts: a leg's home is checked against the node's homes, which no generation changes, and the layer serves one endpoint per stated home | `send_home::tests` |
| an answer to a request | the arrival home, a server transaction's own winning | the layer (ADR-0079 §3) |
| an unheld response's ACK and BYE | the response's arrival home (`router/unheld.rs`) | `two_homes::released` |
| a 2xx whose Via names this node in another spelling | none: owed nothing | `router::unheld_final_tests` |
| a held call's non-2xx to a re-INVITE that no transaction matches and the dialog gate passes, its Via naming a home of this node: ACK | that home (`rule_chain/unheld_final.rs`) | `rule_chain::unheld_final_tests` |
| a released call's failed leg's late 2xx: ACK, BYE | the home it arrived on | `two_homes::own_home` |
| a CANCEL's held answers | the release names the INVITE's home | `two_homes::reinvite_cancel` |
| an OPTIONS keepalive's answer | the arrival home | `two_homes::sides` |
| a parse refusal's 400, its Warning | the arrival home, named (`txn_config::advertised_on`) | `two_homes::no_call` |

## The wrong home

| arrives | answer | held by |
| --- | --- | --- |
| a BYE or INFO in a dialog of the other home | 481 from it, counted | `two_homes::wrong_home` |
| the same bearing a leg's call mark | 481, the mark's leg judged | `two_homes::wrong_home` |
| an ACK in such a dialog | dropped, counted | `two_homes::wrong_home` |
| a response of a leg of the other home | dropped, counted | `two_homes::repeats` |
| a mark naming no leg of the call | 481 or dropped, counted | `two_homes::no_leg` |
| a new INVITE on a live call's identity | 500 identity in use, bare | `two_homes::identity` |
| the same, or a copy, in the caller's instant, before her call is resident | 500 from its turn, bare | `two_homes::same_instant` |
| the same after the caller's setup CANCEL | 500, the CANCEL stands | `two_homes::cancelled_setup` |
| a flood under a leg's Call-ID or mark | its trip ends nothing | `two_homes::budget` |
| a leg's own message on its home, the leg failed | judged as on one home | `two_homes::own_home` |

None of the off-home ones refreshes the reaper's stamp or counts toward the lifetime cap
(`two_homes::wrong_home`, `two_homes::identity`, `two_homes::no_leg`).

## Refused before anything is spawned

| what | refusal | held by |
| --- | --- | --- |
| an address that is a name, unbalanced or a bracketed IPv4 | `HomeAddress` reading | `config::homes::tests` |
| a wildcard, multicast or broadcast address, any spelling | `HomeAddress` reading | `config::homes::tests` |
| an empty name, port 0, one name or address twice | `HomesRefused::Config`, by every spawn | `config::homes::tests` |
| a first home other than the node's own address | `HomesRefused::Config`, by every spawn | `config::homes::tests`, `node::homes_refused::tests` |
| several homes on a spawn of one endpoint | `HomesRefused::OneEndpoint` | `node::homes_refused::tests` |
| several homes with replication wired and no front proxy | `HomesRefused::Replicated` | `node::homes_refused::tests` |
| an endpoint bound elsewhere than its home | `HomesRefused::Bound` | `node::homes_refused::tests` |

## The runner kit

A host states the first home's name and the further homes, each a name and one `ip:port`, as
`RunnerEnv::first_home` and `RunnerEnv::further_homes` before `bind`; no variable states them.
`bind` binds each further home at its canonical address as it binds the first: the queue bound,
the socket buffers, a brake of its own over the one refusal memo, sized for every socket. A named
first home is a home: the configuration lists it, at the node's own address, then each further
one; with no name it lists none. `spawn` and `spawn_anchored` start the core on one endpoint per
home (`spawn_homed`, `spawn_homed_anchored`), on the first home's alone with no further one. A
node of several homes binds the address each home states: it cannot bind a private address while
its legs state a public one.

| refused | where | held by |
| --- | --- | --- |
| any home behind a front proxy | `bind`, before any socket | `homes_wiring` |
| what the core's check of homes refuses (a name or address twice, an empty name, port 0) | `bind`, before any socket, by its line | `homes_wiring` |
| a further home's wildcard or group address, any spelling | `bind`, before any socket | `homes_wiring` |
| with a further home: an unnamed first, a `B2BUA_LISTEN` other than `B2BUA_ADVERTISE` in any spelling, a wildcard included, `B2BUA_CAPTURE` | `bind`, before any socket | `homes_wiring` |
| several homes with replication wired | the core's spawn, passed on | `homes_wiring` |

| what | read | held by |
| --- | --- | --- |
| `RunnerBase::endpoint`, `local` | the first home's | `homes_wiring` |
| `RunnerBase::further_homes` | each further home's name, address and endpoint | `homes_wiring` |
| a copy of a refused INVITE on another home | refused as the copy, from that home's socket | `homes_wiring`, `two_homes::refusal_memo` |
| the UDP metrics, no label added | one socket's configured bound, the deepest queue, the longest wait, each counter summed | `udp_metrics::tests`, `homes_wiring` |
| the start line | `homes`, each `name=ip:port`, with a named first home | none |
