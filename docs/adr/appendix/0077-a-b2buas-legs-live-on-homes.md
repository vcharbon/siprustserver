# ADR-0077 appendix: what each leg writes and sends, and the wrong home

The tables behind §2 to §4 of [ADR-0077](../0077-a-b2buas-legs-live-on-homes.md). Each row names
the test holding it: a two-homes scenario (`b2bua-harness`, `two_homes::`), or a test at the
writer's own level with the leg on the second home (`b2bua-core`).

## What a leg states, and where it is written

| what | written by | held by |
| --- | --- | --- |
| a leg's home | `relay::home` (`leg_home`, `dialled_home`) | `two_homes::across`, `sides` |
| the Via and Contact of a leg | `leg_via_on`, `allocate_leg_contact_on` | `two_homes::across`, `in_dialog` |
| a minted Call-ID's host | `build_b_leg_on` | `rules::relay::home_tests` |
| a charging vector's `icid-generated-at` | `build_b_leg_on` | `rules::relay::home_tests` |
| the stack's own PRACK and its rejecting answer | `actions/prack.rs`, `originate.rs` | `two_homes::prack` |
| a PRACK a bare ACK leaves owed, its answer | `actions/prack.rs` (`prack_deferred_offer`) | `it::homes` |
| an owned origin's `o=` address | `relay/owned_origin.rs` | `two_homes::owned_origin` |
| the caller's To and kept Request-URI, as written | relayed | `two_homes::caller_text` |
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
| a request of a leg | its top Via's home, else its leg's (`send_home.rs`) | `two_homes::across` |
| an answer to a request | the arrival home, a server transaction's own winning | the layer (ADR-0076 §3) |
| an unheld response's ACK and BYE | the response's arrival home (`router/unheld.rs`) | `two_homes::released` |
| a CANCEL's held answers | the release names the INVITE's home | `two_homes::reinvite_cancel` |
| an OPTIONS keepalive's answer | the arrival home | `two_homes::sides` |
| a parse refusal's 400, its Warning | the arrival home, named (`txn_config::advertised_on`) | `two_homes::no_call` |

## The wrong home

| arrives naming no live leg of its home | answer | held by |
| --- | --- | --- |
| a BYE or INFO in a dialog of the other home | 481 from it, counted | `two_homes::wrong_home` |
| the same bearing a leg's call mark | 481, the mark's leg judged | `two_homes::wrong_home` |
| an ACK in such a dialog | dropped, counted | `two_homes::wrong_home` |
| a response of a leg of the other home | dropped, counted | `two_homes::repeats` |
| a request or response of a failed leg | 481 or dropped, counted | `two_homes::live_leg` |
| a failed leg's late 2xx once its call is released | ACKed and BYEd from its home | `two_homes::live_leg` |
| a mark naming no leg of the call | 481 or dropped, counted | `two_homes::live_leg` |
| a new INVITE on a live call's identity | 500 identity in use | `two_homes::identity` |
| the same after the caller's setup CANCEL | 500, the CANCEL stands | `two_homes::cancelled_setup` |
| a flood under a leg's Call-ID or mark | its trip ends nothing | `two_homes::budget` |
| a flood under a failed leg's Call-ID | its trip ends nothing | `two_homes::live_leg` |

None of them refreshes the reaper's stamp or counts toward the lifetime cap
(`two_homes::wrong_home`, `two_homes::identity`, `two_homes::live_leg`).

## Refused at spawn

| what | refusal | held by |
| --- | --- | --- |
| a home's empty name, wildcard, or name for an address | `HomesRefused::Config` | `config::homes::tests` |
| one address written twice | `HomesRefused::Config` | `config::homes::tests` |
| several homes with replication wired | `HomesRefused::Replicated` | `node::homes_refused::tests` |
| an endpoint bound elsewhere than its home | `HomesRefused::Bound` | `node::homes_refused::tests` |
