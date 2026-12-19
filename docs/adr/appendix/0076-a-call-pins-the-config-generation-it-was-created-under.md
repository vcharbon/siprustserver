# The configuration's split: each field and its kind

Appendix to [ADR-0076](../0076-a-call-pins-the-config-generation-it-was-created-under.md).
`crates/b2bua-sdk/src/config/generation_values.rs` (`GenerationValues`) holds the generation
values; every other field of `B2buaConfig` is a node value.

## Generation values

What a deployment states of the calls it treats. A call reads them under its pin.

| field | read at |
| --- | --- |
| `relay_headers` | the originated INVITE of a leg (`rules::relay::originate`) |
| `privacy_service` | every relay site (`B2buaConfig::identity_privacy`) |
| `relay_policy` | every relay site, an authored final (`B2buaConfig::relay_scope`) |
| `relayed_cancel_reason` | the CANCEL minted toward a pending leg (`relayed_teardown`) |
| `own_release_reason` | the BYE of a release the stack makes on its own (`teardown`) |
| `default_sdp` | a service's rules, through `ctx.config` |
| `service_params` | a service's rules, through `ctx.config` |

## Node values whose kind was in doubt

Each stays a node value (§5: a field in doubt is a node's).

| field | why it stays the node's |
| --- | --- |
| `worker_allowed_target_suffixes` | It guards what the node's resolver can reach without blocking (the in-cluster DNS suffix); the runner checks the default destination against it at startup. |
| `sdp_form` | A service's hook object, not data a generation states; a node holds one. |
| `glare_retry_after` | A timing the node states on its own 491. |
| `keepalive_interval_sec` | The node's probe timer; the reaper's idle window and the restore of a call's timers derive from it. |
| `setup_timeout_ms` | Validated against the node's transaction bound (`invite_txn_timeout_sec`), which a generation cannot change. |
| `call_control_timeout_ms` | The node's decision deadline, read by the ingress before any call is built. |
| `minted_final_advertisement` | Also stated on answers no call holds (an unheld final, a refusal before a call exists). |
| `relayed_options_advertisement` | Paired with `node_capabilities`, a node-scoped statement. |
| `cdr` | The message ring: read when a turn lands, by the node. |

## Where a turn reads under the pin

The whole configuration a turn reads comes from `RouterCtx::config_of`
(`crates/b2bua/src/router/pinned.rs`). Its node values are the node's own, so a site that reads
node values alone reads the node's configuration directly.

| turn | site |
| --- | --- |
| an in-dialog event's rule chain | `router/process.rs` (`framework_under`) |
| the initial INVITE: the consult, the route, the services' seeds, the close | `router/initial_turn.rs` |
| the re-ask of an undecided call | `router/undecided.rs` (`reask_turn`) |
| an ending made off the wire, its actions | `router/off_wire.rs` (`execute`) |

Read on the node's own, node values only: the limiter's refresh turns and the invariants'
synthesized final (`enforced`, the minted-final advertisement), the landing (the parser limits,
the ring), the per-call caps, the message ring, the restore of a call's timers.

## A generation the node does not hold (§6)

`RouterCtx::config_of` answers `Missing`; each site states what the turn does. The counter
counts the call once, at the turn that ends it.

| turn | what it does | site |
| --- | --- | --- |
| an in-dialog event, a timer, an internal event of a live call | the event settled as a discarded turn settles it, a 2xx to an INVITE this stack sent taken so its ACK precedes the BYE, then a teardown off the wire with the node's own values, under `Admission` in setup and `Supervisor` once established | `router/process.rs`, `router/generation_missing.rs` |
| the same of a terminating call | the rule chain under the generation the node keeps, else the node's own values, the source asked nothing: the ending runs to its end | `router/process.rs`, `router/pinned.rs` |
| the re-ask of an undecided call | the bare 503, nothing asked, no one dialled | `router/undecided.rs` |
| the initial INVITE, the source lacking its current generation | the bare 503 before any decision, counted `generation_missing` among the new calls | `router/initial_turn.rs` |
| an ending made off the wire | the ending under the node's own values, its own cause | `router/off_wire.rs` (`ending_config_of`) |
