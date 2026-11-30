# Appendix: Loss is explained in rfc-rules, beside the rules

The decision part is [ADR-0071](../0071-loss-is-explained-in-rfc-rules-beside-the-rules.md).

## Owner

In `crates/`: `rfc-rules/src/loss.rs` and `loss/` (the loss-fact view, the explanations),
`sip-net-testkit/src/rfc_audit/loss_facts.rs` (the recording's provider), the unless-lost rows
of `sip-net-testkit/src/rfc_audit/wire_adapter/`, `loadgen/src/loss_store.rs` and
`loss_store/` (a load call's store), `scenario-harness/src/dialogs/loss_vantage.rs` (a dialog
table's view), `sip-net-testkit/src/hold.rs` (which datagrams a random fault model may hold).
