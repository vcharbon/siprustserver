# Appendix: Loss is explained in rfc-rules, beside the rules

The decision part is [ADR-0071](../0071-loss-is-explained-in-rfc-rules-beside-the-rules.md).

## Owner

In `crates/`: `rfc-rules/src/loss.rs` and `loss/` (the loss-fact view, the explanations),
`sip-net-testkit/src/rfc_audit/loss_facts.rs` (the recording's provider), the unless-lost rows
of `sip-net-testkit/src/rfc_audit/wire_adapter/`, `loadgen/src/loss_store.rs` and
`loss_store/` (a load call's store), `scenario-harness/src/dialogs/loss_vantage.rs` (a dialog
table's view), `sip-net-testkit/src/hold.rs` (which datagrams a random fault model may hold).

## Providers agree

A load call's store keeps a UA's departures only while one of the UA's own early dialogs is
open, plus the departure of any request with a lost copy sent under a tag that opened an early
dialog.

On the same call, run on one thread with no copy held or duplicated and every copy of a message
within 64·T1 of the one before, the two providers state the same copies of the lost messages in
the same order, so every explanation answers alike (`loadgen` `tests/it/loss_views.rs`). The
copies of a message sent more than once that no loss touched are stated by the recording alone:
the store states none, and each such message reads as taken once.

## Version steps

A description's `sess-version` step over versions its taker never took is explained only on one
session, and only where each version strictly between the two descriptions compared is the `o=`
mark of a copy lost toward the taker that:

- names the same session (username, sess-id, nettype, addrtype, address);
- travelled from the same sender to the same taker, on the same dialog;
- rides a message whose description steps a session: an `INVITE`, `ACK`, `PRACK` or `UPDATE`
  request, provisional or 2xx, never an `OPTIONS` 200's capability set or a failure final's;
- was lost before the later description;
- belongs to a message whose first copy in the same record comes after the prior description, so
  the lost copy stands between the two.

A lost description never explains a changed `o=` identity
(`rfc_rules::loss::stepped_over_lost_descriptions`).
