# An own request overtaken is sent again once

**Status:** accepted.

**Owner:** `crates/b2bua-core/src/rules/actions/resend_overtaken.rs`, the `resent` mark of
`call::RequestRecord`.

## Context

This stack sends requests of its own on a dialog (a service's INFO or MESSAGE, a REFER
subscription's NOTIFY) beside the requests it relays there, all under the dialog's one CSeq
space. Non-INVITE requests may overlap (RFC 3261 §12.2.1.1). When the network loses the first
copy of an own request and a relayed request numbered above it reaches the peer first, the
peer refuses the retransmission 500, its CSeq gone backwards (§12.2.2). Nothing else can send
that content: a report the peer must get, such as the end of a transfer, was lost for good.

## Decision

1. **A 500 behind a later CSeq sends the request again, once.** The trigger is a 500 final to
   an own record on a confirmed dialog of a leg not going away, where the dialog's CSeq stands
   above the record's: a request numbered above it left before its final came. The request
   leaves again as it left, as a new client transaction (a new branch, a Via stamped afresh)
   under the dialog's next CSeq. The resend's record carries `resent`: its 500 is its answer.
2. **The 500 is the framework's.** No rule reads it, as no rule reads a ladder rung. A NOTIFY
   resent keeps the requests queued behind it waiting for the resend's final. A NOTIFY whose
   subscription sent a later report, past the wait's cap, is not resent: it would land after
   that report.
3. **Only requests that carry no session state.** INFO, MESSAGE, NOTIFY and an OPTIONS other
   than the keepalive probe. A BYE ends its dialog, a PRACK acknowledges its provisional under
   RFC 3262, an UPDATE is an offer. The keepalive probe's answer, any answer, is what it asked.
4. **The 500's reason is not read.** A peer that refuses an own request 500 for another reason
   while a later one was in flight draws one resend, and the second 500 stands.

## Considered and rejected

- **Serialize own requests per dialog**, holding each relayed request behind them. A peer that
  never answers would hold the caller's requests for a whole Timer F.
- **A rule that resends.** A service rule would also read the 500 and could act on a refusal
  that is no answer.
