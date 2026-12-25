# An own re-INVITE refused for now is sent again

**Status:** accepted.

**Owner:** `crates/b2bua-core/src/rules/actions/reinvite_retry.rs`, the `retry_refused` flag of
`RuleAction::SendReinvite`, `call::Dialog::retry_waits`, `call::TimerType::ReinviteRetry`.

## Context

Some steps of a call need a re-INVITE that this stack writes itself, not one it relays. The
transfer sends the target an offerless re-INVITE, then sends the transferee the target's
offer. The reroute sends the caller the new callee's description. The early-media promotion
sends the caller a resync. A peer whose own INVITE crossed ours refuses ours 491 (RFC 3261
§14.1). A peer that has not yet answered an offer of ours, for example because the ACK
carrying its answer was lost, refuses it 500 with a `Retry-After` (§14.2, RFC 6337). Each of
these steps read the refusal as a failure and rolled the call back or ended it, over a
refusal that only says "not now".

## Decision

1. **Opt-in per request.** A rule asks for the retry with `retry_refused` on
   `SendReinvite`. The transfer's c-realign and a-realign, the reroute's a-realign and the
   promotion's resync ask for it. Other own re-INVITEs, and every relayed one, read the refusal
   as before. A relayed refusal goes back to its sender, who backs off itself.
2. **The refusal is the framework's.** The trigger is a 491, or a 500 with a `Retry-After`, to
   the INVITE the dialog last sent, matched by CSeq and branch. That INVITE must be an own one
   with retries left, on a leg that is not going away. No rule reads this refusal, just as no
   rule reads a ladder rung. The round closes as any non-2xx closes it, so a copy of an earlier
   2xx draws the ACK it drew first (§13.2.2.4). A copy of the refusal, or of the refusal to an
   earlier send of the same request, is also taken in with no effect.
3. **The wait.** A 500's `Retry-After` applies. A 491's wait is §14.1's, whatever it
   states, drawn in 10 ms steps: 2.1–4 s on a leg this stack dialled, whose Call-ID it
   chose, and 10 ms–2 s on the caller's leg. No wait is shorter than 10 ms, a `Retry-After`
   of 0 included, so the retry never leaves at the same instant as the refusal. A
   `Retry-After` above 10 s is the request's
   answer: that is longer than the glare refusals this stack sends itself (REINV-2b), and a
   step's watchdog would not cover several such waits.
4. **The request is kept on its dialog.** The dialog's `retry_waits` holds the request in the
   form it left. It is replicated with the call, as the phase state is, and the leg's
   `ReinviteRetry` timer is on the call's replicated ledger, so a node that takes the call
   over holds the same wait.
5. **The wait counts as an INVITE in progress and an open offer of this stack's.** Glare
   refuses 491 any INVITE that either party sends on that dialog, or that would be relayed
   onto it, as it would during the step. An UPDATE offer sent there, or one whose relay would
   ride it, draws 491 too (RFC 3311 §5.2): relayed, its answer would restate the session the
   retry then offers again unchanged (RFC 3264 §8). This stack's own INVITEs do not leave on
   that dialog. No response answers the dialog's last INVITE while it waits
   (`answers_last_sent_invite`). A request that opted in, asked while this stack's refusal of
   the peer's INVITE there awaits its ACK (§14.1 rule 2, ADR-0064 §5), waits the same way
   before its first send, which spends none of its retries. That request, or a retry due while
   such an ACK is awaited, leaves in the turn of the ACK, or at the refusal's Timer H. An ACK
   arriving before the retry is due releases nothing.
6. **The retry.** It is the same request under the dialog's next CSeq, with a new branch and a
   freshly stamped Via, sent as a new client transaction. Its record keeps the CSeq of the
   first send (`retry_of`). It has one retry fewer than the send it replaces.
7. **At most 3 retries.** A refusal of the third retry is the request's answer. It takes the
   step's existing failure path, as a refusal took that path before. The step's own watchdog
   keeps running across the retries.
8. **A leg going away ends the wait.** A refusal arriving while its leg or the call is going
   away is the request's answer, read by the rules as any final. A BYE, the call's termination
   or the end of the leg during the wait drops the retry, and nothing reads the refusal: the
   step ends with its leg or its call. The timer is retired with the call's termination.

## Considered and rejected

- **A retry in each of the four steps.** Each step would hold a copy of the same wait, the
  same budget and the same glare hold. The rules also never see the refusal, because the round
  closes before they run.
- **Retry every own re-INVITE.** A service that sends a re-INVITE of its own and reads the
  491 to time its own retry would then see that 491 later, or not at all.
- **Relay the refusal's wait to the other party.** The other party did not send the refused
  request and owes it nothing.
