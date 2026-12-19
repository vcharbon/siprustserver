# ADR-0079 appendix: the lookups a later message makes

This is the table behind §4 of [ADR-0079](../0079-a-transaction-layer-serves-several-homes.md).
Each lookup a later message makes is bounded by the home it arrived on, or stated here with what
a party of another home can do through it.

## Bound by the home

- A response whose client transaction lives on another home is dropped before it counts under
  its Call-ID, and counted (`responses_off_home`): its request left from the sent-by its top Via
  names, so a response arriving elsewhere does not match it (§18.1.2).
- A copy of a request whose server transaction lives on another home, a stray CANCEL's own
  transaction included, is dropped and counted (`copies_off_home`): no replay, no use of the
  copy schedule.
- A CANCEL or an ACK matches a server transaction of its home alone. One matching none is handed
  up as a stray with its home, which its 481 leaves from.
- A CANCEL's held answers are keyed by the INVITE's Call-ID, From-tag, CSeq number and home.
- Each home keeps its own per-Call-ID budget (ADR-0063): the count, the mute, and the copy records
  a retired transaction leaves, under a bound on entries held per home. `CallIdBudgetTrip` names
  the home it tripped on; the Call-ID is muted there alone.
- A response is held to a tag only by a transaction, or a tag remembered past one, of the home it
  answers on: its own transaction's, else the one its command names.

## Stated, with what another network can do through it

- The shared refusal memo, keyed by branch, Call-ID and From-tag, no sent-by and no home. It is
  shared with the socket hook that refuses before the layer, one per home's socket. A hit holds
  no request: the refusal it sends is built from the request that arrived, and leaves from the
  home it arrived on, to that request's response target. What the homes share is the copy
  schedule: a sender knowing the branch, Call-ID and From-tag of an INVITE refused in the last
  64·T1 spends that refusal's copy schedule, on one home as on two
  (`two_homes::refusal_memo`): a retransmission of the refused INVITE draws no second copy of its
  refusal, and its sender waits for Timer B if the first was lost. The B2BUA relays no caller's
  branch to another network; its call mark and its dialled leg's Call-ID carry the caller's Call-ID and
  From-tag there (ADR-0080). An INVITE the hook or the layer refuses opens no call and dials no
  leg.
- The memo over a live identity: an identity a live server transaction holds spares an INVITE of
  it, from any sender and home, the hook's refusal, and the layer judges that INVITE as any
  other. A refusal of another sender's INVITE stating that identity is remembered over it, and
  the brake answers the holder's own retransmission of its INVITE from that refusal. This is a
  limit of the layer, shown on one home as on two.
- The call index a request's `callRef` reaches, a mark this node gives its call's peers: a
  request bearing it opens a transaction of that call, which holds the call's self-release watch
  for its life (ADR-0014); an in-dialog one raises the CSeq the dialog's BYE numbers above.
- The parse-refusal cap and tagger, one per layer: malformed datagrams on one home spend the cap
  every home's 400s draw from; an ACK to a 400 ends on whichever home it arrives.
- The unattributed index: an in-dialog request on a shared Call-ID holds a call's self-release
  watch for its transaction's life at most, and ends or answers nothing.
- A re-offered request that is no CANCEL: one matching a transaction of another home is reported
  `Matched` and dropped, nothing sent and nothing spent.
