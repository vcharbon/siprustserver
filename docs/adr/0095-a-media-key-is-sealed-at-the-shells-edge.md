# A media key is sealed at the shell's edge

**Status:** accepted. Amends ADR-0026 §2: the wire bytes a trace holds have their media keys sealed.

**Owner:** `crates/b2bua/src/anchor/keys.rs` (the table), `crates/b2bua/src/router/wire/sealed.rs`
(the ways out), `crates/sip-message/src/sdp_sealed.rs` (the sealed line),
`crates/b2bua-core/src/anchor/negotiated.rs` (the refusals),
`crates/b2bua-core/src/anchor/renewal.rs` and `crates/b2bua/src/anchor/renewing.rs` (the renewals).

## Context

A description secured by SDES (RFC 4568) carries its SRTP master keys in the clear. The B2BUA keeps
the messages of a call to repeat them, replicates its record, traces its datagrams and sends its
decision service the INVITE. Each would hold the keys of the call, and a key relayed by mistake would
give one party's media to the other.

## Decision

1. **Sealed on arrival.** On a worker whose relay secures media (`AnchorPort::secures_media`), every
   key a message states is replaced as the message leaves the transaction layer, before it is
   traced or routed: by its handle, `sealed:<handle>`, or by why it is refused, `refused:<reason>`.
   What states a key in any other form (`k=`, `a=key-mgmt`, a capability) is left out, and a key in a
   header's text is blotted out (`head_keys.rs`). The core, the
   record, the trace, the log and the decision service see the sealed message only.
2. **A handle is a keyed hash** of the key, under a secret of the worker's life, drawn from the operating system. It tells two keys
   apart and says nothing of either. A handle a peer writes itself is refused.
3. **The keys are in one table, in memory.** A party's key is held while its call's
   record names it, 16 a message and 64 a session at most, the oldest not in effect going first; a key of our own until a record that named
   it names it no more, or its session is released.
4. **Opened on the way out, for one side.** A message leaves the router through `Wire`, which puts
   back a key only if the relay granted it for the side the message leaves on. The record keeps the
   sealed form, so a repeated message is opened again, to the same bytes.
5. **The last guard.** A message that states any other key, or one on no leg of a call, is not sent.
   It is counted (`keys_stopped`), and its call ends. A final leaves another in its place: itself
   without its body, or a 500 where its head states the key.
6. **The relay draws our keys**, one a suite for each secured side (`AnchorGrant::keys`); a grant that
   repeats one, or misses one, opens no call. A command names both keys of a side by handle, and the
   shell puts the keys beside them as it hands the command over (`Keys::put_in`).
7. **No best effort.** A side is secured, or plain, as the route states it
   (`call::features::MediaSecurity`). An offer that would have it otherwise is refused 488, its reason
   phrase naming why. A description nothing can refuse (an answer, an offer in a 2xx, a reliable
   provisional or a PRACK) ends the call. An unreliable provisional does neither: its final decides,
   and until then its side stays closed. A description outside any offer and answer (a refusal's, an
   OPTIONS's 200's, an INFO's) is its own hop's: where either side is secured the message crosses
   without it.
8. **Our key is renewed** (`AnchorPort::renew`) before it would serve a second address, since a relay
   counts its packets from zero at each, or a second party. So: when a secured party moves in an offer;
   when it is spoken to again after its side was closed; and when the call dials another leg, the side
   secured or to be. A new key of the party's own at the same address, a hold and a refused offer renew
   nothing.
9. **A turn that owes a renewal does not land.** Its result is discarded, the relay renews the side
   under the call's lock, within an opening's bound and breaker, and the turn runs again on the new
   keys. No description states a key the relay was not asked for, and no other message of the call
   meets a side half renewed. A renewal refused, late, or repeating a key ends the call of a party that
   moved, and refuses the leg to dial 503.
10. **What no renewal can serve ends the call**: a move in an answer (`moved-in-answer`), and a 2xx of a
    fork that took another suite than the first one spoken to (`fork-suite`). A copy of a message already
    taken changes nothing.
11. **One node holds the keys.** A replicated worker is refused a relay that secures media
   (`HomesRefused::ReplicatedKeys`): its handles mean nothing on another node.
12. **A session refresh of this stack's own (ADR-0094) renews no key.** It offers the lines the party
   holds, and its answer is judged against those: a new key of the party's is told the relay, another
   suite or a move ends the call. A refresh answered here for a party that is away states our key for
   the suite in use, under the tag offered; an offer that states a new key is not answered here.

A worker whose relay secures nothing seals nothing. The parties' keys are then their own, end to end,
and cross as they were written.

## Rejected

- Keys in the record, encrypted: every reader of the record then needs a rule on who may open it.
- A renewal off the call's lock, its turn resumed on the answer: a CANCEL, a BYE or another offer would
  then meet a call whose record and relay differ.
- Redaction in the trace and the log only: the record and the decision service still hold the keys.

## Limits

- A message stopped by the last guard is traced as `sip.stopped`, and the CDR names the reason. A
  stopped request leaves a gap in its dialog's CSeq before the BYE, which the peer must take (RFC 3261
  §12.2.2).
- A stopped 2xx to an INVITE is repeated as what stands in its place, each copy counted, until the
  call's end. A key in a party's Contact stops the ACK and the BYE sent to it: the call is released
  by its termination timeout, and the party by its own.
- A party another leg took the place of is judged, for what it describes later, against that leg's
  keys: a suite other than the first then ends the call.
- The bound on a message's size is judged on the sealed form, which is shorter than the opened one by
  under 20 bytes a key.
- Every fork of a secured callee knows the keys his INVITE offered. Until one answers, the side moves
  from fork to fork, and with a fork that moves, under one key.
- A leg dialled while a secured callee stays in the call, as in a transfer, takes his side: he hears
  nothing from then until he is described again.
- A move of the RTCP address alone renews nothing.
- A party that returns a key of ours as its own is refused for the keys in use and those of its last
  eight renewals; an earlier one is taken as its own.
- An unreliable provisional that previews the answer to an offer that moved states the key in use, not
  the one its 2xx states.
- A statement the relay leaves unanswered makes a renewal wait, and past the bound fail.
- On a call with a secured side, a plain party that offers `RTP/AVPF` is answered `RTP/AVP`.
- No body part is decoded. A coded description is refused as it arrives, before any trace; a key in
  another coded part is opaque content, and is relayed and traced as it is coded.
