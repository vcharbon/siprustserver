# A media key is sealed at the shell's edge

**Status:** accepted. Amends ADR-0026 §2: the wire bytes a trace holds have their media keys sealed.

**Owner:** `crates/b2bua/src/anchor/keys.rs` (the table), `crates/b2bua/src/router/wire/sealed.rs`
(the ways out), `crates/sip-message/src/sdp_sealed.rs` (the sealed line),
`crates/b2bua-core/src/anchor/negotiated.rs` (the refusals).

## Context

A description secured by SDES (RFC 4568) carries its SRTP master keys in the clear. The B2BUA keeps
the messages of a call to repeat them, replicates its record, traces its datagrams and sends its
decision service the INVITE. Each would hold the keys of the call, and a key relayed by mistake would
give one party's media to the other.

## Decision

1. **Sealed on arrival.** On a worker whose relay secures media (`AnchorPort::secures_media`), every
   key a message states is replaced as the message leaves the transaction layer, before it is
   traced or routed: by its handle, `sealed:<handle>`, or by why it is refused, `refused:<reason>`.
   What states a key in any other form (`k=`, `a=key-mgmt`, a capability) is left out. The core, the
   record, the trace, the log and the decision service see the sealed message only.
2. **A handle is a keyed hash** of the key, under a secret of the worker's life, drawn from the operating system. It tells two keys
   apart and says nothing of either. A handle a peer writes itself is refused.
3. **The keys are in one table, in memory.** A party's key is held while its call's
   record names it, 16 a message and 64 a session at most; a key of our own until its session is released.
4. **Opened on the way out, for one side.** A message leaves the router through `Wire`, which puts
   back a key only if the relay granted it for the side the message leaves on. The record keeps the
   sealed form, so a repeated message is opened again, to the same bytes.
5. **The last guard.** A message that states any other key, or one on no leg of a call, is not sent.
   It is counted (`keys_stopped`), and its call ends.
6. **The relay draws our keys**, one a suite for each secured side (`AnchorGrant::keys`); a grant that
   repeats one, or misses one, opens no call. A command names both keys of a side by handle, and the
   shell puts the keys beside them as it hands the command over (`Keys::put_in`).
7. **No best effort.** A side is secured, or plain, as the route states it
   (`call::features::MediaSecurity`). An offer that would have it otherwise is refused 488, its reason
   phrase naming why. A description nothing can refuse (an answer, an offer in a 2xx, a reliable
   provisional or a PRACK) ends the call. An unreliable provisional does neither: its final decides,
   and until then its side stays closed.
8. **One node holds the keys.** A replicated worker is refused a relay that secures media
   (`HomesRefused::ReplicatedKeys`): its handles mean nothing on another node.

A worker whose relay secures nothing seals nothing. The parties' keys are then their own, end to end,
and cross as they were written.

## Rejected

- Keys in the record, encrypted: every reader of the record then needs a rule on who may open it.
- Redaction in the trace and the log only: the record and the decision service still hold the keys.

## Limits

- A message stopped by the last guard is traced as `sip.stopped`, and the CDR names the reason. A
  stopped request leaves a gap in its dialog's CSeq before the BYE, which the peer must take (RFC 3261
  §12.2.2), and a stopped answer leaves its request to the sender's own timeout.
- The bound on a message's size is judged on the sealed form, which is shorter than the opened one by
  under 20 bytes a key.
- No body part is decoded. A coded description is refused as it arrives, before any trace; a key in
  another coded part is opaque content, and is relayed and traced as it is coded.
