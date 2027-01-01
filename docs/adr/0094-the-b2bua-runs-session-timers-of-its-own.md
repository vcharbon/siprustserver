# The B2BUA runs session timers of its own

**Status:** accepted. Extends ADR-0055 (what the record compares) and ADR-0085 (SIP over
connections).

**Owner:** `FeatureActivations::session_timers` (`crates/call/src/features/session_timers.rs`),
`Leg::session_timer` (`crates/call/src/model/session_timer.rs`),
`crates/b2bua-core/src/session_timers/`.

## Context

A party that goes away without a BYE leaves a call nobody ends. The OPTIONS probe finds it, and
ends the call at the first probe that reaches nobody: a party whose connection is being opened
again is cut with it. RFC 4028 gives a call an end that needs no answer from anybody, and time to
come back before it. Relayed between the parties, it runs only where both support it.

## Decision

1. **The decision states a timer per side**, an interval and the shortest one accepted. It is never
   derived from a transport. A side left out runs none. Each route states its own, and a leg keeps
   what it took when it was dialled, the caller's what the first route admitted stated. A media leg
   takes none, nor does a side the decision withholds the option tag `timer` from. **With no side stated
   nothing changes**: the parties' own timer is relayed, and the wire, the record and the ledger are
   what they are without the option.
2. **A stated timer is hop by hop.** With one side stated, no `Session-Expires`, `Min-SE` or `timer`
   requirement crosses the call, in either direction. The other side negotiates none. A 422 to a
   relayed request refuses an interval its sender never asked: the sender is answered 500, and the
   next request asks the floor the 422 stated.
3. **The record holds the interval and the role, the ledger the deadlines.** The role is kept as us
   or the peer, since `uac` and `uas` change with each transaction. The two deadlines are of the leg,
   and compared: a node that takes the call over holds both at their instants (L6).
4. **We offer without choosing the refresher.** We honour the peer's choice, and take the role when
   it makes none. A bare 2xx leaves it to us, at our interval. Asked an interval under the
   side's floor by a peer without `timer`, we run the floor (RFC 4028 §8.1).
5. **A refresh is an UPDATE without a body**, when the peer's last `Allow` lists it. Otherwise it is
   a re-INVITE with the description the peer holds, byte for byte; once a later offer was refused
   or reached nobody, that description leaves under the version after it. Neither reaches the other party, and the
   media relay is told of neither. One due while another exchange is open on the dialog waits 10 s.
6. **A peer's UPDATE without a body is answered here.** Any offer is relayed, and its 2xx refreshes
   both legs; 11 says what becomes of one that reaches nobody.
7. **A refresh that reached nobody, or drew no answer, is sent again 10 s later until the expiry**
   (D1). One answered with a refusal is sent again three times at most, 10 s later or at its
   `Retry-After` if longer; at once when a 422 states a floor, or as a re-INVITE when the peer serves
   no UPDATE. A re-INVITE refused for now is retried by ADR-0075 before that counts as one refusal.
8. **The call ends at the interval less the smaller of 32 s and a third of it**, whoever owed the
   refresh. The cause is a timeout of its own, `session_expired`.
9. **A leg with a running timer takes no OPTIONS**, unless its interval is longer than the time
   after which a silent call is reaped. The other leg keeps its probe.
10. **A 422 to a dialled INVITE is retried once, on the same leg**, before any rule or decision reads
    it as a failure. A second one, one whose floor is not above the interval asked, or one after a
    provisional opened a dialog, is the failure. The second INVITE is the first as it left, with what
    a deployment's rewrite did to it, but for its transaction and the timer's lines, which are ours.
    It puts no setup deadline off.
11. **A relayed request that reaches nobody ends no call whose timer watches that party.** Its sender
    is answered 500 with `Retry-After: 1`, or 487 where it cancelled its re-INVITE, and may send it
    again. A transport failure stands for a 503 (RFC 3261 §8.1.3.1), which a proxy passes on as 500
    (§16.7): our node is not the one out of service. A 408 is no answer to a non-INVITE (RFC 4320
    §4.2). 500 ends neither the dialog nor its usage (RFC 5057 §5.1), where 480 and 481 end one. A
    PRACK draws no answer. On a leg without a running timer the request ends the call, as before.

    **A refresh is answered here instead, 200, where its offer changes nothing**: its sender's leg
    has a running timer too, the offer describes the media the away party holds, received where it
    was, and the description its sender holds answers it as it stands. That description is the
    answer (ADR-0095 §12 for a secured side), and the sender's session alone is refreshed. Each party thus keeps its own session, and
    the away party's expiry, which nothing of the other's moves, is the one that ends the call.

## Departures from the RFCs

- **D1.** A refresh unanswered by Timer F or B does not end the call, where RFC 4028 §10 and RFC 3261
  §12.2.1.2 send a BYE. A request written to a connection that then broke draws silence, not an error
  (ADR-0085 §3), so ending there would cut the call on a short reconnection. The expiry bounds it.
- **D2.** An interval under 30 minutes is run as stated, against the SHOULD NOT of RFC 4028 §4.
- **D3.** A CANCEL, and a BYE the transaction layer builds, carry no `Supported: timer` (§7.1).

## Limits

- **L1.** A party without `timer` is ended on our side alone. It may keep its half of the call until
  its user hangs up.
- **L2.** A side with no timer beside one that has it takes no part: a caller there who requires
  `timer` draws 420.
- **L3.** A new description in the answer to our refresh re-INVITE reaches neither the other party
  nor the media relay, but for the key of a side this stack secures (ADR-0095 §12). A peer that changes
  keys it exchanges end to end there loses its media, and nothing counts it.
- **L4.** A silence shorter than the expiry is not seen: 568 s at an interval of 600 s.
- **L5.** A header a peer puts on an UPDATE without a body no longer reaches the other party.
- **L6.** After a node is lost, its quiet call is refreshed and ended by nobody until a party writes or
  the node is back: a backup's copy runs timers only while it serves an exchange (ADR-0014). A
  message past the expiry then ends the call.
- **L7.** A route applied after a callee's refusal gives the caller no timer: where the first stated
  none, a `timer` she requires is neither served nor refused 420.
- **L8.** A relayed request that draws silence ends the call at Timer F or B, a timer running or not:
  one written to a connection that then broke is such a request. So does a 200 of 11 that draws no
  ACK.
- **L9.** A 2xx to an INVITE already refused 422, from a proxy that forked it, is not acknowledged
  when the second INVITE fails.
- **L10.** While a party is away, an offer that changes anything (a hold, a codec, an address, or one
  the held description does not answer as it stands) and a re-INVITE without an offer draw 500 and
  refresh nothing. A sender that only ever asks these is ended by its own expiry.
- **L11.** A caller answered before the callee (`promote-pem-to-200`) draws 491 to a re-INVITE or an
  offer until the callee answers: at a short interval her own expiry may end the call before.
- **L12.** At equal intervals our re-INVITE to one party and the relayed one of the other fall due
  together. Each period one draws 491, and its retry passes.
- **L13.** After an offer that reached nobody, the next to cross may raise the `o=` version by more
  than one (RFC 3264 §8).

## Considered

- **Deriving the timer from the transport.** The same party may be reached over either, and a
  deployment may want the timer on both.
- **A new leg after a 422.** The call does not keep what the route stated for the leg, and the
  failure would be told as an attempt.
