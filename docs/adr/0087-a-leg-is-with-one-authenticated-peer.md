# A leg is with one authenticated peer

**Status:** accepted. Builds on ADR-0086 (a peer has a name before its first byte of SIP) and
ADR-0080 (a leg lives on a home).

**Owner:** `Leg::peer` (`crates/call/src/model/leg.rs`); `Recipient` and `UdpEndpoint::peer_at`
(`crates/sip-net`); `NextHop` (`crates/sip-txn/src/layer/next_hop.rs`);
`crates/b2bua/src/router/wrong_home.rs`, `dialled_peer.rs` and `commit/send_home.rs`;
`AuthenticatedPeer` (`crates/call/src/model/authenticated_peer.rs`).

## Context

A Call-ID, its tags and a branch are read by every element a message went through. Where peers prove
who they are, one that learned the identifiers of another's call must not end it, move its media or
answer for it. And an address no longer tells whom a message is for: a NAT shares it between
customers, and gives a customer that connects again another port.

## Decision

### 1. The name is on the leg

A leg records the name of its peer: the caller's leg the one its INVITE came from, a dialled leg the
only one configured where its INVITE goes, which may be an outbound proxy, settled before that
INVITE is recorded or sent. The name is what the peer is known by: it may change its address, its
connection and its certificate during the call. Beside it is where the peer last wrote on the leg
from, which tells its boxes apart (§3) and decides nothing else. Where peers are not authenticated a
leg records none, and nothing below applies but §5.

### 2. Nobody else is a party

What an authenticated peer sends is of a leg only if that leg names it, on its home. Else:

| what it sends | what becomes of it |
| --- | --- |
| a request of a call here | 481, an ACK dropped (`b2bua_another_peer_requests_total`) |
| an INVITE under the Call-ID and tag of a call here, and its CANCEL | open and end a call of its own |
| a response on the branch of a request sent to another | dropped by the transaction layer before any count or timer (`b2bua_txn_responses_of_another_peer_total`) |
| any other response of a call here | dropped, a 2xx not acknowledged (`b2bua_another_peer_responses_total`) |

A leg with no name on an authenticated home is nobody's: every one of these is refused. The router
judges a message as it arrives, on the call in memory or on the INVITE that waits to open one, and
its turn judges it again on the call it runs on, which may have been born or restored since. What
waits is judged as a call is: another peer neither fills its queue nor cancels it.

An answer is of the call and the leg its request was sent for, as the transaction layer keeps them.
The marks this node put in that request's Via are read only where no transaction is left: a peer
returns them as it likes, and an answer that states others than it was sent is counted
(`b2bua_response_marks_rewritten_total`).

Two peers may each hold a call under one Call-ID and one tag, and neither meets the other's:

- the SIP index keys a dialog by its Call-ID, its tag and the peer of its leg, and a lookup is among
  the legs of the peer that asks;
- the `callRef` of an authenticated caller's call ends with a mark drawn from its name under a key of
  the node (`StatelessTagger::for_caller`). Every party of the call reads a `callRef`: the mark names
  nobody, and does not tell that two calls are of one caller;
- the message budget of a Call-ID (ADR-0063) is counted for each peer: what one spends mutes it
  alone, and ends the calls it holds under that Call-ID, no other's.

The `callRef` a peer states in a Request-URI is its word: its transaction is attributed to that call
once the router judged it, not as it opens. What the node keeps past a transaction or a call, the
answers of a CANCEL and of a late PRACK, is kept for its peer alone.

### 3. What is for the leg goes to that peer or nowhere

Every request of a leg states its peer: it goes on a connection that peer holds at the address, else
at that IP address, else on one dialled where that peer is configured there, else on any other it
holds. Of several that serve, the one the peer last wrote on the leg from comes first, then the
newest: of several boxes under one name, only one knows the call. A leg that states its peer alone
prefers one at a place configured for it, in their order. The CANCEL of an INVITE and the ACK of its
refusal go where it was answered from. With no connection, it is told unreached and ends at once, as
one refused does: the caller's BYE is answered, the probe of a call ends it (ADR-0085). The CANCEL
and the ACK of an INVITE, and the BYE of a late 2xx, go to the peer that INVITE went to, whatever
they state. An answer, and each copy of one, leaves by the address its request came in at, though
the leg is on another of its realm (`Leg::came_elsewhere`).

An address of several configured peers names none of them. A leg dialled there by address alone has
no peer, and its INVITE goes nowhere.

### 4. A decision names a peer, and is told one

A route, a re-route or a transfer may name the peer its leg is with (`SipDestination::peer`),
instead of the one configured where the INVITE goes. It is then dialled over TLS unless it states
another home, on a connection that peer holds, else at the stated host where the peer is configured
there. A host that is a name is not resolved: a customer that listens nowhere is reached as long as
it is connected. The route is refused where the node would dial another in the peer's place: from a
home that authenticates nobody, or from the first home behind the front proxy, whose connections
are all with the proxy. On a further one the proxy names the peer of each message it hands over,
and where it wrote from. A peer that is not connected fails the
attempt at once, and the next route is asked; `b2bua_outbound_unsent_total{reason="not_connected"}`
counts those whose stated host is no address, the transport the others.

The new-call consult is told who the caller is (`NewCallOrigin::peer`): its name, what its
certificate states, the address it connects from, the one it reached, the version of TLS. None of it
is read from the message. It is on the record of the call, bounded, so a node that asks again says
the same; a list of names cut short is told as such, for a name missing there proves nothing.

### 5. Over plain TCP a trust zone stands for the name

The host may say which trust zone an address is of (`TrustZoneOf`). §2 then holds between zones
(`Leg::zone`). But a dialled leg takes the zone of the first answer that a transaction of its own
takes, and nothing of the leg is taken before; an answer of no zone is a front proxy's own word, and is taken; the `callRef` and the index tell no zones apart, so an INVITE under
the identity of another zone's call is refused, not a call of its own; and nothing is sent by a zone.

## Departures

- **RFC 3261 §12.2.1.1, §16.6**: a proxy that does not Record-Route leaves the path of the dialog,
  and a party may move to an address of another name (§12.2.1.2). Here the leg stays with the peer
  its INVITE came from or went to: whoever writes in its place is refused.
- **RFC 3261 §8.2.2.2**: a copy of an INVITE that comes from another peer opens a call of its own.
- **RFC 3263**: the address or the name in a peer's Contact does not say where its requests go.

A scenario that shows one of these states so (`Harness::of_unnamed_peers`), and is replayed over TCP.

## Limits

- A box that lost its connection and comes back from another address is told from the others of its
  name once it writes on the leg; until then the newest is taken for it.
- The key of a caller's mark is the node's own: another node draws another `callRef`.

## Alternatives considered

- **The connection on the leg.** Rejected: a peer that connects again would lose its calls.
- **The name in the `callRef`.** Rejected: the callee would read who the caller is.
- **The address and port.** Rejected: a NAT gives them to another customer.
- **The certificate.** Rejected: a renewal during a call would end it.
