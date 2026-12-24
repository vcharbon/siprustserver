# A home may speak SIP over connections

**Status:** accepted. Supersedes ADR-0027 X1 where it says no TCP transport exists. Amends
ADR-0079 and ADR-0080 (a home has a transport) and ADR-0044 (a third timeout kind).

**Owner:** `crates/sip-message/src/stream.rs` (the splitter), `transport.rs`;
`crates/sip-net/src/stream/` (the endpoint and its limits); `crates/sip-txn/src/layer/`
(`stream_gate.rs`, `unreached.rs`, `reliable.rs`); `crates/b2bua-sdk/src/config/homes.rs`;
`crates/b2bua-core/src/rules/relay/home.rs`; `crates/b2bua/src/node/homes_refused.rs`.

## Context

Peers on paths this stack does not control need TCP, and TLS over it. The call engine, the
transaction layer and the simulated network address peers by socket address and take whole
messages. A second stack beside them would double every guarantee to hold.

## Decision

### 1. One endpoint seam, UDP by default

A stream listener is bound as a UDP socket is and serves the same trait: whole messages, by
address. UDP is every default, and a node that states no other transport opens no SIP listener
of another. **Size never selects a transport** (RFC 3261 §18.1.1 declined, ADR-0027 X1): an
oversize request to a UDP peer fragments.

### 2. The transport of a leg is its home's

A home states its transport, UDP unless stated; two homes may share an address over two
transports. A leg's Via and Contact state its home's, the Contact by `;transport=`. A route may
state a transport (`SipDestination::transport`): it dials from the home over that transport at
its caller's IP address. A route that states none dials over UDP where the node serves it at
that address, else from its caller's own home. A stated transport the node does not serve there,
or that is not the one of the home the route names, refuses the route as an unknown home does. A
spawn refuses an endpoint that does not carry its home's transport (`HomesRefused::Transport`).

### 3. The end of a connection is no event

A lost connection is counted and told to nobody: a call lives on, and whoever waits for an
answer ends on its own timer. The next send opens a connection. One fact is told: **a request no
connection opened for**. Its transaction ends at once (`TxnTimeoutKind::Unreachable`) instead of
at Timer B or F. The failure consult reads `timeout_kind: "unreachable"`, and the caller gets
503 where the failure stands. A request past what may wait on its connection
(`StreamLimits::max_unwritten`) was never sent and ends the same way. One already written keeps
its timer, since its peer may have it; so does one queued on a connection that broke.

### 4. Answers

An answer goes on the connection its request came in on, which the transaction keeps, else on one
opened to where the top Via listens (§18.2.2; ADR-0086 §2 over TLS). It is never sent to the address the request came
from: a NAT, or a port used again, may have given that to another peer. An out-of-dialog OPTIONS
that is answered with no transaction over UDP has one here until its final.

### 5. A connection is pulled

Each connection has 32 places, and connections are taken in turn, one message each. A message
keeps its place until the call engine takes what it raised, so no connection fills the queue all
of them share. The
transaction layer takes a message only while the events that connections raised hold less than
their share of the event queue (`TransactionConfig::stream_events`; in the B2BUA a setting,
`connection_depth`, always below the depth at which it refuses every new call, half by default). A connection past its places is not read, so its peer
is slowed by the transport and no message is dropped. New calls on connections draw 503 from
a depth of their own below that share (`connection_refuse_depth`, three quarters by default), and those of one connection that waited behind for the age at which
the event queue refuses. What a connection holds back counts against that connection
alone: the node's own gate leaves out the messages that waited behind. A connection left unread for 8 s
is closed. Datagrams are taken as if there were no connections.

Requests that name no call here wait behind the work of calls, and hold no place of their
connection there: the BYE of its live call is read however many wait. One connection has a quarter
of that lane at most, and the next draws 503.

### 6. Nothing is sent twice, so nothing is dropped in silence

Over a connection the layer runs no Timer A, E or G. A request the stack has no room for, or
discards, draws a final instead of counting on a copy: 503 for want of room, 500 discarded, 481
for a CANCEL and for a request left pending when its call is released. A BYE, a CANCEL or a
PRACK waits past the bound of its call's queue. Departures:

- **Timers D, I and J keep their UDP length** (§17 has them zero): the transactions they hold
  also keep an ACK the consumer has yet to release, and a second final, off the wire.
- **A muted Call-ID stays silent** (ADR-0063), as over UDP: an answer would be the traffic the
  mute stops.
- **A copy on another home than its transaction's stays silent** (ADR-0079 §3): the transaction
  answers where its first copy came from.
- **A request no response can be written for stays silent**: one whose lines cannot be echoed, or
  whose parse panicked.
- **An answer given once its transaction is gone** goes nowhere over TLS (ADR-0086 §2). Its caller
  gave up as long ago (64·T1, §17.1.2.2).

### 7. Framing is strict and bounded

`Content-Length` is mandatory, and the parser refuses a message whose declared length is not the
one it was split at. Per listener (`StreamLimits`): 64 KiB a message, 5 s from its first byte to
its last, 10 s to write one, 1.5 s to open a connection. Past a bound, or on a framing error,
the connection is closed and the reason counted.

### 8. The suites run over both

`just test-connections` (slow lane) replays every scenario crate over TCP, then over TLS
(ADR-0086), its timers unchanged. A run that needs datagrams keeps UDP by itself; `over_datagrams(reason)`
declares what a network cannot tell, and `with_hop_resends` a scenario that needs a message sent
twice.

## Limits

- A relayed in-dialog request, and a rewritten message, stay within a datagram on every transport
  (513 past it), a few bytes short of the longest message a connection takes here.
- A busy connection's 32 events delay the others in the event queue. A node that spends 9 ms on
  each refuses every new call for them, and one that spends 1.6 ms keeps a refusal it began.
- The time a connection has been behind stands for its messages' own wait, which nobody can read:
  a peer never caught up is refused its new calls though the last one just left it.
- Nothing bounds how many connections one peer opens, and an idle one is kept.
- `/metrics` names a bounded number of peers (`sip_net::traffic`), the rest as one.
- Homes over connections serve a standalone node: the front proxy speaks UDP, and ADR-0080's
  Limits on several homes hold.
- Peers are told apart on one home. A request on the branch another peer uses on another home is a
  copy off its home there (ADR-0079).
- A peer that opens several connections from one address is answered on the one its request came
  from, and sent requests at the address it listens on.
- The load generator's callers bind sockets of their own and speak UDP in the replay.

## Alternatives considered

- **A connection number on the leg.** Rejected: a dialog is matched by Call-ID and tags, never by
  connection (§12.2), and a number dies with its connection. The leg keeps its home.
- **Ending or probing calls when a connection drops.** Rejected: a peer reconnects in the middle
  of a call as a matter of course, and keepalives already find a dead one.
- **One queue shared by all connections.** Rejected: one busy peer fills it, and the transport's
  own flow control cannot slow the right one.
- **Switching to TCP by size.** Rejected: which transport reaches a peer is the route's to know.
