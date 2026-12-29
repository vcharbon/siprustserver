# The front proxy holds the connections

**Status:** accepted. Extends ADR-0048 (the two faces), ADR-0085 (SIP over connections) and
ADR-0087 (a leg is with one peer). Restricts ADR-0050 §5 to datagrams.

**Owner:** `crates/sip-net/src/link/` (the link), `crates/sip-message/src/outside.rs` (its header),
`crates/sip-proxy/src/{closing,core/connections,core/undelivered}.rs`, `crates/sip-txn/src/layer/unreached.rs`,
`crates/sip-proxy-runner/src/outside.rs` and `crates/b2bua-runner-kit/src/linked.rs` (the hosts).

## Context

A TCP or TLS connection lives in one process. Held by a worker, it dies with the worker, and its
peer has to connect to another address. Held by the proxy, it outlives the worker, which then no
longer sees who is connected, on what, nor whether a message left.

## Decision

### 1. A link is SIP over one TCP connection

The proxy keeps one connection open to each worker, for all its outside addresses. It carries plain
SIP, with no greeting and no envelope. One header, `X-Siprust-Outside`, states on each message which
outside address it came on or goes to, and the peer: over TLS always, over TCP never. Each end
removes every copy a message has before it writes its own, and reads its own alone. The proxy removes
the header from all that comes from outside, over UDP too, so nobody outside states one.

### 2. A core for each outside address, a home for each at the worker

The home of a leg names the outside address the leg is on. Contact and Record-Route state that
address and its transport, and the Via on the link says TCP.
A Route that names any address of this proxy is its own (RFC 3261 §16.4), so a request that comes
in at another address than its call's reaches the worker, which refuses it 481 (ADR-0080 §4).

A worker knows no peer by an address. A route over TLS that names no peer is refused as one to a home
the node does not serve, not reported as unreached.

### 3. An answer finds its connection by the proxy's Via

The proxy writes the number of the connection a request came on in its own Via, with a mark of its
run, and reads both on an answer of a worker alone. A number is used once in a run, and serves only
the peer the worker names. Once it ended, the answer goes as a request does: to the box of that peer
it is for (ADR-0087 §3), by whichever address of the `realm` that box is connected to.

### 4. What came on a connection is never dropped in silence

Nobody sends it again. Where a datagram without a worker is dropped for its next copy (ADR-0050 §5),
a request that came on a connection is refused: 503, or 481 for a CANCEL. So is one that no link
carries to a worker that holds its call (ADR-0089 §5). No in-dialog request draws a 481 here, which would end its dialog
(§12.2.1.2). One the proxy cannot write as it would leave draws 500. ACKs are counted.

Two silences stay: a supervision OPTIONS with no worker to serve (ADR-0069): this
proxy is out; and what the parser refused, past the rate of its 400s.

A worker handed a request of a call that another live worker holds, which a proxy misread as dead,
refuses it 500 with a `Retry-After`, which leaves the dialog up. An answer or an ACK so handed is
counted and lost. The relay between workers (ADR-0047 D1) carries datagrams alone.

### 5. A worker is told that nobody was reached

A worker's request that no connection to its peer carried, or whose host name led to no address in
time, draws the 503 of RFC 3261 §16.9, marked `unreached=yes` and naming no peer. The worker's transaction acknowledges it and ends as the failed
connection of ADR-0085 §3 does, `timeout_kind: "unreachable"`. A 503 of the peer is an answer: it
leaves a call up where it answers a liveness probe, and the word of the proxy ends it.

Where nobody answered the connect, and no peer was heard at that outside address for `held_within`,
the network may lead the address to another proxy. The message goes back on a link with
`handed=` and where it was to go; the worker, any for an answer, passes it to a proxy at another
IP, which writes it as it is, once. Its Via names the address both share.

### 6. A new call goes where a link is open

A worker takes a new call from outside over a connection while the proxy reads it alive and its link
is open, else another does, and with none the call draws 503. A call that exists is not moved for a
link: that is opened again sooner. The proxy links to each
worker it probes, wherever its address moves.

An end with no room stops reading its link; the other end's room fills, and it refuses the next
request at once. A worker that reads nothing for as long as a silent machine is given is lost
(ADR-0089 §5); one that takes longer than `write_within` for one message has its link closed and
still gets what was written. What a closed link did not carry goes to the call's other owner or is
refused to its sender; at a worker it leaves by another link, else ends as `unreachable`.

A worker sends by the proxy that holds the outside address: the one a connection last opened at. Each
proxy says so with an OPTIONS on its links, as one opens, once in 100 ms at most, and with its age on a
link that opens later. An answer leaves by the link of its request while that proxy holds the address.

A proxy told to stop closes its connections at two instants of its drain (`Closing`, ADR-0056 §4), what it was
given written and what crosses the end read. Once its addresses are led elsewhere, 5 s in, for nothing else
tells a silent peer; one that comes back is served. Then for good, 1 s before the exit, dials cut. From the first
on it holds no address: what reaches nobody there is handed over (§5).

### 7. The link is not encrypted

A `sips` call crosses it over TCP. Proxy and worker are one SIP entity to whoever is outside, and
what is between them is that entity's own (RFC 3261 §26.2.2). The network between them is trusted as
the internal face is (ADR-0048 §1).

What a link states is believed, so a worker closes unread a connection from an address that may not
be a proxy's. Whoever hosts the worker says which may, with no default.

### 8. The host states it in code

A host gives the proxy its outside addresses, what secures each and what limits its peers
(`OutsideFaces`), and the worker a home for each (`OutsideHome`). No variable does, and the binaries
hold no connection. All is checked before a socket is bound.

The proxy, not the worker, secures the peers and holds them to their limits. No ingress brake
covers a link: the transaction layer refuses new calls while the event queue is past its gate
(ADR-0050 §9), and an end nobody reads stops reading.

The links of a proxy leave from an IP address of its own node, stated by the host: a worker tells
proxies apart by it, and one that moves would bring its answers to another proxy.

## Limits

- Over plain TCP no peer is told from another but by its trust zone, where the host gives one
  (ADR-0087 §5).
- While a proxy misreads a live worker as dead, a call on a connection is not served as one over
  datagrams is. A refused BYE leaves the other party up until the worker next probes the call. A lost
  answer to that probe ends the call, as a lost ACK does once its 2xx is given up.
- A worker does not hold a link to the share of its event queue that connections of its own have: one
  peer's flood would stop every peer. The proxy's limit on the messages of a peer, by its name or over
  plain TCP its IP address, bounds what one sends. Many peers at once can fill the queue, which then
  drops the datagrams of others.
- A worker keeps the name of each authenticated peer it heard for its life: as many as the
  authorities it trusts have certified.
- A caller nobody can connect to is reached by a request over TLS alone, by its name.

## Alternatives considered

- **An envelope around each message.** Rejected: a trace of the link would not be SIP.
- **A plain 503 for a peer not reached.** Rejected: the worker would take it for the word of a live
  peer.
