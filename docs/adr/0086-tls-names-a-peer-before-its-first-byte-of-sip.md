# TLS names a peer before its first byte of SIP

**Status:** accepted. Amends ADR-0085 (a home over TLS has an endpoint that carries it).

**Owner:** `crates/sip-net/src/stream/secure.rs` (the seam), `endpoint.rs`, `table.rs`;
`crates/sip-tls/src/`; `crates/sip-tls-testkit/` (the authority of the tests);
`crates/scenario-harness/src/tls_mesh.rs`.

## Context

Customers' equipment connects from addresses that change and that a NAT shares between them, each
with a certificate of its own authority or of a public one. RFC 3261 §26.3.1 has TLS between
hops; RFC 5922 says how a certificate names a SIP domain. Who a peer is must hold against a
stranger who can open connections, a customer who wants to pass for another, and an authority
trusted for one customer that issues another's name.

## Decision

### 1. No connection before its peer is known

A listener takes a `Securing`, which turns an accepted or dialled connection into one with a
`PeerIdentity`, or refuses it. Until then it is in no table: no byte of it reaches the splitter
and no send finds it. The TLS library stays out of `sip-net`.

### 2. A message is for a peer, not for an address

A send to an address goes to the peer configured there, on a connection that peer opened from it or
on one dialled, where what waits is written only once the peer proved that name. Where none is
configured it is refused, whoever is connected from there. An answer goes on its request's
connection, else on another of the **same peer**, wherever it is opened from, else nowhere: a NAT
gives one customer's address to the next.

A TLS 1.3 server judges this side's certificate after this side took the handshake for over. What
was written to a dialled peer is kept until its first byte, and told unreached where it answers
with an alert instead. A connection that only breaks tells nothing (ADR-0085 §3).

### 3. Three steps, none replacing another

- **The chain.** It is judged against one authority at a time, with that authority's own
  revocation lists, so what vouched is known. One that states it revoked refuses it whoever else
  vouches. An authority given lists refuses a certificate none of them covers, or that an
  outdated one does; one given none checks no revocation. A list is refused as the settings load
  where its issuer did not sign it, or where another has its issuer and scope: the library reads
  one of the two and would not say which.
- **The key.** The TLS library checks the signature of each handshake. No session is resumed, no
  ticket issued, no early data taken: a resumed connection would not show its certificate.
- **The name.** A `PeerPolicy`, replaceable, names the peer from what the connection's own
  certificate states, read after the handshake: its subjectAltName alone, DNS names and, where
  the settings say so (`sip_uri_names`), `sip:domain` (RFC 5922 §7.1): an authority limited to
  some DNS names is not limited in its URIs. `NamedPeers`, the one built in, ties each pattern to an
  authority, and refuses to load a list by which one authority could give another's peer its
  name. A certificate that names two peers is neither.

A peer without a certificate is accepted only from an address listed with its name, which then
proves it alone.

### 4. Stated, never taken by default

TLS 1.2 and 1.3, authenticated ciphers under ephemeral keys, the groups, the provider and the
clock certificates are judged at are all written in `crypto.rs`. A default of the library or of
the process changes none.

### 5. What a stranger can cost is bounded

The server name is checked on the first message, before any costly work. At most 256 accepted
connections are being secured (`StreamLimits::max_securing`), each for 5 s; the next is closed
unread. A chain holds at most 4 certificates beside the peer's and 32 KB in all, and only an
authority one of them names as its issuer is asked: the search for a path costs a signature a
step. Handshakes may run on a runtime of
their own (`BindStreamOpts::securing_on`).

### 6. Settings are replaced whole

`Tls::replace` checks the new settings as a start does and serves them at once, or refuses them
and changes nothing. Each open connection is judged again under them within 5 s, and every 5 min,
so an ended certificate ends its connection. One whose revocation cannot be told is kept: a list
nobody renewed would cut every customer at once. Each list is then asked alone, so a revocation
another list states, a name or a date still cuts. A list past its date is warned of in the log.

### 7. A `sips:` URI leaves over TLS

A node that has a home over TLS refuses to dial one from another home (RFC 3261 §26.2.2), 503 to
the caller. A node that has none dials it as any other.

### 8. The suites run over it

The long lane replays every scenario over TLS, each listener with a certificate for its address
(`SCENARIO_TRANSPORT=tls`).

## Departures

- **RFC 5922 §7.2** compares a name whole, and has no wildcard: a pattern `*.` takes one label,
  since one entry stands for thousands of boxes. A certificate that itself states a wildcard is a
  peer only by an entry for that very text.
- **RFC 5924**: a key usage that is not for SIP is accepted unless `KeyUse::Authentication` is
  set. That accepts a server's as well as a client's: public authorities issue no other.
- **RFC 3261 §26.3.1** wants the certificate's subject to be the host of a `sips:` URI; here it is
  the configured name of the destination.

## Limits

- **The runner serves no TLS.** A leg does not hold its peer's name yet, so a request inside a
  dialog goes to an address, and a peer that shares it could be sent another's.
- Nothing bounds the connections of one address, nor how long an authenticated peer stays idle.
  Strangers that say nothing may hold the 256 places, 5 s each, and new peers wait outside.
- A connection cut for its peer closes with no `close_notify`.
- A revocation is known by a list the operator gives. No list is fetched and no OCSP asked.
- An authority without lists is not checked for revocation, and no log line says so.
- The counters by reason (`StreamCounters::insecure`) are on no metrics page.

## Alternatives considered

- **The library's own verifier of clients.** Rejected: it takes all authorities as one, so a
  customer's could name another customer.
- **The peer from the shared verifier.** Rejected: every connection shares it, and a mistake there
  names one peer as another. It is read from the connection.
- **Session resumption.** Rejected: it saves one signature per reconnection, and a certificate
  revoked since would still connect.
- **Naming a peer by its address.** Rejected: a NAT shares one, and most customers have one that
  changes.
