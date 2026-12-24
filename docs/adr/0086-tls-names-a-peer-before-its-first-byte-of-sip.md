# TLS names a peer before its first byte of SIP

**Status:** accepted. Amends ADR-0085 (a home over TLS has an endpoint that carries it).

**Owner:** `crates/sip-net/src/stream/secure.rs` (the seam), `endpoint.rs`, `table.rs`;
`crates/sip-tls/src/`; `crates/sip-tls-testkit/` (the authority of the tests);
`crates/scenario-harness/src/tls_mesh.rs`.

## Context

Customers' equipment connects from addresses that change and that a NAT shares, each with a
certificate of its own authority or of a public one. Who a peer is must hold against a stranger, a
customer who wants to pass for another, and an authority trusted for one customer that issues
another's name.

## Decision

### 1. No connection before its peer is known

A listener takes a `Securing`, which turns an accepted or dialled connection into one with a
`PeerIdentity`, or refuses it. Until then it is in no table: no byte of it reaches the splitter
and no send finds it.

### 2. A message is for a peer, not for an address

A send to an address goes to the peer configured there, on a connection that peer opened from it or
on one dialled, where what waits is written only once the peer proved that name. Where none is
configured it is refused, whoever is connected from there. An answer goes on its request's
connection, else to the **same peer**: on a connection it holds at the address it listens on or at
that IP address, else on one dialled there where that peer is configured, else on any other it
holds, else nowhere. A NAT gives one customer's address to the next, and several boxes may prove
one name. An answer whose transaction is gone goes nowhere: a Via proves nobody. A CANCEL ends the
INVITE of its own peer alone; another's draws 481.

A TLS 1.3 server judges this side's certificate after this side took the handshake for over. What
was written to a dialled peer is kept until its first byte, and told unreached where it answers
instead with an alert that judges this side's certificate or access.

### 3. Three steps, none replacing another

- **The chain.** It is judged against one authority at a time, so what vouched is known. A server
  connected to is judged by the same code.
- **Its revocation** is asked of a `RevocationCheck`, a module the operator sets; without one none
  is asked. It is given one path at a time, with the label of the authority it ends at, and
  answers from memory: a stranger makes it fetch nothing. A path it tells revoked vouches for
  nobody; another that is sound does. It says nothing of a path to another authority: a
  customer revokes nobody of its neighbour's. §3.1 is the one built in.
- **What is loaded counts.** An authority's certificate is refused where it does not say it is an
  authority's, since its holder could issue its neighbour's, where an extension does not read, or
  where no signature by its key is accepted.
- **The key.** The TLS library checks each handshake's signature. No session is resumed and no early
  data taken: a resumed connection would not show its certificate.
- **The name.** A `PeerPolicy`, replaceable, names the peer from what the connection's own
  certificate states, read after the handshake: its subjectAltName alone, DNS names and, where
  the settings say so (`sip_uri_names`), `sip:domain` (RFC 5922 §7.1): an authority limited to
  some DNS names is not limited in its URIs. `NamedPeers`, the one built in, ties each pattern to an
  authority, and refuses to load a list by which one authority could give another's peer its
  name. A certificate that names two peers is neither.

A peer without a certificate is accepted only from an address listed with its name, which then
proves it alone. That name is no destination's: one that is also dialled takes two names. Two
destinations of one name have an authority in common.

#### 3.1 Revocation lists are kept, not looked up

`RevocationLists` holds the lists of each authority it is set for, and the TLS library judges by
them. A `ListSource`, the operator's own, gives them: only it knows the way to an authority's
server. It is asked in the background, once a day, sooner where a list is due, 5 min after it
failed; never for a connection or a call. What it gave last serves on. Each list is taken by
itself; one older than that it would replace is not, since most are fetched in clear.

A list past its date still tells who was revoked. Of the others nothing is told: a new
connection is refused, unless `unknown_revocation_accepted`; an open one stays.

### 4. Stated, never taken by default

The versions, ciphers, groups, provider and clock are all written in `crypto.rs`. No default
changes them.

### 5. What a stranger can cost is bounded

The server name is checked on the first message, before any costly work. At most 256 accepted
connections are being secured (`StreamLimits::max_securing`), each for 5 s; the next is closed
unread. A chain holds at most 4 certificates beside the peer's and 32 KB in all, and only an
authority one of them names as its issuer is asked. Handshakes may run on a runtime of their own
(`BindStreamOpts::securing_on`).

### 6. Settings are replaced whole

`Tls::replace` checks the new settings as a start does and serves them at once, or refuses them
and changes nothing. Each open connection is judged again under them within 5 s, and every 5 min,
so an ended certificate ends its connection. Its revocation is asked again only
as the settings or a list change. One that cannot be told cuts nobody: a list nobody renewed would
cut every customer at once. A revocation, a name or a date does.

### 7. A `sips:` URI leaves over TLS

A node that has a home over TLS refuses to dial one from another home (RFC 3261 §26.2.2), 503 to
the caller. A node that has none dials it as any other.

### 8. The suites run over it

The long lane replays every scenario over TLS, each listener with a certificate for its address
(`SCENARIO_TRANSPORT=tls`).

## Departures

- **RFC 5922 §7.2** compares a name whole, and has no wildcard: a pattern `*.` takes one label,
  since one entry stands for thousands of boxes. A certificate that itself states a wildcard is a
  peer only by an entry for that very text; that of a server connected to may state one.
- **RFC 5924**: a key usage that is not for SIP is accepted unless `KeyUse::Authentication` is
  set. That accepts a server's as well as a client's, public authorities issuing no other, and
  not yet `id-kp-sipDomain`, nor does a server connected to.
- **RFC 3261 §26.3.1** wants the certificate's subject to be the host of a `sips:` URI; here it is
  the configured name of the destination.

## Limits

- **The runner serves no TLS.** A leg does not hold its peer's name yet, so a request inside a
  dialog goes to an address, and a peer that shares it could be sent another's.
- Nothing bounds the connections of one address, nor how long an authenticated peer stays idle.
  Strangers that say nothing may hold the 256 places, 5 s each, and new peers wait outside.
- **Lists are read as the TLS library reads them.** The first that covers a certificate alone counts,
  so an authority that changed its key and keeps two lists under one name is told of by the newest
  alone. A serial is compared byte for byte. The signature of a list is checked as a certificate is
  judged by it, 3 ms for 100,000 entries: a forged one, of a source that fetches in clear, makes
  unknown those it says it covers.
- `RevocationLists` asks no OCSP.

## Alternatives considered

- **Our own reading of the lists**, any key and any scope. Rejected: a list of one customer could
  revoke another's peers, and the TLS library already has one.
- **Asking the authority as a peer connects.** Rejected: its server would decide who calls, and a
  stranger what this side fetches.
- **The library's own verifier of clients.** Rejected: it takes all authorities as one, so a
  customer's could name another customer.
- **Naming a peer by its address.** Rejected: a NAT shares one, and most change.
