# TLS names a peer before its first byte of SIP

**Status:** accepted. Amends ADR-0085 (a home over TLS has an endpoint that carries it).

**Owner:** `crates/sip-net/src/stream/secure.rs` (the seam), `endpoint.rs`, `table.rs`;
`crates/sip-tls/src/`; `crates/sip-tls-testkit/` (the authority of the tests);
`crates/scenario-harness/src/tls_mesh.rs`.

## Context

Customers' equipment connects from addresses that change and that a NAT shares, with certificates of
their own authorities or of public ones. Who a peer is must hold against a stranger, a customer who
wants to pass for another, and an authority that issues another customer's name.

## Decision

### 1. No connection before its peer is known

A listener takes a `Securing`, which turns an accepted or dialled connection into one with a
`PeerIdentity`, or refuses it. Until then it is in no table: no byte of it reaches the splitter
and no send finds it.

### 2. A message is for a peer, not for an address

A send to a peer goes to it alone (ADR-0087). One to an address goes to the only peer configured there, on a connection that peer opened from it or
on one dialled, where what waits is written only once the peer proved that name. Where none is
configured it is refused, whoever is connected from there. An answer goes on its request's
connection, else to the **same peer**: on a connection it holds at the address it listens on or at
that IP address, else on one dialled there where that peer is configured, else on any other it
holds, else nowhere. An answer whose transaction is gone goes nowhere: a Via proves nobody. A CANCEL ends the
INVITE of its own peer alone; another's draws 481.

A TLS 1.3 server judges this side's certificate after this side took the handshake for over. What
was written to a dialled peer is kept until its first byte, and told unreached where it answers
instead with an alert that judges this side's certificate or access.

### 3. Three steps, none replacing another

- **The chain.** It is judged against one authority at a time, so what vouched is known.
- **Its revocation** is asked of a `RevocationCheck`, a module the operator sets, once the peer
  proved the key: a stranger's replay costs nothing here. It is given one path at a
  time, with the label of the authority it ends at, and answers from memory. A path it tells
  revoked vouches for nobody; another that is sound does. A customer revokes nobody of its
  neighbour's, so an authority has one label for all the connections of a listener. The peer
  refused reads the end of the connection, and no alert. §3.1 is the check built in.
- **What is loaded counts.** An authority's certificate is refused where it does not say it is an
  authority's, where an extension does not read, or where no signature by its key is accepted.
- **The key.** The TLS library checks each handshake's signature. No session is resumed, for it would
  not show its certificate, and no early data taken.
- **The name.** A `PeerPolicy`, replaceable, names the peer from what the connection's own
  certificate states, read after the handshake: its subjectAltName alone, DNS names and, where
  the settings say so (`sip_uri_names`), `sip:domain` (RFC 5922 §7.1): an authority limited to
  some DNS names is not limited in its URIs. `NamedPeers`, the one built in, ties each pattern to an
  authority, and refuses to load a list by which one authority could give another's peer its
  name. A certificate that names two peers is neither.

A peer without a certificate is accepted only from an address listed with its name, which is then no
destination's. Two destinations of one name have an authority in common.

#### 3.1 Revocation lists are kept, not looked up

`RevocationLists` holds the lists of each authority it is set for, and the TLS library judges by
them. A `ListSource`, the operator's own, gives them: only it knows the way to an authority's
server. It is asked in the background, once a day, sooner where a list is due, 5 min after it
failed; never for a connection. What it gave last serves on. Most are fetched in
clear, so each list is checked as it arrives: signed by a certificate the operator stated, as the
library verifies, and taking the place of none but an older one of the same key and distribution
point. Of each key 256 are kept, 32 MB at most each and 64 MB together: those in date first, and
among them those that served, so no authority crowds out another. A policy that needs more is a `RevocationCheck` of its own.

The library reads the first alone of the lists that cover a certificate, and stops at one it cannot
verify. So each certificate of a path is asked about by itself, of each list its issuer signed, in
date or not and whatever label it is kept under, and then the whole path of all together. Where
that tells nothing, a new connection is refused, unless `unknown_revocation_accepted`; an open one
stays.

### 4. Stated, never taken by default

The versions, ciphers, groups, provider and clock are all written in `crypto.rs`.

### 5. What a stranger can cost is bounded

The server name is checked on the first message, due within 2 s, before any costly work. At most
256 accepted connections are being secured (`StreamLimits::max_securing`), each for 5 s. A quarter
is kept for addresses the operator states or a memory it gives knows (`KnownAddresses`). Past the
rest, a newcomer takes the place of the oldest from the address that has the most, known or not.
`DoorLimits` bounds the connections of an address and of a peer. A chain holds at most 4
certificates beside the peer's and 32 KB, and only an authority one names is asked.

### 6. Settings are replaced whole

`Tls::replace` checks the new settings as a start does and serves them at once, or refuses them
and changes nothing. Each open connection is judged again under them within 5 s, and every 5 min, so
an ended certificate ends its connection. Its revocation is asked again only as the settings or a
list change, away from the runtime and in turns of its authority's own, so long lists delay no other
customer. One that cannot be told cuts nobody: a list nobody renewed would cut all at once.

### 7. A `sips:` URI leaves over TLS

A node that has a home over TLS refuses to dial one from another home (RFC 3261 §26.2.2), 503 to
the caller. A node that has none dials it as any other.

### 8. The suites run over it

The long lane replays every scenario over TLS (`SCENARIO_TRANSPORT=tls`).

## Departures

- **RFC 5922 §7.2** compares a name whole, and has no wildcard: a pattern `*.` takes one label,
  since one entry stands for thousands of boxes. A certificate that itself states a wildcard is a
  peer only by an entry for that very text; that of a server connected to may state one.
- **RFC 5924**: any extended key usage is accepted of each certificate of a path, both ways, unless
  `key_use` says otherwise: the operator judges, by its own `KeyUsePolicy`.
- **RFC 3261 §26.3.1** wants the certificate's subject to be the host of a `sips:` URI; here it is
  the configured name of the destination.

## Limits

- **A runner's home over TLS** is refused at boot unless something secures it.
- A stranger behind a customer's NAT slows its boxes coming back.
- **Lists are read as the TLS library reads them**: one signed by an authority's new key does not
  revoke whom the old key issued, who is let in as long as the old key's own list is in date. A path
  that holds certificates of both under one name is unknown. A new connection has its lists read
  twice: 5 ms for 100,000 entries, 45 ms for a million.
- `RevocationLists` asks no OCSP, and forgets its lists as the process ends: an old one still in date
  may then be replayed to it. A list its authority issues no more goes on revoking until then.

## Alternatives considered

- **Our own reading of the lists.** Rejected: the TLS library has one.
- **The library's own verifier of clients.** Rejected: it takes all authorities as one, so a
  customer's could name another customer.
