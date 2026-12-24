# A peer has places, and its name is looked up ahead of any call

**Status:** accepted. Extends ADR-0086 (who a peer is) and ADR-0087 (a send to a peer).

**Owner:** `crates/sip-tls/src/{destination,names}.rs` (where a peer is);
`crates/sip-net/src/stream/{dialling,keeping,table}.rs` (reaching it); `crates/sip-dns/` (the lookup
that asks name servers).

## Context

A trunk is stated by its domain, and its servers change without notice (RFC 3263). A lookup may take
seconds or never answer, and what it answers may be forged. A trunk that calls in only on a
connection this side opened needs that connection before any call.

## Decision

### 1. Several destinations of one peer are its places

A destination is a peer at an address, or at a host with an optional port. Those of one peer are
tried in the order stated. What waits on the connection waits through them, on one connection that
moves from place to place, all within the time one connection has to be secured (5 s). Each place has
1.5 s to connect. One with others after it has half of the time left, handshake included, so
that a server that takes connections and says nothing hides none.

A message for one place never waits on a connection being opened to another: a request within a call
is for the box its Contact named. As a place fails while the peer has an open connection elsewhere,
what waited goes there, as far as there is room; a place that stays out adds no connection.

### 2. No call waits for a lookup

A host is looked up as the settings that state it are served, then as each answer ends: after
its time to live, no sooner than 30 s and no later than 1 h. An answer that fails or gives no address
changes nothing: the addresses before it serve, and it is asked again after 5 s, then twice as long
each time up to 5 min. A name both the old and the new settings state is not looked up anew.

A peer whose host never led anywhere is not connected: a call to it fails at once.

Without a port the host's `_sips._tcp` SRV records say where, by priority and drawn by weight
(RFC 2782); without any, its addresses at 5061. A server that fails is not one that says there is
none. At most 16 servers are asked for and 16 addresses kept.

### 3. An answer decides who is tried, never who is believed

The certificate is checked against the name configured, whatever the lookup told (RFC 5922 §4). An
address some peer states names that peer alone, whoever else's host leads there: who holds one
peer's zone takes no message of another.

An open connection goes on as its host leads elsewhere. It is judged again as its peer's stated
hosts are, not by where they lead now.

### 4. The lookup is given

`TlsSettings::names` takes a `NameLookup`; a host stated without one is refused. `sip-dns` has one that
asks the system's name servers or those stated, and keeps nothing. A crate of its own, so that who
states addresses, or looks up otherwise, links no resolver.

### 5. A connection may be kept

A destination may ask to stay connected. The listener then keeps one connection it opened to that
peer, whatever there is to send, and waits for its end, not for a clock. It opens the next after a
drawn wait of at most 1 s, twice as long each time up to 60 s, back to 1 s once a connection
held 60 s. The draw parts the nodes a peer left together.

## Consequences

- The order of a host's addresses is drawn once per answer: between two, every new connection of
  this node tries the same first.
- While a peer's first place is out and nothing keeps it connected, the first message after its last
  connection ended waits for that place to fail.
- A name changed at the name server is followed within its time to live, 30 s at least.

## Rejected

- **A lookup as the call is routed.** Each call would wait on a server this node does not run.
- **The resolver's own cache.** It forgets as an answer ends, and an outage of the name servers would
  end every trunk stated by its host.
- **A peer named by the address a lookup gave**, where another states it: see §3.
