# A transaction layer serves several homes

**Status:** accepted

**Owner:** `crates/sip-txn/src/layer/home.rs` (`Home`, `HomeId`, the owner's `Homes`);
`TransactionLayer::spawn_homed` and the `_on` sends in `crates/sip-txn/src/layer/handle.rs`;
`Transaction::home` in `crates/sip-txn/src/layer/txn.rs`; the off-home drop in
`crates/sip-txn/src/layer/client.rs` (`arrived_off_home`); the home boundary of a CANCEL and an
ACK, `server_on` in `crates/sip-txn/src/layer/owner.rs`.

Amends ADR-0007 (the owner task sits on one endpoint): it sits on one or several.

## Context

A node may face several networks, each reached from a local address of its own. RFC 3261
§18.1.1 sends a request from the address its top Via names, and §18.2.2 sends a response back to
where the request's Via says, so a transaction is tied to the local address it lives on: its
retransmissions, its CANCEL and its ACK leave from it, and its responses arrive on it. One
transaction layer per address would split the transaction map, the per-Call-ID budget and the
owner's single-writer turn across tasks a call spans.

## Decision

### 1. Homes

A layer is spawned on a list of `Home`s, each an endpoint and the `hostport` it is advertised as.
`HomeId::new(i)` names the `i`-th, at most 256; `HomeId::FIRST` names the first.
`TransactionLayer::spawn(endpoint, ..)` is `spawn_homed` on one home advertised by no name:
`Home::advertised` is the one source of a home's name.

### 2. Receiving

The owner's loop takes the next datagram of any home, the homes polled in turn from a rotating
start so a busy home starves none. With one home it awaits that endpoint's receive alone, as
before: nothing is allocated or copied per packet beyond what that receive does, and a response
is asked no home of its transaction (§4 runs on a layer of several homes alone). A closed endpoint
of any home ends the owner, as the one endpoint closing did. Every `TransactionEvent::Message`
carries the `home` its datagram arrived on; `TransactionEvent::Cancelled` carries none: the
consumer answers through the INVITE's transaction, which holds its home.

### 3. Where each send leaves from

A transaction holds its `home`: a server transaction's is the one its request arrived on, a
client transaction's the one its command named (`send_request_on`). Everything a transaction
sends leaves from its home: a server's provisionals, finals, Timer G copies, replays to a copy of
its request, the layer's 100 and its answers to a CANCEL; a client's request, Timer A and E
copies, its CANCEL and the CANCEL's ladder, the ACK of a non-2xx final, and an orphan's ACK and
BYE. A CANCEL is answered from its INVITE's home. A CANCEL the TU sends on a live client INVITE,
and the TU's ACK of a 2xx an Accepted client INVITE took, leave from that INVITE's home whatever
their command names (§9.1, §13.2.2.4: they go where the INVITE went). A send no transaction holds
leaves from the home its command names: a raw send, an ACK of no known INVITE, a response to no
transaction. A refusal with no transaction (a parse refusal, a refused INVITE) leaves from the
home its request arrived on, and a parse refusal's Warning names that home's advertised address
(§20.43). A send or a re-offer naming a home the layer does not serve is refused at once with
`HomeSendError::Unserved`, nothing sent and no transaction opened: the caller named a wrong home,
and only its call can tell it.

### 4. A response on another home is dropped

A response whose client transaction lives on another home than the one it arrived on is dropped
before any state change and counted (`responses_off_home`). Its request left from the
transaction's home, the sent-by its top Via names; a response arriving elsewhere does not match
it (§18.1.2). A request is never dropped for its home: it is handed up with it.

### 5. The key holds no home

Transactions stay keyed as RFC 3261 §17.1.3 and §17.2.3 key them, with no home. A client branch
is minted unique by this node (§8.1.1.7). A server key holds the sender's branch and sent-by,
which that sender keeps unique across every address it sends to; a copy of a request arriving on
another home is the same request, a retransmission, and is absorbed and answered from the
transaction's home. Two senders on two networks stating the same sent-by and branch break the
uniqueness §8.1.1.7 requires of every branch across space and time: the later request is taken as
a copy of the first and answered toward the first sender from its home, as two such senders are
on one address. A key holding the home would admit both, at the cost of every key lookup carrying
the home and a copy arriving on the other home opening a second transaction for one request.

A CANCEL or an ACK matches a server transaction of the home it arrived on alone: one arriving on
another home is another network's, ends nothing and confirms nothing here. A CANCEL matching
none is handed up as a stray with its home, which its 481 leaves from; an ACK, with its home. The
per-Call-ID budget (ADR-0063) stays keyed on the Call-ID: a party on another network sending on a
Call-ID counts under it.

### 6. Seeds and re-offers

A seed names no home: a seeded transaction opens on the first home, and an occupant taking a
seed's final answers from its own. A re-offered datagram is taken as arrived on the home its
re-offer names (`reoffer_on`; `reoffer` names the first) and skips the off-home drop: its
consumer already holds it.

## Consequences

- A layer of one home behaves as before; every existing test passes with literal changes only.
- A consumer that answers on a second home names it (`send_response_on`, `send_raw_on`); one
  that names none sends from the first.
- `responses_off_home` is read from `TransactionMetrics`; its export joins the metric catalogue
  when a consumer spawns a layer on several homes.
- The B2BUA, its router and its seeds stay on the first home until a consumer of several homes
  states which home each leg uses.
