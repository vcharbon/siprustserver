# A transaction layer serves several homes

**Status:** accepted. ADR-0085 adds: a home may be served over connections.

**Owner:** `crates/sip-txn/src/layer/home.rs` (`Home`, `HomeId`, `SpawnError`, the owner's
`Homes`); `TransactionLayer::spawn_homed` and the `_on` calls in
`crates/sip-txn/src/layer/handle.rs`; `Transaction::home` in `crates/sip-txn/src/layer/txn.rs`;
the home boundary: `response_off_home` in `crates/sip-txn/src/layer/client.rs`, `replay_cached`
in `crates/sip-txn/src/layer/server.rs`, `server_on` in `crates/sip-txn/src/layer/owner.rs`,
`HomeBudgets` in `crates/sip-txn/src/layer/call_id_budget.rs`, `bound_for` in
`crates/sip-txn/src/layer/bind.rs`.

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
`HomeId::new(i)` names the `i`-th; `HomeId::FIRST` names the first. `spawn_homed` refuses an
empty list and one of more than 256 (`SpawnError`), with no task spawned. `spawn_on` spawns on
one home and `spawn` on one advertised by no name: `Home::advertised` is the one source of a
home's name.

### 2. Receiving

The owner's loop takes the next datagram of any home, the homes polled in turn from a rotating
start so a busy home starves none. With one home it awaits that endpoint's receive alone: nothing
is allocated or copied per packet beyond what that receive does. The off-home drops of §4 run on
a layer of several homes alone; the per-home budget's compare with the first home and the home in
the held answers' key run on one home too, at the cost of a compare. A closed endpoint of any home ends the owner. Every
`TransactionEvent::Message` carries the `home` its datagram arrived on. `Cancelled` carries the
home of its INVITE's transaction, and the release of its held answers names it
(`release_cancel_on`; `release_cancel` names the first).

### 3. Where each send leaves from

A transaction holds its `home`: a server transaction's is the one its request arrived on, a
client transaction's the one its command named (`send_request_on`). Everything a transaction
sends leaves from its home: a server's provisionals, finals, Timer G copies, the layer's 100 and
its answers to a CANCEL; a client's request, Timer A and E copies, its CANCEL and the CANCEL's
ladder, the ACK of a non-2xx final, and an orphan's ACK and BYE. A CANCEL is answered from its
INVITE's home. A CANCEL the TU sends on a live client INVITE, and the TU's ACK of a 2xx an
Accepted client INVITE took, leave from that INVITE's home whatever their command names (§9.1,
§13.2.2.4). A send no transaction holds leaves from the home its command names, the first when
it names none: a raw send, a response to no transaction, and an ACK the layer cannot tie to its
INVITE. A refusal with no transaction (a parse refusal, a refused INVITE) leaves from the home its
request arrived on, and a parse refusal's Warning names that home's advertised address (§20.43).
A send or a re-offer naming a home the layer does not serve is refused first
(`HomeSendError::Unserved`), nothing sent and no transaction opened.

### 4. The home boundary

**A message arriving on one home never acts on, is never answered from, and never spends anything
of, a transaction or a held state of another home.** Each lookup a later message makes is bounded
by the home it arrived on, or stated with what a party of another home can do through it. A
response or a copy of a request arriving off its transaction's home is dropped and counted
(`responses_off_home`, `copies_off_home`); each home keeps its own per-Call-ID budget, and
`CallIdBudgetTrip` names the home it tripped on. Each lookup, bound or stated, with its reason:
the [appendix](appendix/0079-a-transaction-layer-serves-several-homes.md).

### 5. The key holds no home

Transactions stay keyed as RFC 3261 §17.1.3 and §17.2.3 key them. A client branch is minted
unique by this node (§8.1.1.7). A server key holds the sender's branch and sent-by, which that
sender keeps unique across every address it sends to. Two senders on two networks stating the
same sent-by and branch break that uniqueness: while the first's transaction lives, the second's
request is dropped as an off-home copy (§4).

### 6. Seeds and re-offers

A seed names its home and the authenticated peer it is with (`HomedSeed`; a bare `TxnSeed` is on
the first home, with none): the transaction opens there, sends from there and answers that peer
alone. An occupant takes a seed's final only on the seed's home and with its peer. A seed on a home
not served is skipped. A re-offered datagram is taken as arrived on the home its re-offer names,
from the peer it names (`reoffer_on`; `reoffer` names the first and none), and skips the off-home
drop of a response: its consumer already holds it.

## Consequences

- A layer of one home looks up no transaction's home on any path.
- A consumer that answers on a second home names it (`send_response_on`, `send_raw_on`,
  `release_cancel_on`); one that names none acts on the first.
- `responses_off_home` and `copies_off_home` are read from `TransactionMetrics` and exported in
  the metric catalogue as `b2bua_txn_responses_off_home_total` and
  `b2bua_txn_copies_off_home_total`.
- A consumer ending calls on a budget trip reads the trip's home to end only that home's calls.
- The B2BUA states the home each leg lives on and sends from it (ADR-0080); it places
  each seed by its leg.
