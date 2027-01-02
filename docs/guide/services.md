# Call logic: how to extend it

The platform is a container for SIP call logic, in the manner of a telecom application server.
The call engine is a complete B2BUA. It handles SIP transactions, dialogs, timers, replication
and overload. You supply the routing decision and, if you need them, services that change the
call flow. This page shows the two extension points and the worker binary that joins them.

Three differences from a JAIN SLEE container are important:

- the service interface is the Rust SDK of this project, not a standard;
- a service compiles into the worker binary. You cannot deploy a service into a worker that
  runs;
- the platform speaks SIP, and HTTP to your backends. It has no adaptors for other protocols.

## The parts

```mermaid
flowchart TB
    subgraph yours ["Your worker binary"]
        DE[Your decision engine]
        SV[Your services]
    end
    subgraph platform ["The platform"]
        KIT[Runner kit<br/>settings, sockets, probes, drain]
        CORE[Call engine<br/>rules, dialogs, timers]
        HA[Replication and takeover]
        TXN[SIP transactions and transport]
    end
    DE --> KIT
    SV --> KIT
    KIT --> CORE
    CORE --> HA
    CORE --> TXN
```

| You write | Against | To do what |
|---|---|---|
| A decision engine | The `b2bua-decision` crate | Route, reject or redirect each new call, and decide the next step when a route fails. |
| Services (optional) | The `b2bua-sdk` crate alone (`b2bua_sdk::rules`) | Add steps to the call flow: play an announcement, change early media, control a transfer. |
| A worker binary | The `b2bua-runner-kit` crate | Join your engine and services to the platform, in a few lines. |

With no service, the call engine is a full B2BUA: it relays a call between two legs, with
PRACK, UPDATE, re-INVITE, CANCEL, keepalive, teardown and a CDR. This default behaviour is the
part of the platform that is built and tested to production standards.

The repository has a reference worker, `b2bua-runner`. It routes each call to one fixed
destination and reads optional routing orders from an `X-Api-Call` header. Use it to evaluate
the platform and to run load tests. Its routing is a test component, so it is not a production
binary. A production worker is your own binary, with your decision engine.

## The decision engine

The engine is one trait, `CallDecisionEngine`, with four methods. The call engine calls a method
and applies the answer.

| Method | The call engine calls it when | Your answer |
|---|---|---|
| `new_call` | A new INVITE arrives | Route, redirect or reject |
| `call_failure` | A route fails: a final response, no answer, a limiter refusal | Route to the next target, redirect, reject, or relay the failure to the caller |
| `call_refer` | A callee asks for a transfer with REFER | Allow, with the target, or reject |
| `call_release` | An event you subscribed to occurs, such as the maximum duration | Release the call, or route it again |

The request gives you the full INVITE: the Request-URI, From, To, each header in wire order, and
the body.

A route answer can set these items:

- the destination: host, port and transport;
- a new Request-URI, From URI and To URI;
- headers to add or remove;
- the body: keep it, drop it, replace it, or attach parts to it;
- the no-answer time and the maximum duration of the call;
- limiter entries, each with a key and a limit, that the call must hold;
- features for the call, such as the handling of the first 18x or of REFER;
- data for a service;
- a context of your own, which you get back on the next request for the same call.

The context is how you build a plan of several routes. Put the list of the next targets in
it. On `call_failure`, take the first one and return the others. The context travels in the
call record, so a plan continues after a failover.

**Who owns each header.** Your engine owns the Request-URI, the From and To URIs and the headers
it adds. The call engine owns the tags, Via, CSeq, Call-ID and Max-Forwards. An answer cannot
change them (ADR-0017).

**The home of a leg.** A worker can have more than one local SIP address. Each address is a
home, and each home faces one network (ADR-0080). Each leg of a call lives on one home. All the
messages of a leg go out from that home, and its Via and Contact show the address of that home.
The leg of the caller lives on the home that her INVITE came in on: `new_call` gets that home.
A route can name the home of the leg that it dials, in `destination.home`. An answer to
`call_refer` can do the same for the target. The section below tells what the call engine does
with a route that names no home. A home name that the worker does not have stops the dial, and
no INVITE goes out:

- on `new_call` and on `call_failure`, the caller gets 503;
- on `call_refer`, the referrer gets a NOTIFY with 503, and the call continues.

**The transport of a leg.** Each home uses one transport: UDP, TCP or TLS (ADR-0085). A route can
state the transport of the leg that it dials, `udp`, `tcp` or `tls`, in `destination.transport`. The
call engine then dials from the home that has this transport on the IP address of the caller's
home. If there is no such home, no INVITE goes out, as for an unknown home name. A route that
states no home and no transport uses UDP. If the worker has no UDP on that address, the call
engine dials from the home of the caller. For a transfer, the leg that sent the REFER takes the
place of the caller. The size of a message never changes its transport.

To dial a peer that TLS authenticates, put its name in `destination.peer` (ADR-0087). The leg uses a
connection that this peer already has open, for example a box behind a NAT. If there is none, the
worker opens one, if the configuration gives an address for the peer. If not, the attempt fails at
once. A route that names a peer and states no transport uses TLS. Behind a front proxy, a route
over TLS must name the peer.

When no connection opens to a callee, the leg fails after the time to connect (1.5 s
by default), or at once if the callee refuses the connection. `call_failure` gets
`timeout_kind: "unreachable"`. If you let the failure stand, the caller gets 503. When a
connection closes, the calls on it continue: the next message opens a new connection.

The call engine never writes the address of one home on a message of the other network. It
sends the text that a party wrote as the party wrote it: the headers that it relays, the
Request-URI that a route keeps, and a Refer-To URI that becomes the Request-URI of the target
when your answer gives none. This text can show the address of a home. To keep an address from
the other network, change the text: give a new Request-URI, From or To in your answer, or
change the header before it goes out, with the rewrite seam of the SDK (`b2bua_sdk::rewrite`).

**The headers of a failed callee.** A reject that answers `call_failure` carries the headers of
the final that the failed callee sent, below the headers that your answer states. To send only
what your answer states, set `failed_peer_headers` to `FailedPeerHeaders::Withheld`. Then no line
of the failed callee gets to the caller on that final. A relay always carries the final of the
failed callee (ADR-0017). A final that the stack sends with a status of its own (the setup
deadline, the message cap, a missing generation) carries no line of a failed callee. A refusal
that your engine answers `Refused` at `call_failure`, and a final of the announcement service,
carry the lines of the failed callee.

**Headers on the messages of the call.** A route can state headers for the messages that the
call engine sends during the call (`features.stated_headers`). Each statement sets, adds or
removes the lines of one header name. A statement has a scope:

| Scope | The messages it reaches |
|---|---|
| `every_message` | Every message on every leg, in both directions |
| `launched_invite` | The initial INVITE of each leg that the call engine dials |
| `originator_finals` | Every final response to the caller's initial INVITE |
| `by_kind` | The messages of one message kind, on one face or on both |

Two more fields hold other sets. `legs` gives a leg, by its id, a set of its own: every message
of that leg takes that set in place of the set of the call, its `by_kind` included.
`reverts_to` holds the set that a tentative set replaced: when the termination of the call
starts, the call takes that set back and keeps the sets of the legs.

A message kind is a request of a method, or the responses to a request of a method by status
class, by one status code, or every final. The dialog-creating INVITE and a re-INVITE are two
different kinds. The face is `originator` (toward the caller) or `originated` (toward a leg the
call engine dialled). Example: one value of a header on the 183 to the caller, another value on
the 200.

A request kind can name these methods: INVITE, ACK, BYE, CANCEL, PRACK, UPDATE, INFO, OPTIONS,
MESSAGE, NOTIFY and REFER, the methods that the call engine sends in a call. The names are
case-sensitive (RFC 3261 §7.1): a request kind `bye` names no message. A response kind can name
the responses to every method that the call engine receives in a call, also the responses that
the call engine sends on its own: the 489 to a SUBSCRIBE, the 405 to a method that it does
not relay and the 501 to a method that it does not recognise. A response kind can name every status of a response to an INVITE. For the other
methods it can name only finals, because the call engine sends no provisional response to them.
It cannot name a response to an ACK or to a CANCEL: the transaction layer answers a CANCEL.

The call engine applies the wider scope first. It applies each `by_kind` statement last, in the
order of the list. The call engine never changes a header that it, the transaction or a
negotiation owns. `100 Trying` and the messages that the transaction layer builds take no
statement. There is one exception: after the loss of a worker, the BYE that ends the dialog of
a cancelled leg's late answer, when no rewrite point is set. A media leg takes none.

**The limit on kinds.** A list by kind holds 16 entries at most, in each set. When the call
engine takes the features of a decision into the call, it keeps the first 16 entries of each
list that can apply to a message, in their order. It removes these entries:

- an entry that names no message: a request of a method not in the list above or spelled in a
  different case, a response to a method name that is not a token, a status class other than 1
  to 6, a status code outside 100 to 699, a response to an ACK or to a CANCEL, a provisional
  response to a method other than INVITE;
- an entry that names no message sent on its face: the dialog-creating INVITE toward the
  caller, a response to it toward a leg the call engine dialled;
- a statement that names only `100`;
- a statement that states no header that the call engine can change on a message it already
  built: no header at all, or only `Allow`, `Supported`, `Accept` and the headers that the call
  engine, the transaction or a negotiation owns;
- an advertisement that states no list, or that names a message whose advertisement the call
  engine does not read (see below);
- each entry after the first 16.

It also removes from every scope each statement of a header that it cannot change on a message
it already built: `Allow`, `Supported`, `Accept` and the headers that the call engine, the
transaction or a negotiation owns. The other statements of the scope stay. One report gives the
names of these headers. A reject or a redirect that answers a failed route is different: the
call engine writes an `Allow`, `Supported` or `Accept` that the decision adds. It writes it on
the final of that decision only, and only where the final carries no line of that name.

Each time the call engine takes the features of a decision into the call, it sends one report
for each reason of removal, with the number of entries that it removed for that reason. The
statements of all the sets give one report for each reason, and the advertisements give
another. The call engine does not refuse the decision: the call continues with the entries that
it kept.

**Capabilities by message kind.** A route can declare the `Allow`, `Supported` and `Accept`
lists of each face (`features.advertise_capabilities`). A declaration by kind (`by_kind`)
replaces the lists of the face for the messages of that kind. A list that the kind does not
state stays the list of the face. The call engine reads a declaration by kind, and a declared
`Accept`, only on these messages:

- the INVITE it dials, and each re-INVITE it sends or relays;
- the 2xx to an INVITE that it relays or sends. The 2xx to the dialog-creating INVITE and the
  2xx to a re-INVITE are two different kinds.

The INVITE of a media leg takes the declaration by kind for the dialog-creating INVITE, but
never a declared `Accept`: it carries no `Accept`.

An advertisement kind that names another message (a request of another method, a response to
it, a provisional response) is removed (see the limit on kinds). Every other message carries
the `Accept` of the peer, as when no `Accept` is declared.

A declared `Supported` without `timer`, of a face or of a kind, removes the session timer
(RFC 4028) from the requests that it is read on: the INVITE that the call engine dials, a
re-INVITE that it relays, and, for the declaration of a face, an UPDATE that it relays. These
requests carry no `Session-Expires` and no `Min-SE`, and their `Require` does not name
`timer`. When the caller requires `timer` on her initial INVITE, the call engine sends her 420
and does not dial the destination.

**Time.** The engine has 5 s for a call setup, all requests together. After that the caller
gets 503. See [overload.md](overload.md#the-first-invite-always-gets-a-final-response).

## A service

A service is a state machine that lives in the call. It has states, and rules that apply in
given states. A rule matches an event, returns actions, and can move the machine to a different
state.

This is a complete service with one rule. It compiles against `b2bua-sdk` alone.

```rust
use b2bua_sdk::rules::{
    Effect, Match, Method, RuleCall, RuleContext, RuleHandleResult,
};
use b2bua_sdk::{define_service, sm_rule};

fn advance(_ctx: &RuleContext) -> Option<RuleHandleResult> {
    None
}

define_service! {
    id: "stub",
    machine: STUB_MACHINE,
    states: StubState { S0, S1 },
    init: |_call: &RuleCall| None,
    rules: [
        sm_rule! {
            id: "stub-advance",
            machine: STUB_MACHINE,
            active: [ StubState::S0 ],
            transitions: [ StubState::S0 => StubState::S1 ],
            effects: [ Effect::Originate { method: Method::Info, label: "INFO → leg" } ],
            matcher: Match::request().method("INFO"),
            handle: advance,
        },
    ],
}
```

| Field | Meaning |
|---|---|
| `init` | Runs when the call starts. It returns the first state and the data of the service, or `None` if the service does not apply to this call. |
| `active` | The states in which the rule can match. |
| `matcher` | The event the rule takes: a request, a response, a timer, an answer from a backend. |
| `handle` | The function that returns the actions. `None` passes the event to the next rule. |
| `transitions` | The state changes the rule can make. |
| `effects` | The kinds of messages and commands the rule can send. |

A rule of a service is tried before the default rules of the engine. Thus a service changes
the default behaviour only for the events it takes. Only the rules that protect the call after
a failover run before a service.

[service-model.md](service-model.md) is the reference for a service author. It covers the
events, the state machine, the actions, and timers with their snooze. It also covers a request
held for a later turn, a request to a backend, the data of a service, and the state diagrams
that the declared effects produce.

### Services in the repository

Two services are built in. They are part of the call engine, under the same checks, and their
call flows are in the failover tests. A route answer turns each one on for a call.

| Built-in service | What it does |
|---|---|
| `relayFirst18x` | Shows the caller one early dialog when the call forks. It sends the first 18x as a 180 with no body. A policy that you select says which later 18x it relays, and a strategy says what it does with their SDP. |
| `transfer` | Blind transfer on REFER. It asks your decision engine, calls the target, and realigns the media of the two parties. It refuses a REFER with Replaces (501). When `call_release` routes the call again, the new destination replaces the transfer: the referrer gets a NOTIFY with 487, and a later REFER gets 491. |

One service is a sample.

| Sample service | What it does |
|---|---|
| `announcement` | Plays a clip from a media server as early media, then calls the real destination. It controls the media server with MSCML over INFO. |

`announcement` shows how to write a service outside the engine. It is in its own crate, and it
depends on the SDK alone. Read
`crates/announcement/src/lib.rs` as the model for a service of your own.

It is a sample for two reasons. Its crate has no tier, so the purity check and the panic-site
count of [engineering-rules.md](engineering-rules.md) do not cover it. And the reference worker
does not run it. The other checks apply: its crate cannot see HA, it has no `unsafe`, and its
call flow is in the failover tests.

## The worker binary

The runner kit holds all the code between the environment variables and a worker that runs. That
is the settings, the sockets, the probes, the CDR sink, the replication and the drain. Your
binary selects the decision engine and the services.

```rust
async fn run(
    my_engine: std::sync::Arc<dyn b2bua::decision::CallDecisionEngine>,
) -> Result<std::process::ExitCode, String> {
    let base = b2bua_runner_kit::RunnerEnv::from_env()?.bind("my-runner").await?;
    let cdr_sink = base.cdr_sink_from_env()?;
    let mut deps = base.deps(my_engine, cdr_sink).await;
    deps.replication = base.replication_setup_from_env().await?;
    let services = Vec::new(); // your ServiceDefs
    let core = base.spawn(deps, services, b2bua_runner_kit::ConfigCheck::new())?;
    let _probe = base.spawn_probe_server(&core, None, None).await;
    base.spawn_gauge_sampler(&core);
    Ok(base.run_until_shutdown(&core).await)
}
```

Two lines of this example are easy to forget. Without `cdr_sink_from_env`, the worker discards
its CDRs. Without `replication_setup_from_env`, the worker replicates nothing, and the
`B2BUA_REPL` settings have no effect.

`spawn_probe_server` logs a warning when it cannot listen at `B2BUA_METRICS` or `B2BUA_ADMIN`, and
the worker takes calls. To refuse the start instead, call `RunnerEnv::probe_listeners` before
`bind`, and give the listeners to `spawn_probe_server_on`.

Each dependency has a default that you can replace before `spawn`: the call store, the CDR
writer and its format, the limiter client, the replication. `ConfigCheck` takes the relations
between your own settings. The worker then refuses to start on a bad set, with the same message
format as the platform checks.

To give the worker homes, set `first_home` and `further_homes` on the `RunnerEnv` before
`bind`. No environment variable sets them. `first_home` is the name of the home that
`B2BUA_LISTEN` binds and `B2BUA_ADVERTISE` shows. When you set it, the worker has that home, and
a route can name it, even with no further home. Each further home has a name, one address and
a transport, UDP, TCP or TLS (`FurtherHome::new`): the worker binds that address, and the legs on
that home show it. The first home uses UDP. A home on UDP and a home on TCP can have the same
address and port. A home can show another host in its Contact (`contact_host`), for example the
name of its certificate. Each home gets the same socket buffers and an ingress brake of its own,
so a refusal goes out from the home that the INVITE came in on. Each has the same queue bound; a
home on TCP or TLS can have its own (`queue_max`) and its own bounds
(`limits`): of a connection, of how many peers may open, in all, from one address and from one
peer, and of how many the worker opens. On TCP nobody proves a name, so the boxes behind one NAT
count as one address: raise `limits.door.max_per_address` for them. All the homes use one refusal memo.

For a home on TLS, call `bind_with` in place of `bind`, with `Connections::default().secured(name,
tls)`. `tls` is a `sip_tls::Tls`: keep it, and call `replace` on it to change certificates or
peers while the worker runs. The worker never serves a TLS home without it. `counted_in` gives the
number of peers that the metrics show apart, and their groups. A `NamedPeers` entry that gives one
name to many boxes (`peer`) makes them one peer: raise `limits.door.max_per_peer` and
`limits.max_queued` for them. To keep places for the peers that
connect from an address you did not state, set `known_addresses` to a `RecentPeers`, or to a memory of your own. Group the peers of an authority
that can name many: each name it proves takes one of these places for the life of the worker.

`limited_by` holds each peer to a number of messages, over TCP and TLS. A peer over TLS is its
name. A peer over TCP is its IP address (IPv6: its /64), so boxes behind one NAT share the rates.
`PeerRates` gives every peer the same rates, of new calls and of messages; write a `MessageLimit`
of your own to give each customer its own. The default `PeerRates` allows 100 new calls and 1,000
messages a second, and twice as many at once. Past the limit, a new call gets a 503 and a request in a dialog gets a 500 with
a `Retry-After`. A limit can also close the connection. A peer that sends too much is read at the
rate of `limits.refused`, so to refuse it costs little.

`zoned_by` gives the trust zone of each IP address over TCP, on a worker that holds the connections
itself. What one zone sends acts on no call of another zone. A call that the worker makes is in the zone of
the first answer to its INVITE. Give the same function to all the workers.

Set a limit when you do not trust each peer to send a sensible rate. A worker that holds the
connections itself has none by default: one peer can then use all the new calls that the worker
accepts in a second, and on a worker of 2 threads it can use enough CPU for the worker to refuse the
calls of all. Two things stay with a limit. A peer can mark
its calls as emergency calls: only a limit that closes the connection holds those. And boxes that
share one name share its rates, its places and its connections: one that sends too much has the
calls of the others refused, and a limit that closes can close theirs.

Then `spawn` and `spawn_anchored` start the worker on one socket for each home. A worker of several homes binds
the address that each home shows: it cannot bind a private address and show a public one. The
worker checks all the homes before it binds a socket, and refuses to start, with a line that
gives the cause, when:

- a further home is set and the worker is behind the front proxy, or an outside home is set and it
  is not;
- two homes have one name, or one address on one transport, a name is empty, or a home has port 0;
- a bound in `limits` is 0;
- the homes on TCP and TLS may hold more connections than the process may open files;
- nothing secures a home on TLS, or a `secured` name is not a home on TLS;
- a further home has a wildcard address or a group address;
- there is a further home, and the first home has no name, `B2BUA_LISTEN` is not
  `B2BUA_ADVERTISE` (a wildcard too, the default `0.0.0.0:5060` included: set it to the address
  of the first home), or `B2BUA_CAPTURE` is set;
- there is a further home and replication is on (at `spawn`).

The queue bound and the brake are per socket: a worker of several homes shows the bound of one
socket in `b2bua_udp_queue_max`, the depth of its deepest queue, the longest queue wait, and the
sum of each counter over its homes. They add no label. The brake of each socket sheds new calls
on the depth of its own queue. A backlog whose wait trips the event-queue gate sheds new calls on
every home. The shared refusal memo answers only the copies of an INVITE that was already
refused.

Behind a front proxy that holds TCP and TLS connections, set `first_home` and `outside_homes`, not
`further_homes`: one `OutsideHome` for each TCP or TLS address of the proxy, with a name, that
address and its transport. If the proxy advertises a host name there, set it as `contact_host`.
Then call `bind_with` with `Connections::default().linked(Links::from(may_be_proxy))`. The worker
listens on TCP at `B2BUA_ADVERTISE` for the links of the proxies. `may_be_proxy` tells which
addresses are proxies: the worker believes what a link says about a peer, so accept the node
addresses of the proxies and no others, and write the same rule in your network policy. Certificates
and message limits are set on the proxy, not here. The worker refuses to start when it has
outside homes and no links, links and no outside homes, or two outside homes at one address. See
[proxy-integration.md](proxy-integration.md#peers-on-tcp-and-tls).

To anchor the media of each call on a media relay, turn on the kit's `media` feature. Then call
`spawn_anchored` with your relay (`b2bua::anchor::MediaRelay`) in place of `spawn`. With
`None`, the worker anchors no call, as `spawn` does. When the relay answers that it no longer
holds the session of a call, the worker ends that call: a BYE to each answered party, a CANCEL
to a ringing callee and a 503 to a caller not answered yet. The CDR event reason is
`relay-session-gone`. `relay_counts` counts each such session (`sessions_gone`).

When the callee forks, the worker tells the relay one early dialog for the callee side: among
the live dialogs that sent a description, a dialog that claims early media with
`P-Early-Media: sendrecv` or `sendonly` (RFC 5009) first, else the dialog that changed its
description last. A dialog that claims stays until a later dialog claims too. A repeated
description, `recvonly`, `inactive` and a withdrawn claim do not move the relay. The worker
reads the header on the callee's provisionals, with or without SDP, on its 2xx to a PRACK or an
UPDATE, and on its early UPDATE when it relays that UPDATE to the caller. The caller hears that
dialog only, and her media goes to it only. When that dialog ends and no other live dialog sent
a description, the worker closes the callee side: the relay sends no media either way, and
never to a dialog that ended. When the attempt itself fails (every leg that the call dialled
ended, and the failure consult is pending), the worker tells the relay nothing, on either
side. During the consult, the callee side still holds the address of the failed dialog, for no
longer than the decision's deadline: the caller's media can go there until then. When the call
then ends, the worker releases the session. When the call goes on to another attempt, the
worker states both sides at the new dial: it closes the callee side, and gives the caller side
her own direction. The first dialog of that attempt that sends a description opens the callee
side again. The worker sends the caller no 199 (RFC 6228) for the early
dialogs of the failed attempt: this is a limit. At the 2xx the relay gets the winner's
address, also when the 2xx has no SDP. When the worker has no address of the winner and the 2xx has no SDP, the worker
closes the callee side, and `b2bua_early_answers_closed_total` counts it. When an answer puts a
party at an address family that its relay side does not have, the worker closes that side too.
`b2bua_anchor_sides_closed_total` counts each side that the relay is told closed. The call goes
on, and the next offer of the party opens the side again. The worker closes a side only in
these cases. The media rules charge the relay for the media it drops on a side closed at the
answer. Before the answer, the
`P-Early-Media` direction of the attached dialog also limits which way media crosses. The
worker uses the header as it receives it. The worker keeps 8 early dialogs for each dialled
leg. For a ninth, the worker first drops the dialog that sent no description and that it kept
first. When there is no such dialog, a ninth that sends a description drops the oldest one that
the relay is not told, and a ninth that sends no description is not kept.
`b2bua_early_dialogs_untracked_total` counts each dialog dropped or not kept. A dropped dialog
that comes back is a new dialog, with no `P-Early-Media`. The media rules keep no such limit:
for that dialog they keep the `P-Early-Media` that it sent before, so the two can differ on
its direction. This is a limit. The worker tells the relay a side
again only when its RTP address, its RTCP address or its direction changes, and tells it
nothing for a call that is ending. The relay sends RTCP to the `a=rtcp` port of a party. An
offer at an address family that the relay side toward its sender does not have gets a 488: the
caller's INVITE ends, and a re-INVITE or an UPDATE leaves the dialog as it was. An offer in a
PRACK gets no 488 (RFC 3262 §3 requires a 2xx to it), and the worker does not check its
family.

The relay can also tell you that it let a session go. To pass these notices to the worker, make
an inbox with `b2bua::anchor::notice_channel` and give it with the relay
(`MediaRelay::with_notices`). Give the sender (`NoticeSender`) to the code that listens to the
relay. That code calls `NoticeSender::gone` with the session name of each notice. It sends only
a notice that it confirmed came from your relay. The worker then ends that call in the same
way. A full inbox drops the notice and `relay_counts` counts it (`notices_dropped`).

A relay with no timeout can keep a session whose release it never took. If your relay can tell
you that a session is silent, call `NoticeSender::silent` with the session name, and again while
the session stays silent. The worker releases the session only if no call owns it. After a
restart it releases none until its peers gave its calls back. A silent call continues.
With `media_anchor::NoticeForwarder`, `route_hearing_silences` passes these notices.

To keep what each relay session carried, give a sink with the relay
(`MediaRelay::with_records`). The kit has one: `media_record_sink_from_env` opens the file that
`B2BUA_MEDIA_RECORD_FILE` names, and appends one JSON line for each release. The line gives the
session name (the call's incarnation, as in the CDR), the relay pair, the time, how the release
ended, when the caller was answered, and for each side the packets and bytes received and sent, how
its media was secured, its last direction, and what the relay knows of its RTP: loss, jitter, sources
(ADR-0096). It leaves out what the relay does not know. The worker writes the records
through a bounded buffer and does not wait for them. A full buffer, or a sink that refuses a
record, drops the record, and `relay_counts` counts it (`records_dropped_full`,
`records_dropped_refused`).

## What the engine does for a service

A service author writes logic for one worker. The engine supplies the rest (ADR-0055).

| You do not write | Because |
|---|---|
| Replication of the state of your service | The state is in the call record, and the engine replicates the record. |
| Code for a takeover or a restart | No event and no setting carries an HA value. A service cannot see a failover. |
| A check for an old timer | A timer names its scope. The engine drops a timer whose scope ended. |
| Retransmissions, CSeq, tags, Via | The transaction and dialog layers own them. |
| A release of resources at the end of a call | The engine releases each leg, timer and limiter hold when the call ends. |

A script checks the separation. The service crates cannot depend on the
replication crates, and they cannot use the words of the replication code.

### The four rules a service must follow

1. **Keep each fact about a call in the call record.** No table in memory outside it.
2. **Send a request to a backend for its answer only.** A backend can get the request two
   times after a failover. It can get none if the call ends first.
3. **Accept that the call can end at any time.**
4. **Keep durations, not clock times.** A copy of the call can run on a host with a different
   clock.

Two more limits apply. A service can hold a request that is not an INVITE and answer it in a
later turn, with a deadline. It cannot hold an INVITE. And a loop in a service must have a
bound, see [engineering-rules.md](engineering-rules.md).

## SIP coverage of the call engine

| Area | Support |
|---|---|
| Methods | INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, INFO, REFER, NOTIFY, PRACK, MESSAGE |
| Reliable provisional responses (RFC 3262) | Yes |
| UPDATE (RFC 3311) | Yes |
| Early media, P-Early-Media (RFC 5009) | Yes, with strategies for forked calls |
| Blind transfer (RFC 3515) | Yes, with the NOTIFY subscription |
| Forked calls: several early dialogs on one leg | Yes |
| Crossed requests | Yes: 491 on a re-INVITE that crosses a re-INVITE |
| Multipart bodies (RFC 5621) | Yes: keep, replace, attach parts |
| One session per dialog (RFC 3264 §8) | Yes. See [The origin of a session description](#the-origin-of-a-session-description). |
| Privacy (RFC 3323), Reason (RFC 3326), P-Charging-Vector (RFC 7315) | Yes |
| Session timers (RFC 4028) | Relayed end to end, except where a declared `Supported` does not name `timer`. An interval below the 90 s floor draws 422 when the request supports `timer`, and is raised to the floor when it does not. Where the route states `features.session_timers`, the worker runs the timer of each stated side itself, hop by hop, and relays nothing of it (ADR-0094). |
| Redirection | The worker can send a 3xx. It does not follow a 3xx from a callee. |
| Transport | UDP, TCP and TLS: one for each home |

Not supported: digest authentication, REGISTER, attended transfer (Replaces), DNS
SRV for a destination, and media. The worker handles signalling only. RTP flows between the
endpoints or through your media servers.

### The origin of a session description

Each dialog of a leg keeps one session: the `o=` identity (username, session ID, network type,
address type and address, RFC 4566 §5.2) does not change in the dialog. By default, a
description has the origin of its author. When a description comes from another author, or from
the same author with a changed identity, the worker gives it the identity of the session of the
dialog and the next version. A description from the author of the session, with the same
identity, goes through without change.

Set `B2buaConfig::leg_origin` to `LegOrigin::Owned` to make the worker state its own origin on
each leg. Then each description that the worker sends has the origin of the worker:

- The username is `OwnedOrigin::username` (`-` by default).
- The session ID comes from the Call-ID of the leg and the tag of the worker on the leg.
- The address is the address of the relay on the side of the leg when the relay anchors the
  call. Else, it is the host of the Contact of the worker on the leg.
  `OriginAddress::Signalling` always uses the Contact host.
- The first version is 1. The version increases by one when the description changes. It does
  not change when the worker sends the same description again.

This applies to each session description that the worker sends on a dialog:

- A description that the worker relays. When the `o=` line of the author is not valid (for
  example, a version that is too large), the worker replaces the line.
- A description that the worker makes: the answer in its own PRACK, and the ACK to a 2xx of a
  fork that it releases.
- A body that is not part of an offer/answer exchange (the capabilities in a 488 or in the
  answer to an OPTIONS). It has the current origin of the dialog, and the version does not
  change.

A description that the worker sends has one `o=` line. When the description of the author has a
second `o=` line before its first `m=` line, the worker removes the second line.

The worker sets the identity of a dialog with its first description. A later change of the relay
or of the Contact does not change it. A retry of the caller after a challenge dials the same
Call-ID again on the callee leg, with a new tag of the worker. Thus the retry has a session of
its own, at version 1, for all CSeq values of the retry. The call record holds the origin of each
dialog, so a takeover continues the version. What the far party describes goes back to the
author as without this setting.

Limit: the early dialogs of the forks of one callee leg have the session of the INVITE of the
leg. The ACK of a fork that the worker releases continues the version of its early dialog when
the worker sent a description there. Else, it continues the version of the answered dialog.

Limit: the worker does not find the `o=` line of a body when the first line of the body is not
`v=0` (also when a byte-order mark comes before it), when its lines end in CR alone, or when its
only `o=` line comes after its first `m=` line. The `o=` lines of such a body do not change.

## How to test a service

The test crates of the repository are available to your service.

- `b2bua-harness` runs a real call engine with simulated parties and a clock that the test
  controls. A call of 5 minutes runs in milliseconds.
- Each test ends with two checks that you get with no code. The first is an audit of all
  messages against the RFC rules. The second is a check that the engine released the call.
- `failover-harness` runs a proxy and several workers in one process. The `failover_sweep!`
  macro cuts your call flow at each step with each incident. Your service gets the HA proof of
  [ha.md](ha.md#how-the-guarantee-is-proven) with a list of call flows and no HA code.
