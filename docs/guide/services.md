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

A kind can name these methods: INVITE, ACK, BYE, CANCEL, PRACK, UPDATE, INFO, OPTIONS, MESSAGE,
NOTIFY and REFER, the methods that the call engine sends in a call. The names are
case-sensitive (RFC 3261 §7.1): `bye` names no message. A response kind can name every status
of a response to an INVITE. For the other methods it can name only finals, because the call
engine sends no provisional response to them. It cannot name a response to an ACK or to a
CANCEL: the transaction layer answers a CANCEL.

The call engine applies the wider scope first. It applies each `by_kind` statement last, in the
order of the list. The call engine never changes a header that it, the transaction or a
negotiation owns. `100 Trying` and the messages that the transaction layer builds take no
statement. A media leg takes none.

**The limit on kinds.** A list by kind holds 16 entries at most, in each set. When the call
engine takes the features of a decision into the call, it keeps the first 16 entries of each
list that can apply to a message, in their order. It removes these entries:

- an entry that names no message: a method not in the list above or spelled in a different
  case, a status class other than 1 to 6, a status code outside 100 to 699, a response to an
  ACK or to a CANCEL, a provisional response to a method other than INVITE;
- an entry that names no message sent on its face: the dialog-creating INVITE toward the
  caller, a response to it toward a leg the call engine dialled;
- a statement that states no header, or that names only `100`;
- an advertisement that states no list, or that names a message whose advertisement the call
  engine does not read (see below);
- each entry after the first 16.

The call engine reports each removal once, as text it did not use. It does not refuse the
decision: the call continues with the entries that it kept.

**Capabilities by message kind.** A route can declare the `Allow`, `Supported` and `Accept`
lists of each face (`features.advertise_capabilities`). A declaration by kind (`by_kind`)
replaces the lists of the face for the messages of that kind. A list that the kind does not
state stays the list of the face. The call engine reads a declaration only on the messages
whose advertisement it builds:

- the INVITE it dials and each re-INVITE it sends;
- each in-dialog request it relays, the BYE included, where RFC 3261 §20 lets the method carry
  the header; a declared list replaces the line of the peer there;
- each in-dialog request it sends on its own: a BYE, a NOTIFY, the keepalive OPTIONS, and a
  request that a service sends (`SendRequestToLeg`), for each list that the lines of the
  service do not state;
- each in-dialog request that a service relays through
  `b2bua_sdk::in_dialog_relay::relayed_request_lines`: one call removes the line of the peer
  and states the declared list;
- the 2xx to an INVITE that it relays or sends;
- the 2xx to an OPTIONS that it relays in a dialog. A declared list replaces the line of the
  responder, and also the set of the node when `relayed_options_advertisement` states it.

A face's declaration therefore also replaces the lines of the peer on a relayed UPDATE, BYE,
INFO, OPTIONS, MESSAGE, NOTIFY, PRACK and REFER. An ACK carries no declared list. A CANCEL
carries no declared list: it carries the lines of the CANCEL of the caller. A provisional
response keeps the lists of the peer. The 2xx that the call engine sends on its own to a
re-INVITE that it holds reads no declaration.

A media leg answers the service that dialled it. No request toward a media leg takes a declared
list, its INVITE included: that INVITE carries the `Allow` and `Supported` of the caller and no
`Accept`.

**The session timer and a declared `Supported`.** The call engine relays the session timer of
the caller (RFC 4028). A leg takes part in that timer when the INVITE of the caller offered it
(the caller's leg), or when the INVITE that the call engine dialled the leg with offered it.
Toward such a leg, a declared `Supported` on an in-dialog request always includes `timer`, as
the call engine exercises that extension on the dialog. A declared list without `timer`
therefore never removes the session timer from a refresh UPDATE or re-INVITE of a running
dialog. A face's `Supported` without `timer` on the dialled INVITE still keeps the timer off
that leg.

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
| `transfer` | Blind transfer on REFER. It asks your decision engine, calls the target, and realigns the media of the two parties. It refuses a REFER with Replaces (501). |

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

Each dependency has a default that you can replace before `spawn`: the call store, the CDR
writer and its format, the limiter client, the replication. `ConfigCheck` takes the relations
between your own settings. The worker then refuses to start on a bad set, with the same message
format as the platform checks.

To anchor the media of each call on a media relay, turn on the kit's `media` feature. Then call
`spawn_anchored` with your relay (`b2bua::anchor::MediaRelay`) in place of `spawn`. With
`None`, the worker anchors no call, as `spawn` does.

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
| Privacy (RFC 3323), Reason (RFC 3326), P-Charging-Vector (RFC 7315) | Yes |
| Session timers (RFC 4028) | Relayed end to end. The worker runs no session timer of its own. |
| Redirection | The worker can send a 3xx. It does not follow a 3xx from a callee. |
| Transport | UDP |

Not supported: TCP and TLS, digest authentication, REGISTER, attended transfer (Replaces), DNS
SRV for a destination, and media. The worker handles signalling only. RTP flows between the
endpoints or through your media servers.

## How to test a service

The test crates of the repository are available to your service.

- `b2bua-harness` runs a real call engine with simulated parties and a clock that the test
  controls. A call of 5 minutes runs in milliseconds.
- Each test ends with two checks that you get with no code. The first is an audit of all
  messages against the RFC rules. The second is a check that the engine released the call.
- `failover-harness` runs a proxy and several workers in one process. The `failover_sweep!`
  macro cuts your call flow at each step with each incident. Your service gets the HA proof of
  [ha.md](ha.md#how-the-guarantee-is-proven) with a list of call flows and no HA code.
