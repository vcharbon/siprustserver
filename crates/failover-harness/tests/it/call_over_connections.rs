//! **A call over TCP or TLS through the front proxy.** The proxy holds the parties'
//! connections and hands their messages to the worker of the call over its link; what
//! each party reads names the proxy's outside address over its own transport, and
//! nothing of the link.
//!
//! ```text
//!   alice ══TLS══ proxy ══link══ b1 ══link══ proxy ══TLS══ bob
//!   alice ══TCP══ proxy ══link══ b1 ───UDP── proxy ───UDP── bob
//! ```
//!
//! Beyond the failover sweep: a worker is lost in one quiet call alone.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallDecisionEngine, CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use failover_harness::assert_call_fully_over;
use failover_harness::cluster::{Cluster, ClusterRecipe, OTHER_OUTSIDE, OUTSIDE, PROXY, WORKERS};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::Placement;
use scenario_harness::Agent;
use sip_message::generators::{InDialogMethod, OutOfDialogMethod};
use sip_message::header::HeaderName;
use sip_message::outside::X_SIPRUST_OUTSIDE;
use sip_message::Transport;
use sip_net::StreamLimits;
use sip_proxy::registry::WorkerHealth;

use crate::call_terminate_on_backup::{ANSWER, OFFER};

pub(crate) fn at(addr: &str) -> SocketAddr {
    addr.parse().expect("an address")
}

/// The route of every call: to `callee` over `transport`. Over TLS it names the peer: a
/// worker behind the proxy knows nobody by an address.
fn to_route(callee: &str, transport: &str) -> NewCallResponse {
    let callee = at(callee);
    let mut route = route_to(&callee.ip().to_string(), callee.port());
    route.destination.transport = Some(transport.into());
    route.destination.peer = (transport == "tls").then(|| "box20".into());
    route.callback_context = Some("told of a failure".into());
    NewCallResponse::Route(route)
}

pub(crate) fn to(callee: &str, transport: &str) -> ClusterRecipe {
    let route = to_route(callee, transport);
    ClusterRecipe::deciding(move |_| -> Arc<dyn CallDecisionEngine> {
        let route = route.clone();
        Arc::new(ScriptedDecisionEngine::builder().fallback(move |_| route.clone()).build())
    })
}

/// Every call goes by `route`, and the kind of each failure is noted and let stand.
fn told_of_failures(
    route: NewCallResponse,
    failures: Arc<Mutex<Vec<Option<String>>>>,
) -> ClusterRecipe {
    ClusterRecipe::deciding(move |_| -> Arc<dyn CallDecisionEngine> {
        let (route, failures) = (route.clone(), failures.clone());
        let engine = ScriptedDecisionEngine::builder().fallback(move |_| route.clone());
        let engine = engine.on_failure(move |failed| {
            failures.lock().unwrap().push(failed.failure.timeout_kind.clone());
            CallTreatment::Relay { label: None }
        });
        Arc::new(engine.build())
    })
}

/// Alice and bob over TLS, each at an address of its own, which names it.
pub(crate) const TLS_ALICE: &str = "203.0.113.10:5061";
pub(crate) const TLS_BOB: &str = "203.0.113.20:5061";

/// Each transport the proxy holds connections over, its two parties, and its name in a URI.
pub(crate) const OVER: [(Transport, [&str; 2], &str); 2] =
    [(Transport::Tcp, [ALICE, BOB], "tcp"), (Transport::Tls, [TLS_ALICE, TLS_BOB], "tls")];

#[tokio::test(start_paused = true)]
async fn a_call_of_two_parties_over_connections_lives_and_ends() {
    for front in [OUTSIDE, OTHER_OUTSIDE] {
        for (transport, parties, named) in OVER {
            let name = format!("call-over-{named}-both-sides-{}", at(front).port());
            let recipe = to(parties[1], named);
            let cluster = Cluster::start_over(transport, &name, &recipe, &parties).await;
            lives_and_ends(cluster, &name, parties, (named, named), front).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_caller_over_a_connection_reaches_a_callee_over_udp() {
    for (transport, [alice, _], named) in OVER {
        let name = format!("call-over-{named}-to-udp");
        let cluster = Cluster::start_over(transport, &name, &to(BOB, "udp"), &[alice]).await;
        lives_and_ends(cluster, &name, [alice, BOB], (named, "udp"), OUTSIDE).await;
    }
}

/// Alice is behind a NAT: what is for her, answer or request, reaches her on the
/// connection she opened or not at all (RFC 3261 §18.2.2). Over TCP only an answer finds
/// it, no name telling whose it is.
#[tokio::test(start_paused = true)]
async fn a_caller_nobody_can_connect_to_is_reached_on_its_connection() {
    for (transport, [alices, _], named) in OVER {
        let name = format!("call-over-{named}-behind-a-nat");
        let cluster = Cluster::start_over(transport, &name, &to(BOB, "udp"), &[alices]).await;
        let alice = cluster.fh.agent("alice", alices).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        cluster.fh.is_reached_by_nobody(at(alices));

        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(180, "Ringing").await;
        call.expect(180).await;
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        if transport == Transport::Tls {
            let mut info = uas.dialog().request(InDialogMethod::Info, None).await;
            alice.receive("INFO").await.respond(200, "OK").await;
            info.expect(200).await;
        }
        let mut bye = dialog.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// No connection to bob opens: the proxy says so to the worker, which is told what it
/// would have found itself, and alice is refused long before a timer of the INVITE.
#[tokio::test(start_paused = true)]
async fn a_callee_nobody_reaches_fails_its_call_at_once() {
    for (transport, [alices, bobs], named) in OVER {
        let name = format!("call-over-{named}-unreached");
        let failures = Arc::new(Mutex::new(Vec::new()));
        let recipe = told_of_failures(to_route(bobs, named), failures.clone());
        let cluster = Cluster::start_over(transport, &name, &recipe, &[alices, bobs]).await;
        let alice = cluster.fh.agent("alice", alices).await;
        let bob = cluster.fh.agent("bob", bobs).await;
        cluster.fh.is_reached_by_nobody(at(bobs));

        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
        let refused = call.expect(503).await;
        assert_eq!(refused.via().len(), 1);
        assert_eq!(*failures.lock().unwrap(), [Some("unreachable".to_string())], "{named}");
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// The worker of a quiet call dies: the other serves the call on the connections the
/// proxy still holds, at the outside address alice called.
#[tokio::test(start_paused = true)]
async fn a_quiet_call_over_tcp_goes_on_at_its_outside_address_on_the_other_worker() {
    for ends_it in ["alice", "bob"] {
        let name = format!("call-over-tcp-taken-over-{ends_it}");
        let mut cluster =
            Cluster::start_over(Transport::Tcp, &name, &to(BOB, "tcp"), &[ALICE, BOB]).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
        let mut uas = bob.receive("INVITE").await;
        let (primary, backup) = failover_harness::worker_ordinals(uas.request());
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let mut callers = call.ack().await;
        bob.receive("ACK").await;
        let mut callees = uas.dialog();
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        cluster.fh.advance(Duration::from_secs(1)).await;
        cluster.kill(&primary, &backup);
        cluster.fh.advance(Duration::from_secs(1)).await;

        let mut info = callers.request(InDialogMethod::Info, None).await;
        bob.receive("INFO").await.respond(200, "OK").await;
        info.expect(200).await;
        let (dialog, other) =
            if ends_it == "alice" { (&mut callers, &bob) } else { (&mut callees, &alice) };
        let mut bye = dialog.bye().await;
        let mut ended = other.receive("BYE").await;
        assert_eq!(ended.request().top_via().transport(), "TCP");
        ended.respond(200, "OK").await;
        bye.expect(200).await;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// The machine of the worker of a quiet call goes silent, and alice hangs up at once,
/// however long before that the other worker last heard it: that one asks for its death
/// rather than take what it heard a moment ago for life, and ends the call.
#[tokio::test(start_paused = true)]
async fn a_request_right_behind_the_last_word_of_a_lost_worker_is_served() {
    for after in (1_000..1_500).step_by(100) {
        let name = format!("call-over-tcp-silent-{after}");
        let mut cluster =
            Cluster::start_over(Transport::Tcp, &name, &to(BOB, "tcp"), &[ALICE, BOB]).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
        let mut uas = bob.receive("INVITE").await;
        let (primary, backup) = failover_harness::worker_ordinals(uas.request());
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        cluster.fh.advance(Duration::from_millis(after)).await;
        let placement = Placement { primary, backup, call_id: call_ref.clone() };
        cluster.vanish(&placement);

        let mut bye = dialog.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        cluster.fh.depart(&placement.primary);
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// Two proxies, each holding one address and linked to both workers: a call at each at the
/// same time. What a worker has for a caller, bob's requests first of all, leaves by the
/// proxy that holds the address of the call.
#[tokio::test(start_paused = true)]
async fn each_call_goes_by_the_proxy_that_holds_its_address() {
    for (transport, [alices, _], named) in OVER {
        let name = format!("call-over-{named}-two-proxies");
        let recipe = to(BOB, "udp");
        let cluster = Cluster::start_over_two_proxies(transport, &name, &recipe, &[alices]).await;
        let second = cluster.second_proxy.as_ref().expect("two proxies");
        for (_, worker) in WORKERS {
            assert!(cluster.proxy.is_linked_to(at(worker)) && second.is_linked_to(at(worker)));
        }
        let alice = cluster.fh.agent("alice", alices).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let mut callees = Vec::new();
        for front in [OUTSIDE, OTHER_OUTSIDE, OUTSIDE, OTHER_OUTSIDE] {
            let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(front)).send().await;
            let mut uas = bob.receive("INVITE").await;
            uas.respond(200, "OK").with_sdp(ANSWER).await;
            call.expect(200).await;
            call.ack().await;
            bob.receive("ACK").await;
            callees.push((front, uas.dialog()));
        }
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        for (front, dialog) in &mut callees {
            let sent_before = cluster.fh.sip_entries().len();
            let mut info = dialog.request(InDialogMethod::Info, None).await;
            alice.receive("INFO").await.respond(200, "OK").await;
            info.expect(200).await;
            let mut bye = dialog.bye().await;
            alice.receive("BYE").await.respond(200, "OK").await;
            bye.expect(200).await;
            let entries = cluster.fh.sip_entries().split_off(sent_before);
            let to_alice: Vec<_> =
                entries.iter().filter(|e| e.to == at(alices)).map(|e| e.from).collect();
            assert_eq!(to_alice, [at(front); 2], "{name}");
        }
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// A worker that never heard on an address may ask the proxy that does not hold it, which
/// says so at once: bob is dialled at the address of either, and the call that reaches
/// nobody fails long before a timer of its INVITE.
#[tokio::test(start_paused = true)]
async fn the_proxy_that_does_not_hold_the_address_says_so_at_once() {
    for (transport, [_, bobs], named) in OVER {
        let name = format!("call-udp-to-{named}-two-proxies");
        let failures = Arc::new(Mutex::new(Vec::new()));
        let recipe = told_of_failures(to_route(bobs, named), failures.clone());
        let cluster = Cluster::start_over_two_proxies(transport, &name, &recipe, &[bobs]).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", bobs).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(PROXY)).send().await;
        call.expect(503).await;
        assert_eq!(*failures.lock().unwrap(), [Some("unreachable".to_string())], "{named}");
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// The first call to an address nobody was heard on may be given to the proxy the network
/// does not lead it to: the callee rings after the one dial nobody answers there, once, and
/// the next call goes by the proxy it answered.
#[tokio::test(start_paused = true)]
async fn the_first_call_from_an_address_reaches_its_callee_by_either_proxy() {
    for (transport, [_, bobs], named) in OVER {
        let name = format!("first-call-to-{named}-crossed-proxies");
        let level = b2bua::repl::SyncLevel::default();
        let recipe = to(bobs, named);
        let cluster =
            Cluster::start_over_crossed_proxies(transport, &name, &recipe, &[bobs], level).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", bobs).await;
        let mut took = Vec::new();
        for _ in 0..2 {
            let from = tokio::time::Instant::now();
            let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(PROXY)).send().await;
            let mut uas = bob.receive("INVITE").await;
            took.push(from.elapsed());
            uas.respond(200, "OK").with_sdp(ANSWER).await;
            call.expect(200).await;
            let mut dialog = call.ack().await;
            bob.receive("ACK").await;
            let mut bye = dialog.bye().await;
            bob.receive("BYE").await.respond(200, "OK").await;
            bye.expect(200).await;
        }
        let (one, around) = (StreamLimits::DEFAULT.connect_within, Duration::from_millis(100));
        assert!(took[0] < one + around && took[1] < around, "{name}: {took:?}");
        let invites = cluster.fh.sip_entries().into_iter().filter(|e| {
            e.to == at(bobs) && e.received_ms.is_some() && e.raw.starts_with(b"INVITE ")
        });
        assert_eq!(invites.count(), 2, "{name}: each rings bob once");
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// A callee nobody reaches, with nothing lost: the call fails after one dial of the proxy
/// that heard a peer at the address lately, and after one of each where none did.
#[tokio::test(start_paused = true)]
async fn a_callee_that_never_answers_a_connect_fails_the_call_in_one_dial_or_two() {
    let one = StreamLimits::DEFAULT.connect_within;
    let around = Duration::from_millis(100);
    for (transport, [_, bobs], named) in OVER {
        for (is_heard, dials) in [(true, 1), (false, 2)] {
            let name = format!("call-to-silent-{named}-callee-{dials}");
            let failures = Arc::new(Mutex::new(Vec::new()));
            let recipe = told_of_failures(to_route(bobs, named), failures.clone());
            let level = b2bua::repl::SyncLevel::default();
            let cluster =
                Cluster::start_over_crossed_proxies(transport, &name, &recipe, &[bobs], level)
                    .await;
            let alice = cluster.fh.agent("alice", ALICE).await;
            let bob = cluster.fh.agent("bob", bobs).await;
            if is_heard {
                for front in [OUTSIDE, OTHER_OUTSIDE] {
                    cluster.fh.connects(at(bobs), at(front)).await;
                }
                cluster.fh.is_lost_to(at(bobs), at(OUTSIDE));
                cluster.fh.is_lost_to(at(bobs), at(OTHER_OUTSIDE));
            }
            cluster.fh.is_silent(at(bobs));
            let from = tokio::time::Instant::now();
            let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(PROXY)).send().await;
            call.expect(503).await;
            let took = from.elapsed();
            assert!(took >= one * dials && took < one * dials + around, "{name}: {took:?}");
            assert_eq!(*failures.lock().unwrap(), [Some("unreachable".to_string())], "{name}");
            let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
            ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
        }
    }
}

/// A worker the proxy reads alive and has no link to takes no call: every one goes to the
/// other. Its link opens again by itself, and it takes calls again.
#[tokio::test(start_paused = true)]
async fn a_worker_with_no_link_takes_no_call_until_it_has_one() {
    let name = "call-over-tcp-one-link-down";
    let cluster = Cluster::start_over(Transport::Tcp, name, &to(BOB, "tcp"), &[ALICE, BOB]).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let (unlinked, worker) = WORKERS[0];
    cluster.fh.is_lost_to(at(worker), at(PROXY));
    cluster.fh.advance(Duration::from_millis(100)).await;
    assert!(!cluster.proxy.is_linked_to(at(worker)));
    for _ in 0..12 {
        assert_ne!(answered_by(&cluster, &alice, &bob).await, unlinked);
    }
    cluster.fh.is_reached_again(at(worker));
    cluster.fh.advance(Duration::from_secs(10)).await;
    assert!(cluster.proxy.is_linked_to(at(worker)));
    let mut answering = Vec::new();
    for _ in 0..12 {
        answering.push(answered_by(&cluster, &alice, &bob).await);
    }
    assert!(answering.iter().any(|by| by == unlinked), "{answering:?}");
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    ends_clean(cluster, name, &call_ref, &[&alice, &bob]).await;
}

/// With no link open a caller over a connection is refused, and one over UDP is served by
/// either worker as if the proxy held no connection.
#[tokio::test(start_paused = true)]
async fn no_link_and_the_calls_over_udp_are_as_before() {
    let name = "call-over-udp-every-link-down";
    let cluster = Cluster::start_over(Transport::Tcp, name, &to(BOB, "udp"), &[ALICE]).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let carol = cluster.fh.agent("carol", "127.0.0.1:5071").await;
    let bob = cluster.fh.agent("bob", BOB).await;
    for (_, worker) in WORKERS {
        cluster.fh.is_lost_to(at(worker), at(PROXY));
    }
    cluster.fh.advance(Duration::from_millis(100)).await;
    let mut refused = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
    refused.expect(503).await;
    let mut answering = Vec::new();
    for _ in 0..12 {
        answering.push(answered_at(PROXY, &cluster, &carol, &bob).await);
    }
    for (worker, _) in WORKERS {
        assert!(answering.iter().any(|by| by == worker), "{worker}: {answering:?}");
    }
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    ends_clean(cluster, name, &call_ref, &[&alice, &carol, &bob]).await;
}

/// A worker lost and replaced at a new address is linked to there, and takes calls.
#[tokio::test(start_paused = true)]
async fn a_worker_back_at_a_new_address_is_linked_and_takes_calls() {
    let name = "call-over-tcp-worker-replaced";
    let mut cluster =
        Cluster::start_over(Transport::Tcp, name, &to(BOB, "tcp"), &[ALICE, BOB]).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let (replaced, former) = WORKERS[0];
    cluster.kill_and_depart(replaced);
    cluster.fh.advance(Duration::from_secs(1)).await;
    let now = cluster.reboot(replaced).await;
    assert_ne!(now, at(former));
    cluster.fh.advance(Duration::from_secs(10)).await;
    cluster.fh.readmit(replaced, now);
    cluster.proxy.set_health(replaced, WorkerHealth::Alive);
    cluster.fh.advance(Duration::from_secs(1)).await;
    assert_eq!(
        [cluster.proxy.is_linked_to(now), cluster.proxy.is_linked_to(at(former))],
        [true, false]
    );
    let mut answering = Vec::new();
    for _ in 0..12 {
        answering.push(answered_by(&cluster, &alice, &bob).await);
    }
    assert!(answering.iter().any(|by| by == replaced), "{answering:?}");
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    ends_clean(cluster, name, &call_ref, &[&alice, &bob]).await;
}

/// The worker that takes a call of alice to bob, answered and ended.
async fn answered_by(cluster: &Cluster, alice: &Agent, bob: &Agent) -> String {
    answered_at(OUTSIDE, cluster, alice, bob).await
}

/// [`answered_by`], called at the proxy's address `front`.
async fn answered_at(front: &str, cluster: &Cluster, alice: &Agent, bob: &Agent) -> String {
    let mut call = alice.invite(bob).with_sdp(OFFER).through(at(front)).send().await;
    let mut uas = bob.receive("INVITE").await;
    let (primary, _) = failover_harness::worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    cluster.fh.advance(Duration::from_millis(100)).await;
    primary
}

/// Alice calls bob, each over its transport, she sends a request within the dialog, and he
/// hangs up.
async fn lives_and_ends(
    cluster: Cluster,
    name: &str,
    [alice, bob]: [&str; 2],
    (hers, his): (&str, &str),
    front: &str,
) {
    for (ordinal, worker) in WORKERS {
        assert!(cluster.proxy.is_linked_to(at(worker)), "the link of {ordinal}");
    }
    let alice = cluster.fh.agent("alice", alice).await;
    let bob = cluster.fh.agent("bob", bob).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(front)).send().await;
    let mut uas = bob.receive("INVITE").await;
    assert!(uas.request().top_via().transport().eq_ignore_ascii_case(his));
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    let answered = call.expect(200).await;
    let contact = answered.raw(HeaderName::Contact).next().expect("a Contact").to_string();
    assert!(contact.contains(front), "{contact}");
    assert!(contact.contains(&format!("transport={hers}")), "{contact}");
    let mut callers = call.ack().await;
    let ack = bob.receive("ACK").await;
    let mut callees = uas.dialog();
    drop(ack);

    let mut info = callers.request(InDialogMethod::Info, None).await;
    bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

    let mut bye = callees.bye().await;
    alice.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    let on_link = cluster.fh.sip_entries().iter().any(|entry| {
        let ends = (entry.from, entry.to);
        let to_a_worker = WORKERS.iter().any(|(_, worker)| ends == (at(PROXY), at(worker)));
        to_a_worker && String::from_utf8_lossy(&entry.raw).starts_with("INVITE ")
    });
    assert!(on_link, "what goes over the link is recorded as SIP");
    ends_clean(cluster, name, &call_ref, &[&alice, &bob]).await;
}

/// A call lives at the address it was set up at. A request of it that alice sends to the
/// other one reaches its worker, which refuses it 481 (ADR-0080 §4): bob hears nothing,
/// and the call goes on.
#[tokio::test(start_paused = true)]
async fn a_request_at_the_other_address_acts_on_nothing() {
    for (transport, [alices, _], named) in OVER {
        let name = format!("call-over-{named}-other-address");
        let mut cluster = Cluster::start_over(transport, &name, &to(BOB, "udp"), &[alices]).await;
        let alice = cluster.fh.agent("alice", alices).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
        bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

        let info = dialog.send_request(InDialogMethod::Info).try_send_with_request().await;
        let (mut answered, info) = info.expect("sent");
        bob.receive("INFO").await.respond(200, "OK").await;
        answered.expect(200).await;
        let branch = info.top_via().branch().expect("a branch").to_string();
        let sent = String::from_utf8(info.image().to_vec()).expect("text");
        let next = dialog.local_cseq() + 1;
        let why = "she sends it to the other address on purpose";
        cluster.fh.allow_rfc_violation("mid-dialog-wire-destination", why);
        let crossed = sent
            .replace(&branch, &format!("{branch}-crossed"))
            .replace(&format!("CSeq: {}", dialog.local_cseq()), &format!("CSeq: {next}"));
        dialog.set_local_cseq(next);
        alice.try_send_datagram(crossed.as_bytes(), at(OTHER_OUTSIDE)).await.expect("sent");
        cluster.fh.advance(Duration::from_millis(400)).await;
        let from_there = |entry: &sip_net_testkit::RecordedSipEntry| {
            let is_hers = (entry.from, entry.to) == (at(OTHER_OUTSIDE), at(alices));
            is_hers.then(|| String::from_utf8_lossy(&entry.raw)[..11].to_string())
        };
        let answers: Vec<_> = cluster.fh.sip_entries().iter().filter_map(from_there).collect();
        assert_eq!(answers, ["SIP/2.0 481"], "{name}");

        let mut bye = dialog.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// The proxy reads the worker of a live call dead, and another worker hears it: that one
/// tells alice to come back, which ends nothing, and once the proxy reads right her
/// requests are served again.
#[tokio::test(start_paused = true)]
async fn a_worker_misread_as_dead_costs_a_live_call_one_request() {
    for (transport, [alices, _], named) in OVER {
        let name = format!("call-over-{named}-owner-misread");
        let cluster = Cluster::start_over(transport, &name, &to(BOB, "udp"), &[alices]).await;
        let alice = cluster.fh.agent("alice", alices).await;
        let bob = cluster.fh.agent("bob", BOB).await;
        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
        let mut uas = bob.receive("INVITE").await;
        let (owner, _) = failover_harness::worker_ordinals(uas.request());
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        cluster.fh.advance(Duration::from_secs(2)).await;

        cluster.proxy.set_health(&owner, WorkerHealth::Dead);
        let mut info = dialog.request(InDialogMethod::Info, None).await;
        let later = info.expect(500).await;
        assert!(later.raw(HeaderName::RetryAfter).next().is_some(), "{named}");

        cluster.proxy.set_health(&owner, WorkerHealth::Alive);
        let mut info = dialog.request(InDialogMethod::Info, None).await;
        bob.receive("INFO").await.respond(200, "OK").await;
        info.expect(200).await;
        let mut bye = dialog.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// What alice sends while the proxy misreads her worker does not reach it. Her BYE is
/// refused, and once she is gone bob stays up until the worker probes her; her answer to
/// a probe is lost, and the worker ends the call. Either way the call ends whole.
#[tokio::test(start_paused = true)]
async fn a_worker_misread_as_dead_ends_the_call_by_its_probe() {
    for (transport, [alices, _], named) in OVER {
        for leaves in [true, false] {
            let name = format!("call-over-{named}-owner-misread-leaves-{leaves}");
            let mut recipe = to(BOB, "udp");
            recipe.tune = Arc::new(|config| config.keepalive_interval_sec = 120);
            let cluster = Cluster::start_over(transport, &name, &recipe, &[alices]).await;
            let alice = cluster.fh.agent("alice", alices).await;
            let bob = cluster.fh.agent("bob", BOB).await;
            let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
            let mut uas = bob.receive("INVITE").await;
            let (owner, _) = failover_harness::worker_ordinals(uas.request());
            uas.respond(200, "OK").with_sdp(ANSWER).await;
            call.expect(200).await;
            let mut dialog = call.ack().await;
            bob.receive("ACK").await;
            let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
            cluster.fh.advance(Duration::from_secs(2)).await;

            cluster.proxy.set_health(&owner, WorkerHealth::Dead);
            if leaves {
                dialog.bye().await.expect(500).await;
                cluster.proxy.set_health(&owner, WorkerHealth::Alive);
                cluster.fh.is_lost_to(at(alices), at(OUTSIDE));
            }
            tokio::time::sleep(Duration::from_secs(116)).await;
            if !leaves {
                alice.receive("OPTIONS").await.respond(200, "OK").await;
            }
            bob.receive("OPTIONS").await.respond(200, "OK").await;
            if !leaves {
                cluster.fh.advance(Duration::from_secs(1)).await;
                cluster.proxy.set_health(&owner, WorkerHealth::Alive);
                tokio::time::sleep(Duration::from_secs(30)).await;
                alice.receive("BYE").await.respond(200, "OK").await;
            }
            bob.receive("BYE").await.respond(200, "OK").await;
            let parties = if leaves { &[&bob][..] } else { &[&alice, &bob] };
            ends_clean(cluster, &name, &call_ref, parties).await;
        }
    }
}

/// Alice and bob each write the header by which the proxy and a worker state whose a
/// message is, in the name of somebody else: the call is theirs all the same, and
/// neither reads it of the other.
#[tokio::test(start_paused = true)]
async fn the_header_of_the_link_written_by_a_party_reaches_nobody() {
    let of_a_victim = "tls/198.51.100.1:5061;peer=victim.example";
    let of_the_proxy = "tcp/127.0.0.1:5081;unreached=yes";
    for (over, front, streams, forged) in [
        ("tcp", OUTSIDE, &[ALICE, BOB][..], of_a_victim),
        ("tcp", OUTSIDE, &[ALICE, BOB], of_the_proxy),
        ("udp", OUTSIDE, &[ALICE], of_a_victim),
        ("tcp", PROXY, &[BOB], of_the_proxy),
        ("udp", PROXY, &[], of_a_victim),
    ] {
        let name = format!("call-forged-origin-{over}-{}-{}", at(front).port(), &forged[..3]);
        let cluster = Cluster::start_over(Transport::Tcp, &name, &to(BOB, over), streams).await;
        let alice = cluster.fh.agent("alice", ALICE).await;
        let bob = cluster.fh.agent("bob", BOB).await;

        let invite = alice.invite(&bob).with_sdp(OFFER).with_header(X_SIPRUST_OUTSIDE, forged);
        let mut call = invite.through(at(front)).send().await;
        let mut uas = bob.receive("INVITE").await;
        let stated = || HeaderName::from(X_SIPRUST_OUTSIDE);
        assert_eq!(uas.request().raw(stated()).next(), None, "{name}: bob");
        let answer = uas.respond(200, "OK").with_sdp(ANSWER);
        answer.with_header(X_SIPRUST_OUTSIDE, forged).await;
        assert_eq!(call.expect(200).await.raw(stated()).next(), None, "{name}: alice");
        let mut dialog = call.ack().await;
        bob.receive("ACK").await;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        let mut bye = dialog.bye().await;
        bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// Behind the proxy a worker knows no peer by an address: a route over TLS that names none
/// is refused as one to a home it has not, and nobody is told that bob is down.
#[tokio::test(start_paused = true)]
async fn a_route_over_tls_names_its_peer() {
    let name = "call-over-tls-to-nobody-named";
    let failures = Arc::new(Mutex::new(Vec::new()));
    let NewCallResponse::Route(mut route) = to_route(TLS_BOB, "tls") else { panic!("a route") };
    route.destination.peer = None;
    let recipe = told_of_failures(NewCallResponse::Route(route), failures.clone());
    let parties = [TLS_ALICE, TLS_BOB];
    let cluster = Cluster::start_over(Transport::Tls, name, &recipe, &parties).await;
    let alice = cluster.fh.agent("alice", TLS_ALICE).await;
    let bob = cluster.fh.agent("bob", TLS_BOB).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
    call.expect(503).await;
    assert_eq!(*failures.lock().unwrap(), Vec::<Option<String>>::new());
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    ends_clean(cluster, name, &call_ref, &[&alice, &bob]).await;
}

/// Bob refuses in the words by which the proxy says that it reached nobody: it is his
/// refusal all the same, and no word of the proxy.
#[tokio::test(start_paused = true)]
async fn a_party_cannot_pass_its_refusal_for_a_word_of_the_proxy() {
    for (transport, [alices, bobs], named) in OVER {
        let name = format!("call-over-{named}-forged-unreached");
        let failures = Arc::new(Mutex::new(Vec::new()));
        let recipe = told_of_failures(to_route(bobs, named), failures.clone());
        let cluster = Cluster::start_over(transport, &name, &recipe, &[alices, bobs]).await;
        let alice = cluster.fh.agent("alice", alices).await;
        let bob = cluster.fh.agent("bob", bobs).await;

        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
        let mut uas = bob.receive("INVITE").await;
        let forged = format!("{named}/{OUTSIDE};unreached=yes");
        uas.respond(503, "Service Unavailable").with_header(X_SIPRUST_OUTSIDE, &forged).await;
        bob.receive("ACK").await;
        call.expect(503).await;
        assert_eq!(*failures.lock().unwrap(), [None], "{name}");
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
        ends_clean(cluster, &name, &call_ref, &[&alice, &bob]).await;
    }
}

/// Bob connected to the proxy himself, from a port nobody listens on, and no connection to
/// him opens: the route names him, and his call reaches him on the connection he holds.
#[tokio::test(start_paused = true)]
async fn a_callee_nobody_can_connect_to_is_reached_by_its_name() {
    let (name, named) = ("call-to-a-connected-peer", "tls");
    let recipe = to(TLS_BOB, named);
    let cluster = Cluster::start_over(Transport::Tls, name, &recipe, &[TLS_BOB]).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", TLS_BOB).await;
    cluster.fh.is_reached_by_nobody(at(TLS_BOB));
    let ping = bob.request(OutOfDialogMethod::Options, &alice).through(at(OUTSIDE));
    ping.send().await.expect(200).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(PROXY)).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    ends_clean(cluster, name, &call_ref, &[&alice, &bob]).await;
}

/// Alice's connection breaks within the call and she cannot be connected to: the next
/// liveness probe finds nobody and ends the call, which a 503 of hers would not.
#[tokio::test(start_paused = true)]
async fn a_probe_that_reaches_nobody_ends_the_call() {
    for (transport, [alices, _], named) in OVER {
        let name = format!("call-over-{named}-peer-gone");
        let mut recipe = to(BOB, "udp");
        recipe.tune = Arc::new(|config| config.keepalive_interval_sec = 120);
        let cluster = Cluster::start_over(transport, &name, &recipe, &[alices]).await;
        let alice = cluster.fh.agent("alice", alices).await;
        let bob = cluster.fh.agent("bob", BOB).await;

        let mut call = alice.invite(&bob).with_sdp(OFFER).through(at(OUTSIDE)).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let _dialog = call.ack().await;
        bob.receive("ACK").await;
        let call_ref = cluster.fh.turn_points().first_call().expect("a call").0;

        cluster.fh.is_lost_to(at(alices), at(OUTSIDE));
        tokio::time::sleep(Duration::from_secs(118)).await;
        bob.receive("OPTIONS").await.respond(200, "OK").await;
        bob.receive("BYE").await.respond(200, "OK").await;
        ends_clean(cluster, &name, &call_ref, &[&bob]).await;
    }
}

/// The call is forgotten by the whole cluster, and everybody kept to the RFCs.
pub(crate) async fn ends_clean(cluster: Cluster, name: &str, call_ref: &str, parties: &[&Agent]) {
    let over = cluster.fh.settle_terminal(async || cluster.is_clear_of(call_ref).await).await;
    assert!(over, "the cluster forgets the call");
    cluster.fh.linger_peers(parties, Duration::from_secs(3)).await;
    assert_call_fully_over(&cluster.nodes(), call_ref, &cluster.limiter).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
