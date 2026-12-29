//! The fuzzer over the shipped basic call, alice calling bob directly: a seed
//! fixes the whole draw, the header budget bounds every INVITE, only legal
//! messages are drawn unless asked, and a fuzzed call runs to a legal ending
//! the RFC audit finds nothing in.

use std::sync::Arc;

use callshapes::shapes::{basic_call, default_binder};
use scenario_harness::actor::{
    run_built_actor_call, ActorCall, ActorScenario, Barrier, Branch, Disposition, Goal, GoalStep,
    LegPhase, ScenarioVerdict, StateInner,
};
use scenario_harness::realcall::{CallCtx, CallEnv, InvitePlan};
use scenario_harness::{Agent, Harness};
use sip_message::generators::InDialogMethod;

use crate::payload::ILLEGAL_BODY;
use crate::*;

fn env<'a>(alice: &'a Agent, bob: &'a Agent, token: &str) -> CallEnv<'a> {
    CallEnv::for_functional(alice, bob, None, bob.addr(), "X-Test", token)
}

fn basic(env: &CallEnv<'_>) -> ActorCall {
    basic_call(default_binder()).build(env).expect("the basic call builds")
}

/// The defaults on a call with no stack between the parties: each answers at
/// the Via's sent-by, implementing no RFC 3581, so no party sits behind a NAT;
/// and these calls register no drawn waiver, so no party breaks its `o=` or
/// sends a stray; their URIs stay sip, as the identity reads assert ([`tel`]
/// draws tel).
fn direct() -> FuzzConfig {
    [Dim::Nat, Dim::OriginBreak, Dim::Tel, Dim::Stray, Dim::StrayLate]
        .into_iter()
        .fold(FuzzConfig::default(), |c, d| c.with(d, 0))
}

fn payloads_always() -> FuzzConfig {
    [Dim::Payload, Dim::Info, Dim::Decor, Dim::Jitter]
        .into_iter()
        .fold(direct(), |c, d| c.with(d, 100))
}

/// The plan of the call's INVITE.
fn invite_plan(call: &ActorCall) -> InvitePlan {
    call.actors
        .iter()
        .flat_map(|a| a.goals.iter())
        .find_map(|g| match &g.step {
            GoalStep::Invite { plan: Some(plan), .. } => Some(plan.clone()),
            _ => None,
        })
        .expect("the call has an INVITE")
}

/// The bytes the display name `d` adds to a From as sip-message writes it.
fn written(d: &str) -> usize {
    use sip_message::header::{From, NameAddr, Uri};
    let from = |addr: NameAddr| From::new(addr).to_string().len();
    let addr = NameAddr::new(Uri::sip("example.com"));
    from(addr.clone().with_display(d)) - from(addr)
}

/// The headers of the call's INVITE.
fn invite_headers(call: &ActorCall) -> Vec<(String, String)> {
    invite_plan(call).headers
}

/// Every goal of the call, its delay and step, in order.
fn goals(call: &ActorCall) -> Vec<String> {
    call.actors
        .iter()
        .flat_map(|a| a.goals.iter().map(move |g| format!("{} {:?} {:?}", a.role, g.delay, g.step)))
        .collect()
}

/// The content types of the INFOs the call sends.
fn info_types(call: &ActorCall) -> Vec<String> {
    call.actors
        .iter()
        .flat_map(|a| a.goals.iter())
        .filter_map(|g| match &g.step {
            GoalStep::InDialog { content_type, .. } => content_type.clone(),
            _ => None,
        })
        .collect()
}

async fn agents(name: &str) -> (Harness, Agent, Agent) {
    let h = Harness::new(name);
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    (h, alice, bob)
}

#[tokio::test(start_paused = true)]
async fn a_seed_fixes_the_whole_perturbation() {
    let (h, alice, bob) = agents("callfuzz-determinism").await;
    let env = env(&alice, &bob, "t");
    let config = payloads_always();
    let fuzzed = |seed| {
        let mut call = basic(&env);
        let mut notes = Vec::new();
        perturb(&mut Rng::new(seed), &mut call, &config, &mut notes);
        (notes, invite_headers(&call), goals(&call))
    };
    for seed in 0..64 {
        assert_eq!(fuzzed(seed), fuzzed(seed), "seed {seed}");
    }
    let distinct: std::collections::BTreeSet<_> = (0..64).map(|s| fuzzed(s).0).collect();
    assert!(distinct.len() > 32, "seeds draw different calls: {distinct:?}");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_header_budget_bounds_every_invite() {
    let (h, alice, bob) = agents("callfuzz-budget").await;
    let env = env(&alice, &bob, "t");
    let drawn = |header_budget| {
        (0..400)
            .map(|seed| {
                let mut call = basic(&env);
                let config = FuzzConfig { header_budget, ..payloads_always().with(Dim::Tel, 100) };
                perturb(&mut Rng::new(seed), &mut call, &config, &mut Vec::new());
                let plan = invite_plan(&call);
                let p = &plan.presentation;
                let run = p.head_quirks.run_bytes();
                let bytes = plan.headers.iter().map(|(n, v)| n.len() + v.len() + 4).sum::<usize>()
                    + [&p.from_display, &p.to_display]
                        .into_iter()
                        .flatten()
                        .map(|d| written(d))
                        .sum::<usize>()
                    + run;
                (bytes, run)
            })
            .collect::<Vec<_>>()
    };
    let wide = scenario_harness::head_quirks::WIDE_RUN;
    for budget in [700, wide + 476] {
        let bounded = drawn(budget);
        assert!(bounded.iter().all(|&(b, _)| b <= budget), "{budget}: {bounded:?}");
        assert!(bounded.iter().any(|&(b, _)| b > budget / 2), "{budget} is used: {bounded:?}");
        let unbounded = drawn(usize::MAX);
        assert!(unbounded.iter().any(|&(b, _)| b > budget), "the draws pass {budget} unbounded");
        if budget > wide {
            assert!(bounded.iter().any(|&(_, run)| run > 0), "{budget} holds the long run");
        }
    }
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn only_legal_bodies_are_drawn_unless_asked() {
    let (h, alice, bob) = agents("callfuzz-legal").await;
    let env = env(&alice, &bob, "t");
    let types = |illegal| {
        (0..600)
            .flat_map(|seed| {
                let mut call = basic(&env);
                let config = FuzzConfig { illegal, ..payloads_always() };
                perturb(&mut Rng::new(seed), &mut call, &config, &mut Vec::new());
                info_types(&call)
            })
            .collect::<Vec<_>>()
    };
    let illegal_boundary = |t: &String| t.contains("boundary=\"b😀\"");
    let legal = types(false);
    assert!(!legal.is_empty(), "INFOs are drawn");
    assert!(!legal.iter().any(illegal_boundary), "{ILLEGAL_BODY} drawn unasked");
    assert!(types(true).iter().any(illegal_boundary), "{ILLEGAL_BODY} drawn when asked");
    h.finish().await;
}

/// A quiet party sends no odd INFO: the basic call's caller, the one party
/// with a BYE to send it ahead of, sends some unless quiet.
#[tokio::test(start_paused = true)]
async fn a_quiet_party_sends_no_odd_info() {
    let (h, alice, bob) = agents("callfuzz-quiet").await;
    let env = env(&alice, &bob, "t");
    let senders = |quiet| {
        let config = FuzzConfig { quiet, ..payloads_always() };
        (0..200)
            .flat_map(|seed| {
                let mut call = basic(&env);
                perturb(&mut Rng::new(seed), &mut call, &config, &mut Vec::new());
                call.actors
                    .iter()
                    .filter(|a| a.goals.iter().any(|g| matches!(g.step, GoalStep::InDialog { .. })))
                    .map(|a| a.role)
                    .collect::<Vec<_>>()
            })
            .collect::<std::collections::BTreeSet<&str>>()
    };
    assert_eq!(senders(&[]).into_iter().collect::<Vec<_>>(), ["alice"]);
    assert!(senders(&["alice"]).is_empty());
    h.finish().await;
}

/// A party whose goals send an in-dialog request ahead of its BYE sends no
/// odd INFO beside it: the network holding that request would let the INFO
/// overtake it.
#[tokio::test(start_paused = true)]
async fn a_party_sending_its_own_request_sends_its_odd_info_once_answered() {
    let (h, alice, bob) = agents("callfuzz-own-request").await;
    let env = env(&alice, &bob, "t");
    let options = || Goal::new(Barrier::None, GoalStep::Options);
    let infos = (0..200)
        .map(|seed| {
            let mut call = basic(&env);
            let caller = call.actors.iter_mut().find(|a| a.role == "alice").unwrap();
            caller.goals.insert(0, options());
            perturb(&mut Rng::new(seed), &mut call, &payloads_always(), &mut Vec::new());
            let caller = call.actors.iter().find(|a| a.role == "alice").unwrap();
            let info = caller.goals.iter().find(|g| {
                matches!(
                    g.step,
                    GoalStep::InDialog {
                        method: sip_message::generators::InDialogMethod::Info,
                        ..
                    }
                )
            });
            if let Some(info) = info {
                assert_eq!(info.guard.name(), "fz_confirmed_quiet", "seed {seed}");
            }
            usize::from(info.is_some())
        })
        .sum::<usize>();
    assert!(infos > 50, "a party with its own request still draws odd INFO: {infos}");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_held_callee_rings_reliably_only_where_100rel_is_offered() {
    let (h, alice, bob) = agents("callfuzz-held").await;
    let env = env(&alice, &bob, "t");
    let mut held = 0;
    for (seed, reliable_ok) in (0..200).map(|s| (s, s % 2 == 0)) {
        let mut call = basic(&env);
        let mut rng = Rng::new(seed);
        let reliable = hold_callees(&mut rng, &mut call, &["bob"], reliable_ok, &mut Vec::new());
        let bob = call.actors.iter().find(|a| a.role == "bob").expect("bob");
        if !matches!(bob.disposition, Disposition::Held) {
            assert!(!reliable);
            continue;
        }
        held += 1;
        let steps: Vec<&GoalStep> = bob.goals.iter().map(|g| &g.step).collect();
        let [GoalStep::Ring { reliable: rings_reliably, .. }, GoalStep::Answer { .. }] = steps[..]
        else {
            panic!("a held callee rings then answers: {steps:?}");
        };
        assert_eq!(*rings_reliably, reliable);
        assert!(reliable_ok || !reliable, "seed {seed}: reliable without 100rel");
    }
    assert!(held > 60, "callees are held: {held}");
    h.finish().await;
}

/// A held callee's late loser is a rung fork other than its winner.
#[tokio::test(start_paused = true)]
async fn a_held_callee_s_late_loser_is_a_rung_losing_fork() {
    let (h, alice, bob) = agents("callfuzz-late-loser").await;
    let env = env(&alice, &bob, "l");
    let mut drawn = 0;
    for seed in 0..300 {
        let mut call = basic(&env);
        hold_callees(&mut Rng::new(seed), &mut call, &["bob"], false, &mut Vec::new());
        let bob = call.actors.iter().find(|a| a.role == "bob").expect("bob");
        let forks = bob.goals.iter().find_map(|g| match g.step {
            GoalStep::Ring { forks, .. } => Some(forks),
            _ => None,
        });
        for g in &bob.goals {
            let GoalStep::Answer { winner, loser_late_200: Some(loser) } = g.step else { continue };
            assert!(forks.is_some_and(|f| f.contains(&loser)), "seed {seed}: {loser} never rang");
            assert_ne!(
                winner,
                Some(scenario_harness::actor::ForkWinner::Tag(loser)),
                "seed {seed}: the loser won"
            );
            drawn += 1;
        }
    }
    assert!(drawn > 0, "no late loser drawn");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_train_replaces_the_ring_and_a_reliable_one_offers_100rel() {
    let (h, alice, bob) = agents("callfuzz-train").await;
    let env = env(&alice, &bob, "t");
    let mut reliable_trains = 0;
    for seed in 0..200 {
        let mut call = basic(&env);
        hold_callees(&mut Rng::new(seed), &mut call, &["bob"], false, &mut Vec::new());
        if call.actors.iter().all(|a| !matches!(a.disposition, Disposition::Held)) {
            continue;
        }
        draw_trains(seed, &mut call, 30, &|_| true, &mut Vec::new());
        let bob = call.actors.iter().find(|a| a.role == "bob").expect("bob");
        assert!(!bob.goals.iter().any(|g| matches!(g.step, GoalStep::Ring { .. })));
        let reliable =
            bob.goals.iter().any(|g| matches!(g.step, GoalStep::Provisional(p) if p.reliable));
        let offered = invite_headers(&call)
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case("Supported") && v.contains("100rel"));
        assert_eq!(offered, reliable, "seed {seed}");
        reliable_trains += usize::from(reliable);
    }
    assert!(reliable_trains > 0);
    h.finish().await;
}

fn wrap(config: FuzzConfig) -> FuzzWrap {
    FuzzWrap {
        id: "fz_basic_call",
        inner: Arc::new(basic_call(default_binder())),
        policy: Policy {
            cancel_endings: Some(Branch::CANCEL_RACES),
            callee_reliable: true,
            callee_roles: &["bob"],
        },
        config,
    }
}

#[tokio::test(start_paused = true)]
async fn a_wrapped_call_is_stamped_with_its_seed_and_recorded() {
    let (h, alice, bob) = agents("callfuzz-stamp").await;
    let config = FuzzConfig { run_seed: 77, ..direct() };
    let call = wrap(config).build(&env(&alice, &bob, "tok-1")).expect("built");
    let call_id = call
        .actors
        .iter()
        .flat_map(|a| a.goals.iter())
        .find_map(|g| match &g.step {
            GoalStep::Invite { plan: Some(plan), .. } => plan.call_id.clone(),
            _ => None,
        })
        .expect("the INVITE states a Call-ID");
    let seed = config.seed_of("tok-1");
    assert!(call_id.starts_with(&format!("fz-{seed:016x}-")), "{call_id}");
    let drawn = drawn().lock().expect("registry").get("tok-1").cloned().expect("recorded");
    assert_eq!(drawn.seed, seed);
    assert_eq!(drawn.call_id, call_id);
    assert!(drawn.desc.starts_with("Wrap | basic_call"), "{}", drawn.desc);
    h.finish().await;
}

/// The names of the endings `call` accepts, in order.
fn accepted(call: &ActorCall) -> Vec<&'static str> {
    call.expect.branches().map(|b| b.name).collect()
}

/// A wrapped call that drew a CANCEL accepts the CANCEL races; one that drew
/// none keeps the basic call's own ending, its held callee answering.
#[tokio::test(start_paused = true)]
async fn only_a_drawn_cancel_widens_the_accepted_endings() {
    let (h, alice, bob) = agents("callfuzz-endings").await;
    let own = accepted(&basic(&env(&alice, &bob, "t")));
    let races: Vec<&str> = Branch::CANCEL_RACES.iter().map(|b| b.name).collect();
    let (mut cancelled, mut kept) = (0, 0);
    for seed in 0..200u64 {
        let token = format!("endings-{seed}");
        let config = FuzzConfig { run_seed: seed, ..direct() };
        let call = wrap(config).build(&env(&alice, &bob, &token)).expect("built");
        let desc = drawn().lock().expect("registry")[&token].desc.clone();
        if desc.contains("cancel+") {
            assert_eq!(accepted(&call), races, "{desc}");
            cancelled += 1;
        } else {
            assert_eq!(accepted(&call), own, "{desc}");
            kept += 1;
        }
    }
    assert!(cancelled > 20 && kept > 100, "cancelled {cancelled}, kept {kept}");
    h.finish().await;
}

/// On a lossy network no CANCEL is drawn before [`CANCEL_AFTER_LOSS`]; on a
/// clean one some are.
#[tokio::test(start_paused = true)]
async fn a_lossy_network_draws_no_cancel_before_the_invite_recovers() {
    let (h, alice, bob) = agents("callfuzz-cancel-loss").await;
    let floor = CANCEL_AFTER_LOSS.as_millis() as u64;
    let cancels = |lossy: bool| {
        (0..200u64)
            .filter_map(|seed| {
                let token = format!("cancel-loss-{lossy}-{seed}");
                let config = FuzzConfig { run_seed: seed, lossy, ..direct() };
                wrap(config).build(&env(&alice, &bob, &token)).expect("built");
                let desc = drawn().lock().expect("registry")[&token].desc.clone();
                desc.split("cancel+").nth(1)?.split("ms").next()?.parse::<u64>().ok()
            })
            .collect::<Vec<_>>()
    };
    let lossy = cancels(true);
    assert!(!lossy.is_empty() && lossy.iter().all(|&at| at >= floor), "{lossy:?}");
    assert!(cancels(false).iter().any(|&at| at < floor));
    h.finish().await;
}

/// Fuzzed basic calls, payloads and trains on, run alice to bob: each ends on
/// an accepted ending and the RFC audit charges nothing.
#[tokio::test(start_paused = true)]
async fn fuzzed_calls_run_to_a_legal_ending() {
    let config = FuzzConfig { train: true, ..payloads_always() };
    for seed in 0..24u64 {
        let name = format!("callfuzz-run-{seed}");
        let (h, alice, bob) = agents(&name).await;
        let env = env(&alice, &bob, &name);
        let call =
            wrap(FuzzConfig { run_seed: seed, ..config }).build(&env).expect("the call builds");
        let verdict = run_built_actor_call(call, &env, &CallCtx::new()).await;
        let (_report, findings) = h.finish_collecting().await;
        assert!(matches!(verdict, ScenarioVerdict::Success { .. }), "seed {seed}: {verdict:?}");
        let gating: Vec<_> = findings.iter().filter(|f| !f.advisory).collect();
        assert!(gating.is_empty(), "seed {seed}: {gating:?}");
    }
}

/// Offer modes and framings drawn on every call, trains on, alice to bob:
/// the delayed offer is answered in a PRACK or the ACK, a framed description
/// is read, and the RFC audit charges nothing.
#[tokio::test(start_paused = true)]
async fn every_offer_mode_runs_to_a_legal_ending() {
    let config = FuzzConfig { train: true, ..payloads_always().with(Dim::Offer, 100) };
    let mut delayed = 0;
    for seed in 0..48u64 {
        let name = format!("callfuzz-offer-{seed}");
        let (h, alice, bob) = agents(&name).await;
        let env = env(&alice, &bob, &name);
        let call =
            wrap(FuzzConfig { run_seed: seed, ..config }).build(&env).expect("the call builds");
        delayed +=
            usize::from(call.actors.iter().any(|a| a.role == "alice" && !a.media.makes_offer()));
        let verdict = run_built_actor_call(call, &env, &CallCtx::new()).await;
        let (_report, findings) = h.finish_collecting().await;
        assert!(matches!(verdict, ScenarioVerdict::Success { .. }), "seed {seed}: {verdict:?}");
        let gating: Vec<_> = findings.iter().filter(|f| !f.advisory).collect();
        assert!(gating.is_empty(), "seed {seed}: {gating:?}");
    }
    assert!(delayed > 10, "{delayed} of 48 calls made no offer in the INVITE");
}

/// A call whose party holds an ACK or an answer may leave a renegotiation
/// refused 491 once its retries ran out (RFC 3261 §14.1); one holding nothing
/// may not; an INFO requiring an unknown extension draws its 420, and one
/// whose body its UAS cannot process its 415, each on that INFO's body alone.
#[tokio::test(start_paused = true)]
async fn the_finals_a_draw_accepts_follow_its_holds_and_requirements() {
    let h = Harness::new("callfuzz-refusals");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let mut call = basic(&env(&alice, &bob, "refusals"));
    let none = crate::stamp::refusals(&call);
    assert!(none.is_empty(), "nothing held: {none:?}");
    let caller = call.actors.iter_mut().find(|a| a.role == "alice").expect("alice");
    caller.delayed.push(sip_message::DelayedAutomatic::ack_after(1000));
    let bye = caller.goals.iter().position(|g| matches!(g.step, GoalStep::Bye)).expect("a BYE");
    let info = |content_type: &str, body: &[u8], headers: Vec<(String, String)>| {
        scenario_harness::actor::Goal::new(
            scenario_harness::actor::Barrier::None,
            GoalStep::InDialog {
                method: sip_message::generators::InDialogMethod::Info,
                content_type: Some(content_type.to_string()),
                body: Some(body.to_vec()),
                headers,
            },
        )
    };
    let unprocessable = scenario_harness::actor::media_types::UNSUPPORTED_TYPE;
    let require = vec![("Require".into(), crate::payload::UNKNOWN_EXTENSION.into())];
    let goals = [
        info("text/plain", b"required", require),
        info("text/plain", b"plain", vec![]),
        info(unprocessable, b"\x00", vec![]),
    ];
    for goal in goals {
        caller.goals.insert(bye, goal);
    }
    let held = crate::stamp::refusals(&call);
    let owed = [
        (Requester::Either, "INVITE", 491, None),
        (Requester::Either, "UPDATE", 491, None),
        (Requester::Caller, "INFO", 415, sip_message::body_digest(b"\x00")),
        (Requester::Caller, "INFO", 420, sip_message::body_digest(b"required")),
    ];
    assert_eq!(held.iter().filter(|r| r.1 == "INFO").count(), 2, "{held:?}");
    for owed in owed {
        assert!(held.contains(&owed), "{owed:?} accepted: {held:?}");
    }
    h.finish().await;
}

/// The caller's INFO sent before the answer may be refused 500, that INFO's
/// body alone.
#[tokio::test(start_paused = true)]
async fn an_info_before_the_answer_may_draw_a_500() {
    let (h, alice, bob) = agents("callfuzz-early-info").await;
    let mut call = basic(&env(&alice, &bob, "early-info"));
    let caller = call.actors.iter_mut().find(|a| a.role == "alice").expect("alice");
    let digit = GoalStep::EarlyInfo { content_type: "application/dtmf-relay", body: b"Signal=5" };
    let rang = scenario_harness::actor::Barrier::pred("rang", |s| s.leg_rang("alice"));
    caller.goals.insert(1, scenario_harness::actor::Goal::new(rang, digit));
    let owed = (Requester::Caller, "INFO", 500, sip_message::body_digest(b"Signal=5"));
    assert_eq!(crate::stamp::refusals(&call), [owed]);
    h.finish().await;
}

/// A refusal drawn on the callee answers the caller's request, a hold's 487
/// too; one drawn on the caller answers a callee leg's.
#[tokio::test(start_paused = true)]
async fn a_drawn_refusal_is_owed_to_the_refusing_partys_peer() {
    let (h, alice, bob) = agents("callfuzz-refusal-side").await;
    let mut call = basic(&env(&alice, &bob, "side"));
    let refuse = scenario_harness::actor::answers::Answer {
        hold: std::time::Duration::from_secs(1),
        refuse: Some(488),
    };
    let callee = call.actors.iter_mut().find(|a| a.role == "bob").expect("bob");
    callee.answers.reinvite = refuse;
    let owed = crate::stamp::refusals(&call);
    assert!(owed.contains(&(Requester::Caller, "INVITE", 488, None)), "{owed:?}");
    assert!(owed.contains(&(Requester::Caller, "INVITE", 487, None)), "{owed:?}");
    assert!(!owed.contains(&(Requester::Callee, "INVITE", 488, None)), "{owed:?}");
    let caller = call.actors.iter_mut().find(|a| a.role == "alice").expect("alice");
    caller.answers.update = refuse;
    let owed = crate::stamp::refusals(&call);
    assert!(owed.contains(&(Requester::Callee, "UPDATE", 488, None)), "{owed:?}");
    h.finish().await;
}

/// An INFO requires an extension of a proxy only on a proxied path, where it
/// is drawn too; a UAS ignores `Proxy-Require`.
#[tokio::test(start_paused = true)]
async fn proxy_require_is_drawn_only_on_a_proxied_path() {
    let (h, alice, bob) = agents("callfuzz-proxy-require").await;
    let env = env(&alice, &bob, "t");
    let proxy_requires = |proxied| {
        (0..200).any(|seed| {
            let mut call = basic(&env);
            let config = FuzzConfig { unknown_require_pct: 100, proxied, ..payloads_always() };
            perturb(&mut Rng::new(seed), &mut call, &config, &mut Vec::new());
            call.actors.iter().flat_map(|a| a.goals.iter()).any(|g| match &g.step {
                GoalStep::InDialog { headers, .. } => {
                    headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("Proxy-Require"))
                }
                _ => false,
            })
        })
    };
    assert!(!proxy_requires(false), "no proxy, no Proxy-Require");
    assert!(proxy_requires(true), "a proxied path draws it");
    h.finish().await;
}

mod identity;
mod only;
mod tel;

/// A caller withholding its ACK draws no CANCEL, no odd INFO and no ACK hold:
/// the system's give-up alone ends its call (RFC 3261 §13.3.1.4).
#[tokio::test(start_paused = true)]
async fn a_caller_withholding_its_ack_draws_nothing_that_ends_or_uses_its_dialog() {
    let (h, alice, bob) = agents("callfuzz-withheld").await;
    let env = env(&alice, &bob, "t");
    let config = holding_and_cancelling();
    for seed in 0..200u64 {
        let mut call = basic(&env);
        let caller = call.actors.iter_mut().find(|a| a.role == "alice").expect("the caller");
        caller.delayed.push(sip_message::DelayedAutomatic::establishing_ack_withheld());
        let notes = cancelled_then_perturbed(seed, &mut call, &config);
        let drawn = |p: &str| notes.iter().any(|n| n.starts_with(p));
        assert!(!drawn("cancel") && !drawn("ack-hold"), "seed {seed}: {notes:?}");
        assert!(info_types(&call).is_empty(), "seed {seed}: {notes:?}");
    }
    h.finish().await;
}

/// Only the establishing ACK withheld is waived: a re-INVITE's, or every
/// ACK, withheld leaves the audit to charge it.
#[tokio::test(start_paused = true)]
async fn only_the_establishing_ack_withheld_is_waived() {
    use sip_message::{AutomaticHold, DelayedAutomatic};
    let (h, alice, bob) = agents("callfuzz-withheld-waiver").await;
    let env = env(&alice, &bob, "t");
    let waived = |hold: DelayedAutomatic| {
        let mut call = basic(&env);
        call.actors.iter_mut().find(|a| a.role == "alice").expect("alice").delayed.push(hold);
        call.waivers().iter().any(|w| w.rule_id() == "no-ack-to-dialog-creating-2xx")
    };
    let establishing = DelayedAutomatic::establishing_ack_withheld();
    assert!(waived(establishing));
    assert!(!waived(establishing.on_invite(1)), "a re-INVITE's ACK");
    let every =
        DelayedAutomatic { hold: AutomaticHold::Withheld, ..DelayedAutomatic::ack_after(0) };
    assert!(!waived(every), "every ACK");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_caller_withholding_its_prack_draws_no_cancel_and_no_prack_hold() {
    let (h, alice, bob) = agents("callfuzz-prack-withheld").await;
    let env = env(&alice, &bob, "t");
    let config = holding_and_cancelling();
    for seed in 0..200u64 {
        let mut call = basic(&env);
        let caller = call.actors.iter_mut().find(|a| a.role == "alice").expect("the caller");
        caller.answers.own_prack = scenario_harness::actor::answers::Hold::UntilFinal;
        let notes = cancelled_then_perturbed(seed, &mut call, &config);
        let drawn = |p: &str| notes.iter().any(|n| n.starts_with(p));
        assert!(!drawn("cancel") && !drawn("prack-hold"), "seed {seed}: {notes:?}");
    }
    h.finish().await;
}

/// The answer overtakes the CANCEL drawn: what the caller had to ask on her
/// early dialog after it is dropped, and she goes on to her BYE.
#[tokio::test(start_paused = true)]
async fn an_early_request_behind_a_cancel_the_answer_overtook_is_dropped() {
    let (h, alice, bob) = agents("callfuzz-cancel-overtaken").await;
    let ring_delay = std::time::Duration::from_millis(300);
    let env = CallEnv { ring_delay, ..env(&alice, &bob, "t") };
    let mut call = basic(&env);
    let ringing = |s: &StateInner| {
        s.leg("alice").heard_provisional() && !s.leg_at_least("alice", LegPhase::Confirmed)
    };
    let info = GoalStep::EarlyRequest { method: InDialogMethod::Info, fork: None };
    let caller = call.actors.iter_mut().find(|a| a.role == "alice").expect("the caller");
    caller.goals.insert(1, Goal::new(Barrier::pred("ringing", ringing), info));
    let config = FuzzConfig { lossy: true, ..direct() };
    crate::held::cancel(&mut Rng::new(1), &mut call, &config, &mut Vec::new());
    let verdict = run_built_actor_call(call, &env, &CallCtx::new()).await;
    assert!(matches!(verdict, ScenarioVerdict::Success { .. }), "{verdict:?}");
    h.finish().await;
}

fn holding_and_cancelling() -> FuzzConfig {
    [Dim::Cancel, Dim::AckHold, Dim::Answers, Dim::PrackHold]
        .into_iter()
        .fold(payloads_always(), |c, d| c.with(d, 100))
}

/// The notes of `call`'s CANCEL then its perturbation, drawn from `seed`.
fn cancelled_then_perturbed(seed: u64, call: &mut ActorCall, config: &FuzzConfig) -> Vec<String> {
    let (rng, mut notes) = (&mut Rng::new(seed), Vec::new());
    crate::dims::draw(rng, call, config, &mut notes, &[Dim::Cancel]);
    perturb(rng, call, config, &mut notes);
    notes
}

#[tokio::test(start_paused = true)]
async fn an_origin_break_waives_its_own_party_alone_and_only_where_drawn() {
    let (h, alice, bob) = agents("callfuzz-origin-break").await;
    let env = env(&alice, &bob, "t");
    let drawn = |pct, seed| {
        let mut call = basic(&env);
        let mut notes = Vec::new();
        let config = direct().with(Dim::OriginBreak, pct);
        crate::dims::draw(&Rng::new(seed), &mut call, &config, &mut notes, &[Dim::OriginBreak]);
        let breaks: Vec<String> = notes.into_iter().filter(|n| n.starts_with("o-break(")).collect();
        (breaks, call.waivers())
    };
    for seed in 0..32 {
        let (breaks, waivers) = drawn(100, seed);
        assert_eq!(breaks.len(), 1, "seed {seed}: {breaks:?}");
        let [w] = waivers.as_slice() else { panic!("seed {seed}: {waivers:?}") };
        let party = w.party().expect("a party-scoped waiver");
        assert!(breaks[0].starts_with(&format!("o-break({party}):")), "seed {seed}: {breaks:?}");
        assert_eq!((w.rule_id(), w.is_conditional()), ("sdp-origin-continuity", true));
        assert_eq!(drawn(0, seed), (Vec::new(), Vec::new()), "seed {seed}");
    }
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_late_invite_copy_waives_its_own_party_alone_and_only_where_drawn() {
    let (h, alice, bob) = agents("callfuzz-late-invite-copy").await;
    let env = env(&alice, &bob, "t");
    let drawn = |pct, seed| {
        let mut call = basic(&env);
        let mut notes = Vec::new();
        let config = direct().with(Dim::Copy, pct);
        crate::dims::draw(&Rng::new(seed), &mut call, &config, &mut notes, &[Dim::Copy]);
        let copies: Vec<String> = notes.into_iter().filter(|n| n.starts_with("copy(")).collect();
        (copies, call.waivers())
    };
    let mut invites = 0;
    for seed in 0..64 {
        let (copies, waivers) = drawn(100, seed);
        assert_eq!(copies.len(), 1, "seed {seed}: {copies:?}");
        if !copies[0].ends_with(":invite@hold-1s") {
            assert!(waivers.is_empty(), "seed {seed}: {copies:?} {waivers:?}");
            continue;
        }
        invites += 1;
        let [w] = waivers.as_slice() else { panic!("seed {seed}: {waivers:?}") };
        let party = w.party().expect("a party-scoped waiver");
        assert!(copies[0].starts_with(&format!("copy({party}):")), "seed {seed}: {copies:?}");
        assert_eq!((w.rule_id(), w.is_conditional()), ("request-copy-after-final", true));
        assert_eq!(drawn(0, seed), (Vec::new(), Vec::new()), "seed {seed}");
    }
    assert!(invites > 0, "an INVITE copy is drawn");
    h.finish().await;
}
