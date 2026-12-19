//! **A re-offer on an ended call's identity whose primary dies unwritten.**
//! The caller's first INVITE reaches the backup's record, then is answered
//! 404 on the primary. She offers again at once on the same Call-ID and
//! From-tag, CSeq + 1, as after a 407 or 422 (RFC 3261 §8.1.3.5); the proxy
//! places it on the same primary, which dies while its routing decision is
//! in flight. Its writes since the 404, the first call's end and the second's
//! creation, were still in flight to the backup and die with it. The caller's
//! copies reach the backup: the record it holds is the first call's, of
//! another CSeq, which no takeover answers. The backup answers the copy as
//! one of a call it holds no record of: the bare 503, before the caller's
//! Timer B.
//!
//! Beyond the failover sweep: the sweep's cells place one INVITE per call.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use b2bua::repl::SyncLevel;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::Incident;
use sip_message::parser::custom::CustomParser;
use sip_message::SipParser;
use sip_proxy::health::HealthProbeConfig;

use crate::call_terminate_on_backup::OFFER;
use crate::departure_support::CountedDecision;
use crate::unwritten_invite_of_a_dead_primary::{assert_bare, finals_to, retransmit_until_a_final};

const FROM_TAG: &str = "reoffer-of-a-dead-primary";
/// How long the routing decision takes.
const DECISION_DELAY: Duration = Duration::from_secs(1);
/// How long the primary runs with the re-offer before it dies: it took the
/// INVITE, and its decision has not answered.
const DIES_AFTER: Duration = Duration::from_millis(300);
/// How long the primary's writes take to reach the backup from the callee's
/// 404 on: the end of the first call and the creation of the second are both
/// in flight when the primary dies, and lost with it.
const IN_FLIGHT_MS: u64 = 1_000;
/// How long the first call's takeover at the backup runs: resumed from a
/// record whose end was lost with the primary, it ends at the setup timeout,
/// its final retransmitted until Timer H.
const TAKEOVER_ENDS_WITHIN: Duration = Duration::from_secs(200);

#[tokio::test(start_paused = true)]
async fn a_reoffer_whose_primary_dies_unwritten_draws_the_bare_503_from_the_backup() {
    let name = "reoffer-of-a-dead-primary";
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, _) = CountedDecision::counting(route, DECISION_DELAY);
    let recipe = ClusterRecipe::deciding(move |_| decision.clone());
    let mut cluster = Cluster::start_at(name, &recipe, SyncLevel::Applied).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let placement = cluster.place_next_call(&alice, "b1");

    let invite = alice.invite(&bob).with_sdp(OFFER).identity(&placement.call_id, FROM_TAG);
    let mut first = invite.through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive("INVITE").await;
    let backup = cluster.node(&placement.backup);
    assert!(backup.scan_one_backed_up(&placement.primary).await.is_some(), "the call replicated");
    cluster.fh.delay(&placement.primary, &placement.backup, IN_FLIGHT_MS);
    uas.respond(404, "Not Found").await;
    first.expect(404).await;

    let earlier = finals_to(&cluster, &alice).len();
    let reoffer = alice.invite(&bob).with_sdp(OFFER).identity(&placement.call_id, FROM_TAG);
    let reoffer = reoffer.cseq(first.invite_cseq() + 1);
    let second = reoffer.through(cluster.proxy.addr()).send().await;
    cluster.fh.advance(DIES_AFTER).await;
    cluster.fh.strike(Incident::PrimaryKilledUnannounced);
    cluster.kill_unannounced(&placement.primary);
    let verdict = (HealthProbeConfig::default().verdict_within(), placement.primary.as_str());
    retransmit_until_a_final(&cluster, &second, &alice, Some(verdict)).await;

    let finals = finals_to(&cluster, &alice);
    let (status, _) = finals
        .get(earlier)
        .copied()
        .unwrap_or_else(|| panic!("[{name}] the caller heard no final to the re-offer"));
    assert_eq!(status, 503, "[{name}] the backup refuses the copy: {finals:?}");
    let mut second = second;
    assert_bare(&second.expect(503).await);
    let parser = CustomParser::new();
    let entries = cluster.fh.sip_entries();
    let invites = entries.iter().filter(|e| e.to == bob.addr() && e.raw.starts_with(b"INVITE "));
    let dialled: HashSet<String> = invites
        .filter_map(|e| parser.parse(&e.raw).ok())
        .map(|m| m.call_id().as_str().to_string())
        .collect();
    assert_eq!(
        dialled.len(),
        1,
        "[{name}] the first call alone dialled, its takeover's resend included"
    );
    cluster.fh.advance(TAKEOVER_ENDS_WITHIN).await;
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
