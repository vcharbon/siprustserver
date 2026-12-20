//! **An ending made off the wire reads the config generation its call
//! pinned** (ADR-0076 §5). Both workers hold generation 1, whose release
//! reason the BYEs a node sends on its own account state (RFC 3326 §2); the
//! node's own values state none. The replication between the workers is
//! cut, the proxy misroutes the callee's INFO to the backup while the
//! primary lives, and the primary relays the caller's INFO: the copies
//! diverged (ADR-0055 §7). Once the cut heals, each node that meets the other's
//! copy ends the call cleanly off the wire, and the first BYE each party
//! takes states generation 1's reason.
//!
//! Beyond the failover sweep: the values an ending off the wire reads.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use b2bua::config::GenerationValues;
use b2bua::config_generation::ConfigGenerationId;
use b2bua::generation_source::ConfigGenerationSource;
use failover_harness::cluster::{Cluster, ClusterRecipe};
use failover_harness::sweep::{ALICE, BOB};
use failover_harness::{assert_call_fully_over, Incident, WorkerHealth};
use scenario_harness::{Agent, Dialog, Inbound};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use crate::call_terminate_on_backup::{ANSWER, OFFER};

/// The reason generation 1 states on a BYE the stack sends on its own account.
const REASON: &str = "Q.850;cause=41;text=\"generation one\"";

/// How long the cluster has to end the call and forget it.
const END_WITHIN: Duration = Duration::from_secs(40);

/// The clock step between two looks at the parties.
const STEP: Duration = Duration::from_millis(100);

/// One generation, current, stating [`REASON`].
struct Stating(Arc<GenerationValues>);

impl ConfigGenerationSource for Stating {
    fn current(&self) -> ConfigGenerationId {
        ConfigGenerationId(1)
    }

    fn values(&self, generation: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        (generation.0 == 1).then(|| self.0.clone())
    }
}

/// The call: the caller's dialog, the callee's, its ref and its two workers.
struct Split {
    alice: Dialog,
    bob: Dialog,
    call_ref: String,
    primary: String,
    backup: String,
}

/// Alice calls bob through b1; the call is established and its write reached
/// b2.
async fn establish(cluster: &Cluster, alice: &Agent, bob: &Agent) -> Split {
    let placement = cluster.place_next_call(alice, "b1");
    let mut call = alice.invite(bob).with_sdp(OFFER).through(cluster.proxy.addr()).send().await;
    let mut uas = bob.receive_tolerating("INVITE", &["OPTIONS"]).await;
    Cluster::assert_placed(&placement, uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let dialog = call.ack().await;
    bob.receive_tolerating("ACK", &["OPTIONS"]).await;
    cluster.fh.advance(Duration::from_millis(500)).await;
    let calls = cluster.fh.turn_points().calls();
    let (call_ref, _) = calls.into_iter().next().expect("the call took a turn");
    let backed = cluster.node(&placement.backup).scan_backed_up(&placement.primary);
    assert!(backed.contains(&call_ref), "the call replicated to its backup");
    Split {
        alice: dialog,
        bob: uas.dialog(),
        call_ref,
        primary: placement.primary,
        backup: placement.backup,
    }
}

/// An INFO on `dialog`, which `to` answers 200.
async fn info(dialog: &mut Dialog, to: &Agent) {
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    to.receive_tolerating("INFO", &["OPTIONS"]).await.respond(200, "OK").await;
    info.expect_tolerating(200, &["OPTIONS"]).await;
}

/// The reason of the first BYE a party took, `None` before one.
type FirstReason = Option<Option<String>>;

/// Answer every request queued at `party`: its first BYE `200`, recording its
/// reason, and every later request `481`, its dialog ended (RFC 3261 §12.2.2).
async fn answer(party: &Agent, ended: &mut HashSet<String>, first: &mut FirstReason) {
    while let Some(inbound) = party.take_queued_inbound().await {
        let Inbound::Request(mut txn) = inbound else { continue };
        let request = txn.request();
        let call_id = request.call_id().to_string();
        let reason = request.raw(HeaderName::from("Reason")).next().map(str::to_string);
        match request.method().as_str() {
            "ACK" => {}
            "BYE" if ended.insert(call_id.clone()) => {
                first.get_or_insert(reason);
                txn.respond(200, "OK").await;
            }
            _ if ended.contains(&call_id) => {
                txn.respond(481, "Call/Transaction Does Not Exist").await;
            }
            _ => txn.respond(200, "OK").await,
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_clean_end_of_diverged_copies_states_the_pinned_generations_reason() {
    let name = "generation-pin-off-wire";
    let values = GenerationValues { own_release_reason: Some(REASON.into()), ..Default::default() };
    let source: Arc<dyn ConfigGenerationSource> = Arc::new(Stating(Arc::new(values)));
    let mut recipe = ClusterRecipe::routing_to(BOB.parse().unwrap());
    recipe.generations = Arc::new(move |_| Some(source.clone()));
    let mut cluster = Cluster::start(name, &recipe).await;
    let alice = cluster.fh.agent("alice", ALICE).await;
    let bob = cluster.fh.agent("bob", BOB).await;
    let mut split = establish(&cluster, &alice, &bob).await;

    cluster.fh.partition(&split.primary, &split.backup);
    cluster.proxy.set_health(&split.primary, WorkerHealth::Dead);
    cluster.fh.advance(Duration::from_millis(200)).await;
    info(&mut split.bob, &alice).await;
    cluster.proxy.set_health(&split.primary, WorkerHealth::Alive);
    info(&mut split.alice, &bob).await;
    cluster.fh.strike(Incident::SplitHealed);
    cluster.fh.heal(&split.primary, &split.backup);

    let (mut ended, mut first) = ((HashSet::new(), HashSet::new()), (None, None));
    let mut elapsed = Duration::ZERO;
    while !cluster.is_clear_of(&split.call_ref).await && elapsed < END_WITHIN {
        answer(&alice, &mut ended.0, &mut first.0).await;
        answer(&bob, &mut ended.1, &mut first.1).await;
        cluster.fh.advance(STEP).await;
        elapsed += STEP;
    }
    cluster.fh.linger_peers(&[&alice, &bob], Duration::from_secs(3)).await;
    answer(&alice, &mut ended.0, &mut first.0).await;
    answer(&bob, &mut ended.1, &mut first.1).await;
    assert_call_fully_over(&cluster.nodes(), &split.call_ref, &cluster.limiter).await;

    let stated = Some(Some(REASON.to_string()));
    assert_eq!(first.0, stated, "the caller's first BYE states generation 1's reason");
    assert_eq!(first.1, stated, "the callee's first BYE states generation 1's reason");
    cluster.fh.assert_sip_rfc_clean(name);
    cluster.fh.tear_down().await;
}
