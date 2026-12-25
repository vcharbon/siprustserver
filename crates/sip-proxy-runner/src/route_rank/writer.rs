//! The task that writes the node's rank: it reads the workers every
//! [`TICK`] and hands [`RouteRank`] the number that serve dialogs. It writes
//! nothing before the first worker view, while the node announces nothing.

use std::sync::Arc;
use std::time::Duration;

use sip_proxy::health::FirstView;
use sip_proxy::observability::ProxyMetrics;
use sip_proxy::registry::WorkerRegistry;
use sip_proxy::supervise::{self, ROUTE_RANK};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

use super::{RankRule, RouteRank};

const TICK: Duration = Duration::from_millis(500);

/// The node's advertisements.
pub trait Advertisements: Send + Sync + 'static {
    /// Set `rank` on every advertisement of the node, within a bound of its own.
    fn write(&self, rank: u8) -> impl std::future::Future<Output = Result<(), String>> + Send;
}

/// What the rank is read from and counted in.
#[derive(Clone)]
pub struct RankSources {
    pub registry: Arc<dyn WorkerRegistry>,
    pub first_view: Arc<FirstView>,
    pub metrics: Arc<ProxyMetrics>,
}

/// Spawns the supervised rank writer for the life of the process. A write
/// that fails is counted and tried again at the next tick; the routes keep
/// the rank they have.
pub fn spawn(rule: RankRule, sources: RankSources, to: Arc<impl Advertisements>) -> JoinHandle<()> {
    supervise::spawn(ROUTE_RANK, move || run(rule, sources.clone(), to.clone()))
}

async fn run(rule: RankRule, sources: RankSources, to: Arc<impl Advertisements>) {
    let mut rank = RouteRank::new(rule);
    let mut failing = false;
    #[expect(clippy::disallowed_methods, reason = "TICK is not zero")]
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if !sources.first_view.is_in() {
            continue;
        }
        let serving = sources.registry.snapshot().iter().filter(|w| w.serves_dialogs()).count();
        let Some(next) = rank.on_view(Instant::now(), serving) else { continue };
        match to.write(next).await {
            Ok(()) => {
                sources.metrics.set_route_rank(next);
                if rank.written(Instant::now(), next) || failing {
                    tracing::info!(rank = next, serving, workers = rule.workers, "route rank set");
                }
                failing = false;
            }
            Err(error) => {
                rank.failed();
                sources.metrics.record_route_rank_write_failure();
                if !failing {
                    tracing::warn!(%error, rank = next, "route rank not set: the routes keep theirs");
                }
                failing = true;
            }
        }
    }
}
