//! The route rank's variables (ADR-0084): the ordered nodes, this one's name,
//! its advertisements and the total the workers it sees are measured against.

use std::time::Duration;

use super::reader::EnvReader;
use super::MAX_MS;
use crate::route_rank::{RankConfig, RankRule, MAX_NODES};

/// `PROXY_RANK_NODES` (comma-separated, the preferred node first): `None`
/// when unset, the routes then keep the rank the operator gave them. Set, it
/// names `PROXY_NODE_NAME`, and `PROXY_RANK_ADVERTISEMENTS` (the names, each
/// before its `-<node>`), `PROXY_RANK_NAMESPACE` and `PROXY_RANK_WORKERS` are
/// required.
pub(super) fn route_rank(env: &mut EnvReader) -> Option<RankConfig> {
    let nodes = list(env.present("PROXY_RANK_NODES")?);
    let hold = Duration::from_millis(env.int("PROXY_RANK_HOLD_MS", 8_000, 0, MAX_MS));
    let workers = env.int_usize("PROXY_RANK_WORKERS", 0, 1, u32::MAX);
    if workers == 0 && env.raw("PROXY_RANK_WORKERS").is_none() {
        env.refuse("PROXY_RANK_NODES needs PROXY_RANK_WORKERS: the deployment's workers".into());
    }
    let mut required = |key: &str| {
        let value = env.present(key);
        if value.is_none() && env.raw(key).is_none() {
            env.refuse(format!("PROXY_RANK_NODES needs {key}"));
        }
        value
    };
    let node = required("PROXY_NODE_NAME");
    let namespace = required("PROXY_RANK_NAMESPACE");
    let prefixes = required("PROXY_RANK_ADVERTISEMENTS");
    let count = u8::try_from(nodes.len()).ok().filter(|n| (1..=MAX_NODES).contains(n));
    if count.is_none() {
        env.refuse(format!("PROXY_RANK_NODES must name 1 to {MAX_NODES} nodes, got {nodes:?}"));
    }
    let (node, namespace, prefixes, nodes_count) = (node?, namespace?, prefixes?, count?);
    let index = nodes.iter().position(|n| *n == node).and_then(|i| u8::try_from(i).ok());
    if index.is_none() {
        env.refuse(format!(
            "PROXY_RANK_NODES {nodes:?} does not name this node, PROXY_NODE_NAME={node:?}: no \
             advertisement covers it"
        ));
    }
    let advertisements = list(prefixes).iter().map(|name| format!("{name}-{node}")).collect();
    let rule = RankRule { index: index?, nodes: nodes_count, workers, hold };
    Some(RankConfig { namespace, advertisements, rule })
}

fn list(raw: String) -> Vec<String> {
    raw.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
}
