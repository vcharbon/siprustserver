//! A two-plane partition of one established call (ADR-0014): the proxy reads
//! the live primary dead and the replication between the two nodes is down,
//! so the backup's own stream confirms the primary dead and the next request
//! the proxy routes to the backup takes the call over there, while the
//! primary serves on. With the stream up, the backup relays that request to
//! the primary instead (`routed_request_while_the_stream_hears_the_primary`).

use failover_harness::WorkerHealth;

use crate::call_terminate_on_backup::Established;

/// Cut every replication stream between the two nodes and have the proxy
/// read the live primary dead: the backup's stream ends with no frame, which
/// confirms the death at once. Lifted by a `heal` of the pair.
pub(crate) fn misread_behind_a_cut(est: &mut Established) {
    let (p_ord, b_ord) = (est.primary_ord.clone(), est.bak_ord.clone());
    est.fh.cut_streams(&p_ord, &b_ord);
    est.proxy.set_health(&p_ord, WorkerHealth::Dead);
}

/// Hold each node's writes from the other and have the proxy read the live
/// primary dead: the backup's silent stream confirms the death at its silence
/// bound, the request the proxy routes there held until then. Either node's
/// writes flow again on their own `resume`, the other's still held.
pub(crate) fn misread_behind_held_writes(est: &mut Established) {
    let (p_ord, b_ord) = (est.primary_ord.clone(), est.bak_ord.clone());
    est.fh.hold_writes(&p_ord, &b_ord);
    est.fh.hold_writes(&b_ord, &p_ord);
    est.proxy.set_health(&p_ord, WorkerHealth::Dead);
}

/// Whether the backup serves a copy of the call.
pub(crate) fn copy_serves(est: &Established) -> bool {
    let backup = if est.primary_ord == "b1" { &est.w_b2 } else { &est.w_b1 };
    backup.serves(&est.call_ref)
}
