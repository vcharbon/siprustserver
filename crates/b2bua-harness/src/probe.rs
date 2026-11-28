//! The liveness probe a front proxy sends a harness worker: an out-of-dialog
//! OPTIONS signed under [`cluster_key`], which the worker takes on its
//! keepalive lane.

use std::sync::atomic::{AtomicU64, Ordering};

use scenario_harness::{Agent, OutOfDialogRequest};
use sip_message::generators::OutOfDialogMethod;
use sip_message::probe_signature::X_PROBE_SIGNATURE;

use crate::spawn_params::cluster_key;

/// The number of the next probe's Call-ID, unique across the process.
static NEXT: AtomicU64 = AtomicU64::new(1);

/// An out-of-dialog OPTIONS from `from` naming `to`, with a Call-ID of its
/// own, signed over it under the harness's cluster key.
pub fn signed_probe<'a>(from: &'a Agent, to: &'a Agent) -> OutOfDialogRequest<'a> {
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let call_id = format!("probe-{n}@{}", from.addr().ip());
    from.request(OutOfDialogMethod::Options, to)
        .with_header(X_PROBE_SIGNATURE, &probe_signature(&call_id))
        .with_call_id(call_id)
}

/// The `X-Probe-Signature` value of a probe whose Call-ID is `call_id`, under
/// the harness's cluster key.
pub fn probe_signature(call_id: &str) -> String {
    sip_txn::probe_signature_value(&cluster_key(), call_id)
}
