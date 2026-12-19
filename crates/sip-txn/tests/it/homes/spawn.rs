//! A layer spawned on no home is refused at spawn, with no task behind it.

use sip_txn::SpawnError;

use super::*;

#[tokio::test(start_paused = true)]
async fn a_layer_on_no_home_is_refused_at_spawn() {
    let parser = Arc::new(CustomParser::new());
    let spawned = TransactionLayer::spawn_homed(Vec::new(), parser, config());
    assert!(matches!(spawned, Err(SpawnError::NoHome)), "no layer serves no home");
}
