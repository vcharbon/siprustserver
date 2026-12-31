//! A transaction leaving the tables while a step of it panics: nothing of it stays.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use call::TxnKind;
use sip_message::{CustomParser, Method};
use tokio::sync::mpsc;

use super::call_id_budget::HomeBudgets;
use super::config::TransactionConfig;
use super::event_age::EventAges;
use super::home::HomeId;
use super::owner::Owner;
use super::reliable::Reliable;
use super::stream_gate::Queued;
use super::txn::{NewTransaction, TxnId, TxnRef, TxnState};
use crate::metrics::MetricsInner;
use crate::rng::IdGen;

const CALL: &str = "call-1";
const BRANCH: &str = "z9hG4bK-1";

fn owner() -> (Owner, mpsc::Receiver<Queued>) {
    let (events_tx, events) = mpsc::channel(16);
    let ages = Arc::new(EventAges::new(16));
    let config = TransactionConfig::new(Arc::new(IdGen::seeded(1)));
    let (parser, metrics) = (Arc::new(CustomParser::new()), Arc::new(MetricsInner::new()));
    let events_in = (events_tx, ages);
    let homes = Reliable::datagrams();
    (Owner::new(parser, events_in, (None, None), metrics, homes, config), events)
}

fn open(owner: &mut Owner) {
    let head = NewTransaction {
        id: TxnId::Client(BRANCH.to_string()),
        kind: TxnKind::NonInvite,
        method: Method::Bye,
        cseq: 1,
        call_id: "one@unit".to_string(),
        from_tag: "from".to_string(),
        original_request: None,
        call_ref: Some(CALL.to_string()),
        leg_id: None,
        incarnation_mark: None,
        state: TxnState::Trying,
        destination: None,
        home: HomeId::default(),
    };
    owner.open_txn_with(head, |_| {});
}

/// The Call-ID counts are taken away, so the step that closes the transaction's
/// panics.
#[tokio::test(start_paused = true)]
async fn a_step_that_panics_leaves_none_of_the_others_undone() {
    let (mut owner, _events) = owner();
    open(&mut owner);
    assert!(owner.has_txns_for(CALL));
    owner.budgets = HomeBudgets::new(None);

    let left = catch_unwind(AssertUnwindSafe(|| owner.delete_txn(TxnRef::Client(BRANCH))));

    assert!(left.is_err(), "the step panicked");
    assert!(owner.clients.get(BRANCH).is_none());
    assert!(!owner.has_txns_for(CALL), "off its call's books");
    assert!(owner.timers.is_empty(), "its timers with it");
}
