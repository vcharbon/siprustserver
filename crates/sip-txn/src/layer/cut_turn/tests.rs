//! A client transaction in each state a turn cut short may leave it in, set by
//! hand, and what its consumer hears.

use std::sync::Arc;

use bytes::Bytes;
use call::TxnTimeoutKind;
use sip_message::CustomParser;
use tokio::sync::mpsc;

use super::*;
use crate::layer::config::TransactionConfig;
use crate::layer::event_age::EventAges;
use crate::layer::home::HomeId;
use crate::layer::reliable::Reliable;
use crate::layer::stream_gate::Queued;
use crate::layer::turn::Done;
use crate::layer::txn::{NewTransaction, TxnId, TxnState};
use crate::metrics::MetricsInner;
use crate::rng::IdGen;

const BRANCH: &str = "z9hG4bK-1";

struct Rig {
    owner: Owner,
    events: mpsc::Receiver<Queued>,
}

impl Rig {
    /// An owner with one BYE, just opened: nothing would end it but its lifetime.
    fn opened() -> Self {
        let (events_tx, events) = mpsc::channel(16);
        let mut owner = Owner::new(
            Arc::new(CustomParser::new()),
            (events_tx, Arc::new(EventAges::new(16))),
            (None, None),
            Arc::new(MetricsInner::new()),
            Reliable::datagrams(),
            TransactionConfig::new(Arc::new(IdGen::seeded(1))),
        );
        let head = NewTransaction {
            id: TxnId::Client(BRANCH.to_string()),
            kind: TxnKind::NonInvite,
            method: Method::Bye,
            cseq: 1,
            call_id: "one@unit".to_string(),
            from_tag: "from".to_string(),
            original_request: None,
            call_ref: Some("call-1".to_string()),
            leg_id: None,
            incarnation_mark: None,
            state: TxnState::Trying,
            destination: None,
            home: HomeId::default(),
        };
        owner.open_txn_with(head, |_| {});
        Self { owner, events }
    }

    /// The same, waiting for its answer.
    fn waiting() -> Self {
        let mut rig = Self::opened();
        let to = std::net::SocketAddr::from(([192, 0, 2, 1], 5060));
        let kind = TxnTimeoutKind::Response;
        rig.owner.start_client_retransmit(BRANCH, Bytes::new(), to, 32_000, kind);
        rig
    }

    /// How many `Timeout`s settling it tells, and whether it stays.
    fn settled(mut self) -> (usize, bool) {
        self.owner.settle_client(BRANCH);
        let told = std::iter::from_fn(|| self.events.try_recv().ok())
            .filter(|queued| matches!(queued.event, TransactionEvent::Timeout { .. }))
            .count();
        (told, self.owner.clients.get(BRANCH).is_some())
    }
}

#[tokio::test(start_paused = true)]
async fn one_that_nothing_would_end_ends_and_is_told() {
    assert_eq!(Rig::opened().settled(), (1, false));
}

#[tokio::test(start_paused = true)]
async fn one_still_waiting_stays() {
    assert_eq!(Rig::waiting().settled(), (0, true));
}

#[tokio::test(start_paused = true)]
async fn one_whose_final_nobody_was_told_ends_and_is_told() {
    let mut rig = Rig::waiting();
    let finished = |owner: &mut Owner, handed_up| {
        owner.done = Done { finished: true, handed_up, ..Done::default() };
        if let Some(txn) = owner.clients.get_mut(BRANCH) {
            txn.state = TxnState::Completed;
        }
    };
    finished(&mut rig.owner, false);
    assert_eq!(rig.settled(), (1, false));
    let mut told = Rig::waiting();
    finished(&mut told.owner, true);
    assert_eq!(told.settled(), (0, true), "its consumer has its final");
}
