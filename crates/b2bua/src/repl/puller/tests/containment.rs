//! Two copies of one call meeting in the store (ADR-0055 §7): a write that
//! read the stored version is applied, the copy that contains the other
//! stands at the higher counters, the primary's when each contains the
//! other, and a write that diverged leaves the stored copy.

use std::sync::Arc;

use repl_net::frame::{Op, Partition};

use super::{backup_puller, body_at};
use super::{ApplyMode, ApplyOutcome, Puller};
use crate::repl::{DeleteStated, ReplicatingCallStore};
use crate::store::envelope::{self, Enveloped};
use crate::store::PartitionRole;

/// A `Put` of `body` on the flow `partition` in `mode`, at the version and
/// under the index keys the body states.
async fn put_body(
    p: &Puller,
    partition: Partition,
    mode: ApplyMode,
    body: Arc<[u8]>,
) -> ApplyOutcome {
    put_from(p, partition, mode, body, 0).await
}

/// [`put_body`], its instants written on a clock reading `origin_now_ms`
/// when the frame left.
async fn put_from(
    p: &Puller,
    partition: Partition,
    mode: ApplyMode,
    body: Arc<[u8]>,
    origin_now_ms: i64,
) -> ApplyOutcome {
    let copy = envelope::decode(&call::MsgpackCodec::new(), &body).expect("decodes");
    let indexes = call::call_index_keys(&copy.call);
    let (gen, bgen) = copy.topology.expect("replicated").vector();
    p.apply_to_store(
        Op::Put,
        partition,
        "w0|split|t",
        gen,
        bgen,
        60_000,
        origin_now_ms,
        &indexes,
        Some(body),
        DeleteStated::default(),
        None,
        mode,
    )
    .await
}

/// A forward `Put` of `body`.
async fn forward(p: &Puller, body: Arc<[u8]>) -> ApplyOutcome {
    put_body(p, Partition::Bak, ApplyMode::Forward, body).await
}

/// The stored copy of the split call in `role`, decoded.
async fn stored(store: &ReplicatingCallStore, role: PartitionRole) -> Enveloped {
    let raw = store.peek_body_raw(role, "w0", "w0|split|t").await.expect("held");
    envelope::decode(&call::MsgpackCodec::new(), &raw).expect("decodes")
}

/// A forward write at or past the Element's version on both counters read
/// every write the Element holds and is applied, whatever its body; one the
/// Element's version dominates is a version it read.
#[tokio::test]
async fn a_write_that_read_the_elements_version_is_applied() {
    use call::CallModelState::{Active, Terminated};
    let (p, store, _, _) = backup_puller(crate::capacity::BackupCeilings::default());
    let answered = body_at(Some(200), Active, (6, 3), (6, 3));
    assert_eq!(forward(&p, answered).await, ApplyOutcome::Applied);
    let ended = body_at(Some(480), Terminated, (7, 3), (7, 3));
    assert_eq!(forward(&p, ended).await, ApplyOutcome::Applied, "it read the answer");
    assert_eq!(store.current_cv(PartitionRole::Backup, "w0", "w0|split|t"), Some((7, 3)));
    let again = body_at(Some(480), Terminated, (6, 3), (6, 3));
    assert_eq!(forward(&p, again).await, ApplyOutcome::Dominated);
}

/// Two copies that each made a compared write the other never read: the
/// Element keeps its own and the write rides up to the live copy.
#[tokio::test]
async fn a_write_that_diverged_from_the_element_is_refused_and_leaves_it() {
    use call::CallModelState::{Active, Terminated};
    let (p, store, _, _) = backup_puller(crate::capacity::BackupCeilings::default());
    let copy = body_at(Some(200), Active, (5, 3), (5, 3));
    assert_eq!(forward(&p, copy).await, ApplyOutcome::Applied);
    let branch = body_at(Some(480), Terminated, (6, 2), (6, 2));
    assert_eq!(forward(&p, branch).await, ApplyOutcome::Refused);
    assert_eq!(store.current_cv(PartitionRole::Backup, "w0", "w0|split|t"), Some((5, 3)));
    assert!(call::helpers::caller_answered(&stored(&store, PartitionRole::Backup).await.call));
}

/// A write that contains the Element — the Element's own writes since the
/// copies branched changed exempt fields alone — is applied at the higher of
/// each counter; an Element that contains the write keeps its own body and
/// takes the higher counters.
#[tokio::test]
async fn the_copy_that_contains_the_other_stands_at_the_higher_counters() {
    use call::CallModelState::Active;
    let r = "w0|split|t";
    let (p, store, _, _) = backup_puller(crate::capacity::BackupCeilings::default());
    assert_eq!(forward(&p, body_at(None, Active, (5, 3), (5, 2))).await, ApplyOutcome::Applied);
    let answered = body_at(Some(200), Active, (6, 2), (6, 2));
    assert_eq!(forward(&p, answered).await, ApplyOutcome::Applied, "it contains the Element");
    assert_eq!(store.current_cv(PartitionRole::Backup, "w0", r), Some((6, 3)));
    let held = stored(&store, PartitionRole::Backup).await;
    assert!(call::helpers::caller_answered(&held.call), "the primary's body");
    assert_eq!(held.topology.expect("replicated").stamp(), (6, 2), "and its stamp");

    let (p, store, _, _) = backup_puller(crate::capacity::BackupCeilings::default());
    let copy = body_at(Some(200), Active, (5, 3), (5, 3));
    assert_eq!(forward(&p, copy).await, ApplyOutcome::Applied);
    let keepalive = body_at(None, Active, (6, 2), (5, 2));
    assert_eq!(forward(&p, keepalive).await, ApplyOutcome::Refused, "the Element contains it");
    assert_eq!(store.current_cv(PartitionRole::Backup, "w0", r), Some((6, 3)));
    let held = stored(&store, PartitionRole::Backup).await;
    assert!(call::helpers::caller_answered(&held.call), "the Element's own body");
}

/// Copies that contain each other: the primary's stands — the incoming one on
/// the Forward flow, the stored one on the Reverse flow.
#[tokio::test]
async fn copies_that_contain_each_other_keep_the_primarys_in_the_store() {
    use call::CallModelState::Active;
    let (p, store, _, _) = backup_puller(crate::capacity::BackupCeilings::default());
    assert_eq!(forward(&p, body_at(None, Active, (4, 3), (4, 1))).await, ApplyOutcome::Applied);
    let primary = body_at(Some(200), Active, (5, 1), (4, 1));
    assert_eq!(forward(&p, primary).await, ApplyOutcome::Applied);
    assert!(call::helpers::caller_answered(&stored(&store, PartitionRole::Backup).await.call));

    let (p, store, _, _) = backup_puller(crate::capacity::BackupCeilings::default());
    let own = body_at(Some(200), Active, (5, 1), (4, 1));
    assert_eq!(
        put_body(&p, Partition::Pri, ApplyMode::Bootstrap, own).await,
        ApplyOutcome::Applied
    );
    let copy = body_at(None, Active, (4, 3), (4, 1));
    let outcome = put_body(&p, Partition::Pri, ApplyMode::Reverse, copy).await;
    assert_eq!(outcome, ApplyOutcome::Refused, "the record's own stands");
    let held = stored(&store, PartitionRole::Primary).await;
    assert!(call::helpers::caller_answered(&held.call));
    assert_eq!(held.topology.expect("replicated").vector(), (5, 3));
}

/// `body` with an outgoing leg on `call_id`, an index key only it carries.
fn with_outgoing_leg(body: Arc<[u8]>, call_id: &str) -> Arc<[u8]> {
    let codec = call::MsgpackCodec::new();
    let mut copy = envelope::decode(&codec, &body).expect("decodes");
    let mut leg = copy.call.a_leg.clone();
    (leg.leg_id, leg.call_id) = ("b-1".into(), call_id.into());
    call::helpers::add_b_leg(&mut copy.call, leg);
    Arc::from(envelope::encode(&codec, copy.topology.as_ref(), &copy.call).unwrap())
}

/// An Element kept over a write it contains keeps its own index keys, not the
/// write's: a key only the Element's call carries still resolves to it.
#[tokio::test]
async fn a_kept_element_keeps_its_own_index_keys() {
    use crate::store::CallStore;
    use call::CallModelState::Active;
    let (p, store, _, _) = backup_puller(crate::capacity::BackupCeilings::default());
    let copy = with_outgoing_leg(body_at(Some(200), Active, (5, 3), (5, 3)), "1-kept");
    assert_eq!(forward(&p, copy).await, ApplyOutcome::Applied);
    let keepalive = body_at(None, Active, (6, 2), (5, 2));
    assert_eq!(forward(&p, keepalive).await, ApplyOutcome::Refused, "the Element contains it");
    let leg = call::IndexLookup::Leg { call_id: "1-kept" };
    let mut key = leg.key_buffer(None);
    leg.write_key(call::KeyKind::BLeg, None, &mut key);
    let resolved = store.get_index(&key).await.expect("the index reads");
    assert_eq!(resolved.as_deref(), Some("w0|split|t"), "the Element's own key stays");
}

/// `body` as a node whose clock reads `offset_ms` off this one's wrote it,
/// with one more provisional, at `extra_at` on this node's clock, that only
/// it holds.
fn written_on(body: Arc<[u8]>, offset_ms: i64, extra_at: i64) -> Arc<[u8]> {
    let codec = call::MsgpackCodec::new();
    let mut copy = envelope::decode(&codec, &body).expect("decodes");
    copy.call.cdr_events.push(call::CdrEvent {
        event_type: call::CdrEventType::Provisional,
        timestamp: extra_at,
        leg_id: "a".into(),
        status_code: Some(180),
        reason: Some("only-here".into()),
        decision_ordinal: 0,
    });
    call::helpers::shift_instants(&mut copy.call, offset_ms);
    Arc::from(envelope::encode(&codec, copy.topology.as_ref(), &copy.call).unwrap())
}

/// The CDR events of `copy`: how many record the INVITE received, and the
/// instant of the provisional only one copy held.
fn events(copy: &Enveloped) -> (usize, Option<i64>) {
    let events = &copy.call.cdr_events;
    let received =
        events.iter().filter(|e| e.event_type == call::CdrEventType::InviteReceived).count();
    let only = events.iter().find(|e| e.reason.as_deref() == Some("only-here"));
    (received, only.map(|e| e.timestamp))
}

/// Two copies meeting in the store were written on clocks 5 s apart: the
/// copy kept states every instant in its own frame, the other's union
/// included, so an event both hold is held once (ADR-0055 §9).
#[tokio::test(start_paused = true)]
async fn copies_written_on_skewed_clocks_meet_in_one_frame() {
    use call::CallModelState::Active;
    // The Element, written 5 s behind; the primary's write contains it.
    let (p, store, _, _) = backup_puller(crate::capacity::BackupCeilings::default());
    let element = written_on(body_at(None, Active, (5, 3), (5, 2)), -5_000, 1_000);
    let outcome = put_from(&p, Partition::Bak, ApplyMode::Forward, element, -5_000).await;
    assert_eq!(outcome, ApplyOutcome::Applied);
    let answered = body_at(Some(200), Active, (6, 2), (6, 2));
    assert_eq!(forward(&p, answered).await, ApplyOutcome::Applied, "it contains the Element");
    let taken = stored(&store, PartitionRole::Backup).await;
    assert_eq!(events(&taken), (1, Some(1_000)), "the Element's events in the primary's frame");

    // The Element contains a write made 5 s behind.
    let (p, store, _, _) = backup_puller(crate::capacity::BackupCeilings::default());
    assert_eq!(
        forward(&p, body_at(Some(200), Active, (5, 3), (5, 3))).await,
        ApplyOutcome::Applied
    );
    let keepalive = written_on(body_at(None, Active, (6, 2), (5, 2)), -5_000, 1_000);
    let outcome = put_from(&p, Partition::Bak, ApplyMode::Forward, keepalive, -5_000).await;
    assert_eq!(outcome, ApplyOutcome::Refused, "the Element contains it");
    let kept = stored(&store, PartitionRole::Backup).await;
    assert_eq!(events(&kept), (1, Some(1_000)), "the write's events in the Element's frame");
}
