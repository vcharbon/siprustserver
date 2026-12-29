//! The request-record strategies of the round-trip property (ADR-0055 §2):
//! every origin, usage and sent transaction a dialog's record may hold.

use call::model::*;
use proptest::prelude::*;

use super::emission::{arb_retained_emission, arb_unacked_2xx};
use super::{arb_tag, arb_uri};

fn arb_origin() -> impl Strategy<Value = RequestOrigin> {
    prop_oneof![
        Just(RequestOrigin::Relayed),
        Just(RequestOrigin::Own),
        Just(RequestOrigin::Held),
        Just(RequestOrigin::Received),
    ]
}

fn arb_usage() -> impl Strategy<Value = DialogUsage> {
    prop_oneof![
        Just(DialogUsage::Session),
        ("[a-z]{3,8}", proptest::option::of("[0-9]{1,4}"))
            .prop_map(|(event, id)| DialogUsage::Subscription { event, id }),
    ]
}

pub(super) fn arb_sent() -> impl Strategy<Value = SentRequest> {
    (arb_tag(), proptest::collection::vec(any::<u8>(), 0..64), any::<u16>()).prop_map(
        |(branch, image, port)| SentRequest {
            branch,
            image,
            destination: HostPort { host: "127.0.0.1".into(), port },
        },
    )
}

pub(super) fn arb_pending_request() -> impl Strategy<Value = RequestRecord> {
    (
        (
            "[A-Z]{3,8}",
            arb_origin(),
            arb_usage(),
            any::<i64>(),
            proptest::option::of(arb_sent()),
            proptest::option::of(any::<i64>()),
            proptest::option::of(arb_tag()),
        ),
        (
            any::<i64>(),
            proptest::collection::vec("[a-z0-9 /.:;=-]{1,40}", 0..3),
            arb_tag(),
            (arb_uri(), proptest::option::of((arb_tag(), arb_tag()))),
            arb_uri(),
            proptest::option::of("[0-9]{1,10}(\\.[0-9]{1,3})?"),
            proptest::option::of(proptest::collection::vec(any::<u8>(), 0..64)),
        ),
    )
        .prop_map(
            |(
                (method, origin, usage, outbound_cseq, sent, deadline_ms, author),
                (
                    inbound_cseq,
                    source_vias,
                    source_call_id,
                    (source_from, source_dialog),
                    source_to,
                    source_timestamp,
                    cancel_image,
                ),
            )| {
                RequestRecord {
                    method,
                    origin,
                    usage,
                    outbound_cseq,
                    sent,
                    deadline_ms,
                    inbound_cseq,
                    source_vias,
                    source_call_id,
                    source_from,
                    source_dialog: source_dialog
                        .map(|(our_tag, peer_tag)| Box::new(DialogId { our_tag, peer_tag })),
                    source_to,
                    cancelled: false,
                    cancel_relayed: false,
                    cancel_image,
                    offered_100rel: false,
                    offered: false,
                    offer_crossed: None,
                    source_timestamp,
                    relayed_by: Default::default(),
                    author,
                    resend_barred: false,
                    invite: None,
                }
            },
        )
}

/// Any INVITE exchange: the ACK its 2xx drew or awaits, the copies of that 2xx
/// counted and the last re-ACKed, the earlier ACKs it keeps, the non-2xx it
/// answered, the 2xx it answered, the dialling facts or the final sent.
fn arb_exchange() -> impl Strategy<Value = InviteExchange> {
    (
        (
            proptest::option::of(arb_tag()),
            proptest::option::of(arb_retained_emission()),
            proptest::option::of(any::<i64>()),
            proptest::option::of(arb_unacked_2xx()),
            proptest::option::of(any::<i64>()),
        ),
        (
            proptest::option::of((arb_tag(), any::<i64>(), proptest::option::of(100u16..700))),
            proptest::option::of(100u16..700),
            proptest::option::of(200u16..300),
            (proptest::option::of(any::<i64>()), any::<bool>()),
            (any::<u8>(), proptest::option::of(any::<i64>()), any::<bool>(), any::<bool>()),
        ),
        (
            proptest::collection::vec(
                (
                    (arb_retained_emission(), any::<i64>(), arb_tag()),
                    any::<u32>(),
                    proptest::option::of((any::<u32>(), any::<i64>())),
                ),
                0..3,
            ),
            proptest::option::of(arb_retained_emission()),
            proptest::option::of(arb_retained_emission()),
            any::<u32>(),
            proptest::option::of((any::<u32>(), any::<i64>())),
        ),
    )
        .prop_map(
            |(
                (ack_branch, emitted_ack, awaited_ack_cseq, answered_2xx, emitted_ack_at_ms),
                (
                    dialled,
                    final_sent,
                    answer_preempted,
                    (sent_at_ms, ended_at_timer_b),
                    (retries_left, retry_of, kept_unsent, due),
                ),
                (earlier_acks, rejection, provisional, copies_received, re_acked),
            )| InviteExchange {
                ack_branch,
                emitted_ack,
                emitted_ack_at_ms,
                earlier_acks: earlier_acks
                    .into_iter()
                    .map(|((ack, invite_cseq, ack_branch), copies_received, re_acked)| EarlierAck {
                        ack,
                        invite_cseq,
                        ack_branch,
                        copies_received,
                        re_acked_copy: re_acked.map(|(copy, at_ms)| ReAckedCopy { copy, at_ms }),
                    })
                    .collect(),
                copies_received,
                re_acked_copy: re_acked.map(|(copy, at_ms)| ReAckedCopy { copy, at_ms }),
                awaited_ack_cseq,
                answered_2xx,
                dialled: dialled.map(|(tag, sent_at, final_received)| OutboundInvite {
                    final_received,
                    ..OutboundInvite::new(tag, sent_at)
                }),
                final_sent,
                rejection,
                provisional,
                answer_preempted,
                sent_at_ms,
                ended_at_timer_b,
                retries_left,
                retry_of,
                kept_unsent,
                due,
            },
        )
}

/// Any INVITE's record: a request record carrying its exchange.
pub(super) fn arb_invite_record() -> impl Strategy<Value = RequestRecord> {
    (arb_pending_request(), arb_exchange(), any::<bool>()).prop_map(
        |(record, exchange, cancelled)| RequestRecord {
            method: "INVITE".into(),
            cancelled,
            invite: Some(exchange),
            ..record
        },
    )
}
