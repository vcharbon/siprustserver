//! The proptest strategies of a dialog's session state ([`DialogSdpSession`])
//! and of a leg's facts ([`LegSdpFacts`]).

use std::sync::Arc;

use call::model::{
    DialogSdpSession, LegSdpFacts, OwnedSent, PeerDescribed, SentDescription, StreamLayout,
};
use proptest::prelude::*;

pub(super) fn arb_sdp_session() -> impl Strategy<Value = DialogSdpSession> {
    (
        proptest::option::of("[a-z0-9 .]{1,40}"),
        proptest::collection::vec("[a-z]{1,8} [0-9]{1,5} [A-Z/]{1,8} [0-9 ]{1,12}", 0..3),
        proptest::collection::vec(proptest::option::of(0u32..4), 0..3),
        (proptest::option::of("(a|b-[0-9]{1,2})"), proptest::option::of("[a-z0-9 .]{1,40}")),
        proptest::option::of("(a|b-[0-9]{1,2})"),
        proptest::option::of("[0-9]{1,20}"),
        any::<bool>(),
        (
            proptest::option::of(any::<u64>()),
            any::<bool>(),
            proptest::option::of(arb_sent_description()),
        ),
        (
            any::<bool>(),
            proptest::option::of("[a-z0-9 .]{1,40}"),
            proptest::option::of(arb_sent_description()),
        ),
        proptest::option::of(("[a-z0-9 .]{1,40}", any::<u64>())),
    )
        .prop_map(
            |(
                sent_origin,
                sent_media,
                sent_slots,
                (sent_slots_author, restated_from),
                session_author,
                session_id,
                restated,
                (sent_digest, sent_canonical, sent_description),
                (restated_in_place, author_origin, held_description),
                owned,
            )| {
                DialogSdpSession {
                    sent_origin: sent_origin.map(Into::into),
                    sent_digest,
                    sent_canonical,
                    sent_description: sent_description.map(Arc::new),
                    held_description: held_description.map(Arc::new),
                    sent_media: sent_media.into(),
                    sent_slots: sent_slots.into(),
                    sent_slots_author,
                    restated_from: restated_from.map(Into::into),
                    session_author,
                    session_id: session_id.map(Into::into),
                    restated,
                    restated_in_place,
                    author_origin: author_origin.map(Into::into),
                    owned: owned.map(|(origin, digest)| OwnedSent { origin, digest }),
                }
            },
        )
}

pub(super) fn arb_sdp_facts() -> impl Strategy<Value = LegSdpFacts> {
    (
        any::<u32>(),
        proptest::option::of(arb_peer_described()),
        proptest::collection::vec(("[a-z0-9 .]{1,40}", any::<Option<u64>>()), 0..3),
        any::<bool>(),
    )
        .prop_map(|(exchanges_opened, peer_described, stated, has_restated)| LegSdpFacts {
            exchanges_opened,
            peer_described: peer_described.map(Box::new),
            stated_versions: stated
                .into_iter()
                .map(|(last, before)| call::StatedVersions { last, before })
                .collect(),
            has_restated,
        })
}

fn arb_sent_description() -> impl Strategy<Value = SentDescription> {
    (
        proptest::collection::vec(any::<u8>(), 0..64),
        proptest::option::of("(a|b-[0-9]{1,2})"),
        proptest::option::of(arb_stream_layout()),
    )
        .prop_map(|(bytes, author, displaced)| SentDescription {
            bytes,
            author,
            displaced: displaced.map(Box::new),
        })
}

fn arb_stream_layout() -> impl Strategy<Value = StreamLayout> {
    (
        proptest::collection::vec("[a-z]{1,8} [0-9]{1,5} [A-Z/]{1,8} [0-9 ]{1,12}", 0..3),
        proptest::collection::vec(proptest::option::of(0u32..4), 0..3),
        proptest::option::of("(a|b-[0-9]{1,2})"),
    )
        .prop_map(|(media, slots, slots_author)| StreamLayout {
            media: media.into(),
            slots: slots.into(),
            slots_author,
        })
}

fn arb_peer_described() -> impl Strategy<Value = PeerDescribed> {
    (
        "[a-z0-9 .]{1,40}",
        proptest::collection::vec("[a-z]{1,8} [0-9]{1,5} [A-Z/]{1,8} [0-9 ]{1,12}", 0..3),
        proptest::collection::vec(proptest::option::of(0u32..4), 0..3),
    )
        .prop_map(|(origin, media, order)| PeerDescribed { origin, media, order })
}
