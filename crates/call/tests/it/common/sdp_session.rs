//! The proptest strategy of a leg's session state ([`LegSdpSession`]).

use call::model::{LegSdpSession, PeerDescribed};
use proptest::prelude::*;

pub(super) fn arb_sdp_session() -> impl Strategy<Value = LegSdpSession> {
    (
        proptest::option::of("[a-z0-9 .]{1,40}"),
        proptest::collection::vec("[a-z]{1,8} [0-9]{1,5} [A-Z/]{1,8} [0-9 ]{1,12}", 0..3),
        proptest::collection::vec(proptest::option::of(0u32..4), 0..3),
        (proptest::option::of("(a|b-[0-9]{1,2})"), proptest::option::of("[a-z0-9 .]{1,40}")),
        proptest::option::of("(a|b-[0-9]{1,2})"),
        proptest::option::of("[0-9]{1,20}"),
        (any::<bool>(), any::<u32>(), any::<bool>()),
        (
            proptest::option::of(any::<u64>()),
            proptest::option::of("[a-z0-9 .]{1,40}"),
            any::<bool>(),
            proptest::option::of(proptest::collection::vec(any::<u8>(), 0..64)),
        ),
        (
            any::<bool>(),
            proptest::option::of("[a-z0-9 .]{1,40}"),
            proptest::option::of(arb_peer_described()),
        ),
    )
        .prop_map(
            |(
                sent_origin,
                sent_media,
                sent_slots,
                (sent_slots_author, restated_from),
                session_author,
                session_id,
                (restated, exchanges_opened, has_restated),
                (sent_digest, absorbed_origin, sent_canonical, sent_description),
                (restated_in_place, author_origin, peer_described),
            )| {
                LegSdpSession {
                    sent_origin,
                    sent_digest,
                    sent_canonical,
                    sent_description,
                    absorbed_origin,
                    sent_media,
                    sent_slots,
                    sent_slots_author,
                    restated_from,
                    session_author,
                    session_id,
                    restated,
                    exchanges_opened,
                    has_restated,
                    restated_in_place,
                    author_origin,
                    peer_described: peer_described.map(Box::new),
                }
            },
        )
}

fn arb_peer_described() -> impl Strategy<Value = PeerDescribed> {
    (
        "[a-z0-9 .]{1,40}",
        proptest::collection::vec("[a-z]{1,8} [0-9]{1,5} [A-Z/]{1,8} [0-9 ]{1,12}", 0..3),
        proptest::collection::vec(proptest::option::of(0u32..4), 0..3),
    )
        .prop_map(|(origin, media, order)| PeerDescribed { origin, media, order })
}
