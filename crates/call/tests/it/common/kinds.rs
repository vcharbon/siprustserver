//! Generators of the statements and advertisements a decision makes by
//! message kind.

use call::features::{
    AdvertiseCapabilitiesFeature, AdvertisedCapabilities, KindAdvertisement, KindStatement,
};
use call::message_kind::{Face, MessageKind, RequestKind, Statuses};
use proptest::prelude::*;

fn arb_request_kind() -> impl Strategy<Value = RequestKind> {
    prop_oneof![
        "[A-Z]{3,9}".prop_map(RequestKind::Method),
        Just(RequestKind::DialogCreatingInvite),
        Just(RequestKind::ReInvite),
    ]
}

fn arb_statuses() -> impl Strategy<Value = Statuses> {
    prop_oneof![
        (1u16..7).prop_map(Statuses::Class),
        (100u16..700).prop_map(Statuses::Code),
        Just(Statuses::Finals),
    ]
}

fn arb_message_kind() -> impl Strategy<Value = MessageKind> {
    prop_oneof![
        arb_request_kind().prop_map(MessageKind::Request),
        (arb_request_kind(), arb_statuses())
            .prop_map(|(to, statuses)| MessageKind::Response { to, statuses }),
    ]
}

fn arb_face() -> impl Strategy<Value = Face> {
    prop_oneof![Just(Face::Originator), Just(Face::Originated)]
}

fn arb_tokens() -> impl Strategy<Value = Option<Vec<String>>> {
    proptest::option::of(proptest::collection::vec("[a-z/]{1,12}", 0..3))
}

fn arb_advertised() -> impl Strategy<Value = AdvertisedCapabilities> {
    (arb_tokens(), arb_tokens(), arb_tokens())
        .prop_map(|(allow, supported, accept)| AdvertisedCapabilities { allow, supported, accept })
}

/// A call's advertisement arm: either face's set, and a few by kind.
pub fn arb_advertisement() -> impl Strategy<Value = AdvertiseCapabilitiesFeature> {
    let by_kind = (arb_message_kind(), arb_face(), arb_advertised())
        .prop_map(|(kind, toward, set)| KindAdvertisement { kind, toward, set });
    (
        proptest::option::of(arb_advertised()),
        proptest::option::of(arb_advertised()),
        proptest::collection::vec(by_kind, 0..3),
    )
        .prop_map(|(toward_originator, toward_originated, by_kind)| {
            AdvertiseCapabilitiesFeature { toward_originator, toward_originated, by_kind }
        })
}

/// A set's statements by kind, none to a few.
pub fn arb_kind_statements() -> impl Strategy<Value = Vec<KindStatement>> {
    let statement =
        (arb_message_kind(), proptest::option::of(arb_face()), super::arb_header_updates())
            .prop_map(|(kind, toward, headers)| KindStatement { kind, toward, headers });
    proptest::collection::vec(statement, 0..3)
}
