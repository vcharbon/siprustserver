//! `StrictRouteShuffleOnSend` (RFC 3261 §16.6 step 6): the swap shown, shown
//! missing, and not at this vantage.

use crate::rules::Obligation;
use crate::verdict::{Decision, Evidence, Finding};
use crate::wire::{Msg, WireView};

use super::super::{StrictRouteRewriteHandled, StrictRouteShuffleOnSend};
use super::{hop_msg, hop_response, invite, obs, ALICE};

const HOP: &str = "127.0.0.1:5080";
const S1: &str = "<sip:s1@127.0.0.1:5095>";
const S2: &str = "<sip:s2@127.0.0.1:5096>";
const TARGET: &str = "<sip:bob@127.0.0.1:5070>";

/// A request the hop forwarded, stating `route` at the top of its Route set
/// (`""` = no Route header at all).
fn forwarded(route: &str) -> Msg {
    let row = if route.is_empty() { String::new() } else { format!("Route: {route}\r\n") };
    let head = format!(
        "INVITE sip:bob@127.0.0.1:5070 SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-r\r\n\
             {row}\
             From: <sip:alice@127.0.0.1>;tag=at\r\n\
             To: <sip:bob@127.0.0.1>\r\n\
             Call-ID: c1\r\n\
             CSeq: 1 INVITE\r\n\
             Max-Forwards: 70\r\n\
             Content-Length: 0\r\n\r\n"
    );
    let mut m = invite(1_000, 1);
    m.head = Some(head.into_bytes());
    m
}

fn shuffle(msgs: &[Msg]) -> Vec<Finding> {
    StrictRouteShuffleOnSend.eval(&WireView { msgs, obs: &obs(msgs) })
}

#[test]
fn a_loose_topmost_route_is_compliant() {
    let f = shuffle(&[forwarded("<sip:proxy@127.0.0.1;lr>")]);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Compliant), "{:?}", f[0].decision);
}

/// A strict topmost Route alone tells nothing: the swap itself may have left
/// it there, and only the request forwarded says which Request-URI was owed.
#[test]
fn a_strict_topmost_route_with_no_request_forwarded_in_view_is_undecidable() {
    let originated = forwarded("<sip:proxy@127.0.0.1>");
    let past_the_view = forward_of("sip:s1@127.0.0.1:5095", &[S2, TARGET]);
    for msg in [originated, past_the_view] {
        let f = shuffle(&[msg]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(matches!(f[0].decision, Decision::Undecidable(_)), "{:?}", f[0].decision);
    }
}

/// A request taken whose header block the vantage lost says no more than one
/// it never carried.
#[test]
fn a_strict_topmost_route_over_an_unreadable_request_is_undecidable() {
    let mut taken = hop_msg(1_000, ALICE, HOP, "sip:bob@h", &["z9hG4bK-in"], &[S1, S2]);
    taken.head = None;
    let f = shuffle(&[taken, forward_of("sip:s1@127.0.0.1:5095", &[S2, TARGET])]);
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(matches!(f[0].decision, Decision::Undecidable(_)), "{:?}", f[0].decision);
}

/// A request that named no strict Route owed no swap of its own: a strict one
/// on the copy is the hop's. Under the Request-URI it took no swap ran; under
/// another the hop may have lifted a Route it added.
#[test]
fn a_strict_route_the_hop_added_is_charged_only_under_the_request_uri_it_took() {
    let taken = hop_msg(1_000, ALICE, HOP, "sip:bob@127.0.0.1:5070", &["z9hG4bK-in"], &[]);
    let kept = shuffle(&[taken.clone(), forward_of("sip:bob@127.0.0.1:5070", &[S2])]);
    let Decision::Violated(Evidence::HeaderValueRejected { header, value, expected, .. }) =
        &kept[0].decision
    else {
        panic!("strict-route evidence: {:?}", kept[0].decision)
    };
    assert_eq!((header.as_str(), value.as_str()), ("Route", "sip:s2@127.0.0.1:5096"));
    assert!(expected.contains(";lr"), "{expected}");
    let lifted = shuffle(&[taken, forward_of("sip:s1@127.0.0.1:5095", &[S2, TARGET])]);
    assert!(matches!(lifted[0].decision, Decision::Undecidable(_)), "{:?}", lifted[0].decision);
}

/// The swap leaves the request it pushed down at the top of the Route set:
/// paired with the request the hop took, a Request-URI that is a strict
/// route that request named is the swap having run.
#[test]
fn a_swapped_forward_paired_with_what_it_took_is_compliant() {
    let taken = |route: &str| {
        let mut m = forwarded(route);
        m.src = "127.0.0.1:5050".to_string();
        m.dst = ALICE.to_string();
        m.via_branch = Some("z9hG4bK-r".to_string());
        m
    };
    let sent = |request_uri: &str| {
        let head = format!(
            "INVITE {request_uri} SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\n\
                 Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-fwd\r\n\
                 Via: SIP/2.0/UDP 127.0.0.1:5050;branch=z9hG4bK-r\r\n\
                 Route: <sip:bob@127.0.0.1:5070>\r\n\
                 From: <sip:alice@127.0.0.1>;tag=at\r\n\
                 To: <sip:bob@127.0.0.1>\r\n\
                 Call-ID: c1\r\n\
                 CSeq: 1 INVITE\r\n\
                 Content-Length: 0\r\n\r\n"
        );
        let mut m = invite(2_000, 1);
        m.via_branch = Some("z9hG4bK-fwd".to_string());
        m.head = Some(head.into_bytes());
        m
    };
    let strict_hop = "<sip:strict@127.0.0.1>";
    let f = shuffle(&[taken(strict_hop), sent("sip:strict@127.0.0.1")]);
    let swap = f.iter().find(|f| f.anchor == 1).expect("the forward is an occasion");
    assert!(matches!(swap.decision, Decision::Compliant), "{:?}", swap.decision);

    let f = shuffle(&[taken(strict_hop), sent("sip:other@127.0.0.1")]);
    let swap = f.iter().find(|f| f.anchor == 1).expect("the forward is an occasion");
    assert!(matches!(swap.decision, Decision::Violated(_)), "not the route it named");
}

/// A hop that forwards from another socket than the one it took the request
/// at, tied to it by its own 100 on that request, swapped what it took.
#[test]
fn a_swapped_forward_from_a_second_socket_of_the_hop_is_compliant() {
    let taken = {
        let mut m = forwarded("<sip:strict@127.0.0.1>");
        m.src = "127.0.0.1:5050".to_string();
        m.dst = ALICE.to_string();
        m.via_branch = Some("z9hG4bK-r".to_string());
        m
    };
    let mut trying_back =
        hop_response(1_500, "127.0.0.1:41000", "127.0.0.1:5050", 100, "z9hG4bK-r", 1);
    trying_back.to_tag = None;
    let head = "INVITE sip:strict@127.0.0.1 SIP/2.0\r\nMax-Forwards: 70\r\n\
                Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-fwd\r\n\
                Via: SIP/2.0/UDP 127.0.0.1:5050;branch=z9hG4bK-r\r\n\
                Route: <sip:bob@127.0.0.1:5070>\r\n\
                From: <sip:alice@127.0.0.1>;tag=at\r\nTo: <sip:bob@127.0.0.1>\r\n\
                Call-ID: c1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
    let mut sent = invite(2_000, 1);
    sent.src = "127.0.0.1:41000".to_string();
    sent.via_branch = Some("z9hG4bK-fwd".to_string());
    sent.head = Some(head.as_bytes().to_vec());
    let f = shuffle(&[taken, trying_back, sent]);
    let swap = f.iter().find(|f| f.anchor == 2).expect("the forward is an occasion");
    assert!(matches!(swap.decision, Decision::Compliant), "{:?}", swap.decision);
}

/// What `HOP` forwarded on the branch it took, sent to s2.
fn forward_of(request_uri: &str, routes: &[&str]) -> Msg {
    hop_msg(2_000, HOP, "127.0.0.1:5096", request_uri, &["z9hG4bK-out", "z9hG4bK-in"], routes)
}

fn violated_at(f: &[Finding], anchor: usize) -> bool {
    f.iter().any(|f| f.anchor == anchor && matches!(f.decision, Decision::Violated(_)))
}

/// §16.6 step 6 lifts the FIRST strict Route, not any one of them.
#[test]
fn a_shuffle_lifting_a_later_strict_route_is_violated() {
    let taken = hop_msg(1_000, ALICE, HOP, "sip:bob@127.0.0.1:5070", &["z9hG4bK-in"], &[S1, S2]);
    let sent = forward_of("sip:s2@127.0.0.1:5096", &[S1, TARGET]);
    assert!(violated_at(&shuffle(&[taken, sent]), 1), "the wrong strict route was lifted");
}

/// The §16.4 rewrite ran but the step 6 swap did not: the strict hop left
/// on top was owed the Request-URI.
#[test]
fn a_skipped_shuffle_after_the_strict_route_restore_is_violated() {
    let taken = hop_msg(1_000, ALICE, HOP, &format!("sip:{HOP}"), &["z9hG4bK-in"], &[S2, TARGET]);
    let sent = forward_of("sip:bob@127.0.0.1:5070", &[S2]);
    assert!(violated_at(&shuffle(&[taken, sent]), 1), "the swap never ran");
}

/// The proxy pops its own loose Route (§16.4), and the first strict Route
/// left is owed the Request-URI: both strict-route rules charge lifting
/// another one.
#[test]
fn a_wrong_lift_after_popping_its_own_loose_route_is_violated() {
    let own = format!("<sip:{HOP};lr>");
    let taken = hop_msg(
        1_000,
        ALICE,
        HOP,
        "sip:bob@127.0.0.1:5070",
        &["z9hG4bK-in"],
        &[own.as_str(), S1, S2],
    );
    let sent = forward_of("sip:s2@127.0.0.1:5096", &[S1, TARGET]);
    let msgs = [taken, sent];
    assert!(violated_at(&shuffle(&msgs), 1), "shuffle-on-send charges the wrong lift");
    let rewrite = StrictRouteRewriteHandled.eval(&WireView { msgs: &msgs, obs: &obs(&msgs) });
    assert!(violated_at(&rewrite, 0), "the rewrite was owed s1: {rewrite:?}");

    let right = forward_of("sip:s1@127.0.0.1:5095", &[S2, TARGET]);
    let msgs = [msgs[0].clone(), right];
    let rewrite = StrictRouteRewriteHandled.eval(&WireView { msgs: &msgs, obs: &obs(&msgs) });
    assert!(
        rewrite.iter().any(|f| f.anchor == 0 && matches!(f.decision, Decision::Compliant)),
        "{rewrite:?}"
    );
}

/// A request stating no route set is routed through nothing, and a vantage
/// with no header block cannot say whether it stated one.
#[test]
fn a_routeless_or_byte_less_request_is_no_occasion() {
    assert!(shuffle(&[forwarded("")]).is_empty());
    assert!(shuffle(&[invite(1_000, 1)]).is_empty());
}
