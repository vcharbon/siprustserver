//! Each request, byte for byte: its keys sorted, the flags on every `offer`
//! and `answer`.

use std::net::IpAddr;

use rtpengine_ng::request::callback_text;
use rtpengine_ng::{Learning, Request, Side};

fn text(request: &Request) -> String {
    String::from_utf8(request.body()).unwrap()
}

#[test]
fn an_opening_offer_carries_the_flags_the_placeholder_replace_and_the_interfaces() {
    let offer = Request::offer("example-1", "SDP", Some(["a", "b"]), true);
    assert_eq!(
        text(&offer),
        "d7:call-id9:example-17:command5:offer9:directionl1:a1:be17:endpoint-learning3:off\
         5:flagsl13:port latching13:strict sourcee8:from-tag6:caller7:replacel12:zero addresse\
         3:sdp3:SDPe"
    );
}

#[test]
fn an_offer_naming_no_interface_carries_no_direction() {
    let offer = text(&Request::offer("example-1", "SDP", None, false));
    assert!(!offer.contains("direction"), "{offer}");
    assert!(!offer.contains("replace"), "{offer}");
    assert!(offer.contains("5:flagsl13:port latching13:strict sourcee"), "{offer}");
}

#[test]
fn the_callee_side_is_stated_from_the_caller_tag_and_the_caller_side_with_the_tags_swapped() {
    let callee = text(&Request::answer("example-1", Side::Callee, "SDP", false));
    assert_eq!(
        callee,
        "d7:call-id9:example-17:command6:answer17:endpoint-learning3:off\
         5:flagsl13:port latching13:strict sourcee8:from-tag6:caller3:sdp3:SDP6:to-tag6:calleee"
    );
    let caller = text(&Request::answer("example-1", Side::Caller, "SDP", false));
    assert!(caller.contains("8:from-tag6:callee"), "{caller}");
    assert!(caller.contains("6:to-tag6:caller"), "{caller}");
}

#[test]
fn a_learned_side_is_stated_with_the_key_heuristic_beside_the_two_flags() {
    let learned = Request::answer("example-1", Side::Callee, "SDP", false);
    assert_eq!(
        text(&learned.learning(Learning::Heuristic)),
        "d7:call-id9:example-17:command6:answer17:endpoint-learning9:heuristic\
         5:flagsl13:port latching13:strict sourcee8:from-tag6:caller3:sdp3:SDP6:to-tag6:calleee"
    );
    let pinned = Request::answer("example-1", Side::Caller, "SDP", false).learning(Learning::Off);
    assert!(text(&pinned).contains("17:endpoint-learning3:off5:flags"), "{}", text(&pinned));
}

#[test]
fn a_callback_address_is_the_last_key_an_ipv4_address_bare_an_ipv6_one_in_brackets() {
    let offer = Request::offer("example-1", "SDP", None, true);
    let offer = text(&offer.with_callback(IpAddr::from([192, 0, 2, 77])));
    assert!(offer.ends_with("3:sdp3:SDP15:xmlrpc-callback10:192.0.2.77e"), "{offer}");
    let v6: IpAddr = "2001:db8::30".parse().unwrap();
    let answer = Request::answer("example-1", Side::Callee, "SDP", false).with_callback(v6);
    assert!(text(&answer).ends_with("15:xmlrpc-callback14:[2001:db8::30]e"), "{}", text(&answer));
}

#[test]
fn an_ipv4_mapped_callback_address_is_stated_as_its_ipv4_address() {
    let mapped: IpAddr = "::ffff:192.0.2.77".parse().unwrap();
    assert_eq!(callback_text(mapped), "192.0.2.77");
}

#[test]
fn a_delete_is_by_the_caller_tag_at_once() {
    assert_eq!(
        text(&Request::delete("example-1")),
        "d7:call-id9:example-17:command6:delete12:delete delayi0e8:from-tag6:callere"
    );
}

#[test]
fn a_list_states_its_limit_and_a_query_its_call() {
    assert_eq!(text(&Request::list(1000)), "d7:command4:list5:limiti1000ee");
    assert_eq!(text(&Request::query("example-1")), "d7:call-id9:example-17:command5:querye");
}
