//! Each clause of the leak check finds what it names on a hand-built trace,
//! and passes the datagram that keeps to its network.

use std::net::SocketAddr;

use super::{HomeLeaks, Leak};

const HOME_A: &str = "192.0.2.10:5060";
const ALICE: &str = "192.0.2.1:5060";
const HOME_B: &str = "198.51.100.10:5060";
const BOB: &str = "198.51.100.1:5060";

fn at(addr: &str) -> SocketAddr {
    addr.parse().expect("an address")
}

fn check() -> HomeLeaks {
    HomeLeaks::new().network("north", at(HOME_A), &[at(ALICE)]).network(
        "south",
        at(HOME_B),
        &[at(BOB)],
    )
}

/// An INVITE from `via_host`, its top Via on `branch` with the trailing
/// parameters `via_params`, on `call_id` and From-tag `from_tag`, its body
/// `body`.
fn invite(
    via_host: &str,
    branch: &str,
    via_params: &str,
    call_id: &str,
    from_tag: &str,
    body: &str,
) -> Vec<u8> {
    format!(
        "INVITE sip:5551000@example.invalid SIP/2.0\r\n\
         Via: SIP/2.0/UDP {via_host};branch={branch}{via_params}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:5552000@example.invalid>;tag={from_tag}\r\n\
         To: <sip:5551000@example.invalid>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:{via_host}>\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn caller_invite() -> (SocketAddr, SocketAddr, Vec<u8>) {
    (at(ALICE), at(HOME_A), invite(ALICE, "z9hG4bKcaller7", "", "c1@192.0.2.1", "tag-alice", ""))
}

fn b_leg(via_params: &str, call_id: &str, body: &str) -> Vec<u8> {
    invite(HOME_B, "z9hG4bKminted9", via_params, call_id, "tag-minted", body)
}

#[test]
fn a_datagram_between_a_party_and_another_networks_home_is_a_socket_leak() {
    let sent_from_a = (at(HOME_A), at(BOB), b_leg("", "b1@198.51.100.10", ""));
    let leaks = check().leaks(&[caller_invite(), sent_from_a]);
    assert!(leaks.contains(&Leak::Socket { at: 1, from: at(HOME_A), to: at(BOB) }), "{leaks:?}");
    let sent_from_b = (at(HOME_B), at(BOB), b_leg("", "b1@198.51.100.10", ""));
    assert_eq!(check().leaks(&[caller_invite(), sent_from_b]), vec![]);
}

#[test]
fn another_homes_address_or_name_is_an_address_leak_wherever_it_stands() {
    let named = |body: &str| (at(HOME_B), at(BOB), b_leg(";received=192.0.2.10", "b1@x", body));
    let leaks = check().leaks(&[named("")]);
    assert_eq!(
        leaks,
        vec![Leak::Address { at: 0, home: "north".into(), stated: "192.0.2.10".into() }]
    );
    let origin = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\n";
    let in_origin = (at(HOME_B), at(BOB), b_leg("", "b1@x", origin));
    assert_eq!(check().leaks(&[in_origin]).len(), 1, "an o= line states a leg's home");
    let encoded = (at(HOME_B), at(BOB), b_leg(";x=abc%40192.0.2.10%3A5060", "b1@x", ""));
    assert_eq!(check().leaks(&[encoded]).len(), 1, "percent-encoded in a parameter");
    let longer = (at(HOME_B), at(BOB), b_leg(";x=192.0.2.100", "b1@x", ""));
    assert_eq!(check().leaks(&[longer]), vec![], "a longer address is not the home's");
    let by_name = (at(HOME_B), at(BOB), b_leg(";x=north", "b1@x", ""));
    assert_eq!(check().leaks(&[by_name]).len(), 1, "the home's name");
}

/// A 481 on `branch`, `call_id` and From-tag `from_tag`, as a home answers
/// a request.
fn refusal(branch: &str, call_id: &str, from_tag: &str) -> Vec<u8> {
    format!(
        "SIP/2.0 481 Call/Transaction Does Not Exist\r\n\
         Via: SIP/2.0/UDP {BOB};branch={branch}\r\n\
         From: <sip:5552000@example.invalid>;tag={from_tag}\r\n\
         To: <sip:5551000@example.invalid>;tag=t481\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 CANCEL\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

#[test]
fn what_a_party_sends_and_its_own_answer_are_judged_on_the_socket_alone() {
    let stating = invite(BOB, "z9hG4bKcaller7", ";x=192.0.2.10", "c1@192.0.2.1", "tag-alice", "");
    let trace = [caller_invite(), (at(BOB), at(HOME_B), stating.clone())];
    assert_eq!(check().leaks(&trace), vec![], "bob states what he chose");
    let wrong = [caller_invite(), (at(BOB), at(HOME_A), stating.clone())];
    assert_eq!(check().leaks(&wrong), vec![Leak::Socket { at: 1, from: at(BOB), to: at(HOME_A) }]);
    let answer = refusal("z9hG4bKcaller7", "c1@192.0.2.1", "tag-alice");
    let trace = [caller_invite(), (at(BOB), at(HOME_B), stating), (at(HOME_B), at(BOB), answer)];
    assert_eq!(check().leaks(&trace), vec![], "the answer echoes bob's own request");
    let unasked = refusal("z9hG4bKother3", "c1@192.0.2.1", "tag-alice");
    let leaks = check().leaks(&[caller_invite(), (at(HOME_B), at(BOB), unasked)]);
    assert!(
        leaks.iter().any(|l| matches!(l, Leak::Caller { what: "Call-ID header", .. })),
        "a response to no request of bob's: {leaks:?}"
    );
}

#[test]
fn an_answer_to_a_partys_own_request_still_leaks_a_caller_it_did_not_state() {
    let own = invite(BOB, "z9hG4bKbob4", "", "b1@198.51.100.10", "tag-bob", "");
    let answer = refusal("z9hG4bKbob4", "b1@198.51.100.10", "tag-alice");
    let trace = [caller_invite(), (at(BOB), at(HOME_B), own), (at(HOME_B), at(BOB), answer)];
    let leaks = check().leaks(&trace);
    assert!(
        leaks.contains(&Leak::Caller { at: 2, what: "From or To tag", value: "tag-alice".into() }),
        "bob's request stated his own tag, not alice's: {leaks:?}"
    );
}

#[test]
fn a_callers_identifiers_cross_only_inside_the_call_mark_and_its_branch_never() {
    let marked = b_leg(";cr=w0%7Cc1%40192.0.2.1%7Ctag-alice", "b1@x", "");
    let trace = [caller_invite(), (at(HOME_B), at(BOB), marked)];
    assert_eq!(check().leaks(&trace), vec![], "the mark carries them");
    let dialled = b_leg("", "1-c1@192.0.2.1", "");
    let trace = [caller_invite(), (at(HOME_B), at(BOB), dialled)];
    assert_eq!(check().leaks(&trace), vec![], "a dialled leg's own Call-ID, ADR-0059");
    let prefixed = b_leg("", "x-c1@192.0.2.1", "");
    let leaks = check().leaks(&[caller_invite(), (at(HOME_B), at(BOB), prefixed)]);
    assert!(leaks.iter().any(|l| matches!(l, Leak::Caller { what: "Call-ID header", .. })));
    let relayed_call_id = b_leg("", "c1@192.0.2.1", "");
    let leaks = check().leaks(&[caller_invite(), (at(HOME_B), at(BOB), relayed_call_id)]);
    assert!(
        leaks.iter().any(|l| matches!(l, Leak::Caller { what: "Call-ID header", .. })),
        "{leaks:?}"
    );
    let relayed_branch = b_leg(";x=z9hG4bKcaller7", "b1@x", "");
    let leaks = check().leaks(&[caller_invite(), (at(HOME_B), at(BOB), relayed_branch)]);
    assert!(leaks.iter().any(|l| matches!(l, Leak::Caller { what: "branch in the text", .. })));
    let tag_in_body = b_leg("", "b1@x", "tag-alice");
    let leaks = check().leaks(&[caller_invite(), (at(HOME_B), at(BOB), tag_in_body)]);
    assert!(leaks.iter().any(|l| matches!(l, Leak::Caller { what: "From-tag", .. })));
}

/// An INVITE from `via_host` to `ruri` on `call_id`, its To `to`, its
/// Contact `contact` and its further header lines `extra`, its From-tag and
/// branch minted from `id`.
fn addressed(
    (id, call_id): (&str, &str),
    via_host: &str,
    (ruri, to): (&str, &str),
    (contact, extra): (&str, &str),
) -> Vec<u8> {
    format!(
        "INVITE {ruri} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {via_host};branch=z9hG4bK{id}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:5552000@example.invalid>;tag=tag-{id}\r\n\
         To: {to}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:{contact}>\r\n\
         {extra}\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// alice's INVITE to the node on `call_id`, to `ruri`, its To `to`, with
/// the further header lines `extra`.
fn written_by_alice(call_id: &str, (ruri, to): (&str, &str), extra: &str) -> Datagram {
    let raw = addressed(("caller", call_id), ALICE, (ruri, to), (ALICE, extra));
    (at(ALICE), at(HOME_A), raw)
}

/// The INVITE home B sends bob on the dialled leg of the caller's Call-ID
/// `caller`, to `ruri`, its To `to`, its Contact `contact`, with the further
/// header lines `extra`.
fn sent_to_bob(caller: &str, (ruri, to): (&str, &str), (contact, extra): (&str, &str)) -> Datagram {
    let raw = addressed(("minted", &format!("1-{caller}")), HOME_B, (ruri, to), (contact, extra));
    (at(HOME_B), at(BOB), raw)
}

type Datagram = (SocketAddr, SocketAddr, Vec<u8>);

const CALL: &str = "caller@example.invalid";

#[test]
fn a_line_a_party_of_the_call_wrote_crosses_as_written_and_no_other() {
    let (ruri, to) = (format!("sip:1555@{HOME_A}"), format!("<sip:1555@{HOME_A}>"));
    let pai = format!("P-Asserted-Identity: <sip:5552000@{HOME_A}>\r\n");
    let alice = written_by_alice(CALL, (&ruri, &to), &pai);
    let relayed = sent_to_bob(CALL, (&ruri, &format!("{to};tag=x")), (HOME_B, &pai));
    assert_eq!(check().leaks(&[alice.clone(), relayed]), vec![], "her lines, as she wrote them");
    let contact = sent_to_bob(CALL, ("sip:1555@198.51.100.1", &to), (HOME_A, ""));
    let leaks = check().leaks(&[alice.clone(), contact]);
    assert_eq!(leaks.len(), 1, "a Contact naming the north home is the stack's: {leaks:?}");
    let renamed = format!("P-Called-Party-ID: <sip:5552000@{HOME_A}>\r\n");
    let other_name = sent_to_bob(CALL, ("sip:1555@198.51.100.1", &to), (HOME_B, &renamed));
    let leaks = check().leaks(&[alice.clone(), other_name]);
    assert_eq!(leaks.len(), 1, "her value under a header she did not write: {leaks:?}");
    let before = sent_to_bob(CALL, ("sip:1555@198.51.100.1", &to), (HOME_B, ""));
    let leaks = check().leaks(&[before, alice]);
    assert_eq!(leaks.len(), 1, "a line sent before she wrote it is the stack's: {leaks:?}");
}

#[test]
fn a_value_is_the_partys_only_whole_up_to_its_parameters() {
    let to_prefix = "<sip:1555@192.0.2.1";
    let alice = written_by_alice(CALL, ("sip:1555@198.51.100.1", "sip:1555@192.0.2.1"), "");
    let longer = sent_to_bob(CALL, ("sip:1555@198.51.100.1", "sip:1555@192.0.2.10"), (HOME_B, ""));
    let leaks = check().leaks(&[alice, longer]);
    assert_eq!(leaks.len(), 1, "her To is a prefix of the stack's, not its value: {leaks:?}");
    let alice = written_by_alice(CALL, ("sip:1555@198.51.100.1", &format!("{to_prefix}>")), "");
    let shifted = format!("\"{HOME_A}\" {to_prefix}>");
    let named = sent_to_bob(CALL, ("sip:1555@198.51.100.1", &shifted), (HOME_B, ""));
    let leaks = check().leaks(&[alice, named]);
    assert_eq!(leaks.len(), 1, "a display name the stack wrote before her URI: {leaks:?}");
    let alice = written_by_alice(CALL, ("sip:1555@198.51.100.1", "<sip:1555@x>;p=1"), "");
    let param = format!("<sip:1555@x>;p={HOME_A}");
    let in_param = sent_to_bob(CALL, ("sip:1555@198.51.100.1", &param), (HOME_B, ""));
    let leaks = check().leaks(&[alice, in_param]);
    assert_eq!(leaks.len(), 1, "a parameter is read after her value: {leaks:?}");
}

#[test]
fn a_request_line_is_the_partys_only_on_a_uri_it_stated_exactly() {
    let ruri = format!("sip:1555@{HOME_A}");
    let alice = written_by_alice(CALL, (&ruri, "<sip:1555@x>"), "");
    let kept = sent_to_bob(CALL, (&ruri, "<sip:1555@x>"), (HOME_B, ""));
    assert_eq!(check().leaks(&[alice.clone(), kept]), vec![], "her Request-URI, as written");
    let phone = format!("{ruri};user=phone");
    let appended = sent_to_bob(CALL, (&phone, "<sip:1555@x>"), (HOME_B, ""));
    let leaks = check().leaks(&[alice, appended]);
    assert_eq!(leaks.len(), 1, "a parameter appended to her Request-URI: {leaks:?}");
    let refer = format!("Refer-To: <sip:1555@{HOME_A}>\r\n");
    let referrer = written_by_alice(CALL, ("sip:1555@198.51.100.1", "<sip:1555@x>"), &refer);
    let target = sent_to_bob(CALL, (&ruri, "<sip:1555@x>"), (HOME_B, ""));
    assert_eq!(check().leaks(&[referrer, target]), vec![], "a Refer-To URI, as written");
}

#[test]
fn a_line_is_excused_only_by_a_party_of_its_own_call() {
    let pai = format!("P-Asserted-Identity: <sip:5552000@{HOME_A}>\r\n");
    let alice = written_by_alice(CALL, ("sip:1555@198.51.100.1", "<sip:1555@x>"), &pai);
    let other = sent_to_bob(
        "other@example.invalid",
        ("sip:1555@198.51.100.1", "<sip:x@y>"),
        (HOME_B, &pai),
    );
    let leaks = check().leaks(&[alice.clone(), other]);
    assert_eq!(leaks.len(), 1, "another call's party wrote it: {leaks:?}");
    let contact = format!("{HOME_B};callRef=w0%7C{CALL}%7Ctag-caller");
    let target = ("sip:1555@198.51.100.1", "<sip:x@y>");
    let minted = addressed(("minted", "minted@example.invalid"), HOME_B, target, (&contact, &pai));
    let trace = [alice, (at(HOME_B), at(BOB), minted)];
    assert_eq!(check().leaks(&trace), vec![], "a leg its call mark ties to her call");
}

/// A response `status` sent `to` from `from` on `call_id`, its Via lines
/// `vias` in order and its To `to_line`.
fn response(
    (from, to): (&str, &str),
    status: &str,
    vias: &[String],
    (call_id, to_line): (&str, &str),
) -> Datagram {
    let vias: String = vias.iter().map(|v| format!("Via: {v}\r\n")).collect();
    let raw = format!(
        "SIP/2.0 {status}\r\n\
         {vias}\
         From: <sip:5552000@example.invalid>;tag=tag-x\r\n\
         To: {to_line}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes();
    (at(from), at(to), raw)
}

#[test]
fn a_via_or_what_a_response_echoes_of_the_nodes_request_is_no_partys() {
    let alice = written_by_alice(CALL, ("sip:1555@198.51.100.1", "<sip:1555@x>"), "");
    let to_bob = sent_to_bob(CALL, ("sip:1555@198.51.100.1", "<sip:1555@x>"), (HOME_B, ""));
    let dialled = format!("1-{CALL}");
    let south_via = format!("SIP/2.0/UDP {HOME_B};branch=z9hG4bKminted");
    let alice_via = format!("SIP/2.0/UDP {ALICE};branch=z9hG4bKcaller");
    let to = "<sip:1555@x>;tag=tag-y";
    let echo =
        response((BOB, HOME_B), "180 Ringing", std::slice::from_ref(&south_via), (&dialled, to));
    let relayed = response((HOME_A, ALICE), "180 Ringing", &[south_via, alice_via], (CALL, to));
    let leaks = check().leaks(&[alice.clone(), to_bob, echo, relayed]);
    assert_eq!(
        leaks.len(),
        1,
        "the node's south Via toward alice, bob having echoed it: {leaks:?}"
    );
    let north_to = format!("<sip:1555@{HOME_A}>");
    let invite = sent_to_bob(CALL, ("sip:1555@198.51.100.1", &north_to), (HOME_B, ""));
    let echoed_to = format!("{north_to};tag=tag-y");
    let bob_via = [format!("SIP/2.0/UDP {HOME_B};branch=z9hG4bKminted")];
    let echo = response((BOB, HOME_B), "180 Ringing", &bob_via, (&dialled, &echoed_to));
    let again = sent_to_bob(CALL, ("sip:1555@198.51.100.1", &north_to), (HOME_B, ""));
    let leaks = check().leaks(&[alice, invite, echo, again]);
    assert_eq!(leaks.len(), 2, "the node's To each time, bob having echoed it: {leaks:?}");
}
