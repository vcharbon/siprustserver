//! The readers that set one list a peer states beside another: the ranges of
//! `Accept`, the session attributes of a description beside its streams, the
//! parameters and escaped headers of two URIs. Both lists grow along the
//! axis, so an operation that visits their product shows its square.

use std::hint::black_box;

use sip_message::generators::CapabilitySet;
use sip_message::header::Uri;
use sip_message::{answer_from_own, sdp_media_equivalent, FormatPreference, SipHeader, SipStr};

use super::ops::Op;
use super::{breach, cost, counter, Case, Growth};

const SESSION: &str =
    "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n";

/// Fails where `op` costs more than in proportion to its axis.
fn assert_linear(name: &'static str, axis: &'static str, op: fn(usize) -> Op) {
    let (small, large) = (100, 400);
    let case = Case { name, axis, op, table: &[], gate: None };
    let mut counter = counter();
    let at_small = cost(&mut counter, &mut op(small));
    let at_large = cost(&mut counter, &mut op(large));
    let breach = breach(&case, (small, at_small), (large, at_large), Growth::Linear);
    assert_eq!(breach, None);
}

/// One line of `n` parts.
fn listed(n: usize, part: impl Fn(usize) -> String) -> String {
    (0..n).map(part).collect()
}

fn relayed_accept(n: usize) -> Op {
    let ranges = listed(n, |k| format!("a/b{k},"));
    let received = vec![SipHeader { name: SipStr::owned("Accept"), value: SipStr::owned(&ranges) }];
    let stated = CapabilitySet::relayed(&received);
    assert_eq!(stated.accept().map(<[_]>::len), Some(n), "every range is kept");
    Box::new(move || {
        black_box(CapabilitySet::relayed(&received));
    })
}

#[test]
fn the_accepted_ranges_are_read_in_linear_time() {
    assert_linear("relayed Accept", "media ranges", relayed_accept);
}

/// A description of `n` lines of `session_line`, then `n` live streams of
/// `stream_line` each.
fn described(
    n: usize,
    session_line: impl Fn(usize) -> String,
    stream_line: impl Fn(usize) -> String,
) -> Vec<u8> {
    let session = listed(n, session_line);
    let streams = listed(n, |k| format!("m=audio 4000 RTP/AVP 0\r\n{}", stream_line(k)));
    format!("{SESSION}{session}{streams}").into_bytes()
}

fn answer(n: usize) -> Op {
    let sdp = described(n, |k| format!("a=x-s:{k}\r\n"), |_| String::new());
    let answer = answer_from_own(&sdp, &sdp, FormatPreference::Offerer, None);
    let answer = String::from_utf8(answer.expect("an answer")).expect("text");
    assert_eq!(answer.matches("m=audio 4000 RTP/AVP 0\r\n").count(), n, "each stream is answered");
    Box::new(move || {
        black_box(answer_from_own(&sdp, &sdp, FormatPreference::Offerer, None));
    })
}

#[test]
fn an_answer_reads_the_session_section_once() {
    assert_linear("answer_from_own", "session attributes and streams", answer);
}

/// `sdp` compared with itself under another origin.
fn compared(sdp: Vec<u8>) -> Op {
    let other = String::from_utf8(sdp.clone()).expect("text").replace("o=alice", "o=bob");
    assert!(sdp_media_equivalent(&sdp, other.as_bytes()));
    Box::new(move || {
        black_box(sdp_media_equivalent(&sdp, other.as_bytes()));
    })
}

fn compared_attributes(n: usize) -> Op {
    compared(described(n, |k| format!("a=x-s{k}:1\r\n"), |k| format!("a=x-m{k}:1\r\n")))
}

fn compared_bandwidths(n: usize) -> Op {
    compared(described(n, |k| format!("b=X-{k}:1\r\n"), |_| String::new()))
}

fn compared_stream_attributes(n: usize) -> Op {
    let own = listed(n, |k| format!("a=x-m{k}:1\r\n"));
    let session = listed(n, |k| format!("a=x-s{k}:1\r\n"));
    compared(format!("{SESSION}{session}m=audio 4000 RTP/AVP 0\r\n{own}").into_bytes())
}

/// The connection line's tokens grow with the streams that take them.
fn compared_connection(n: usize) -> Op {
    let sdp = String::from_utf8(described(n, |_| String::new(), |_| String::new())).expect("text");
    let tokens = listed(n, |k| format!(" t{k}"));
    compared(sdp.replace("c=IN IP4 192.0.2.10", &format!("c=IN IP4{tokens}")).into_bytes())
}

#[test]
fn session_attributes_are_compared_once_for_all_streams() {
    assert_linear("sdp_media_equivalent", "session attributes and streams", compared_attributes);
}

#[test]
fn attributes_of_the_two_levels_are_matched_by_name_in_linear_time() {
    assert_linear("sdp_media_equivalent", "attributes of each level", compared_stream_attributes);
}

#[test]
fn session_bandwidths_are_compared_once_for_all_streams() {
    assert_linear("sdp_media_equivalent", "session bandwidths and streams", compared_bandwidths);
}

#[test]
fn a_session_connection_is_compared_once_for_all_streams() {
    assert_linear("sdp_media_equivalent", "connection tokens and streams", compared_connection);
}

/// Two URIs of the same `n` parts, the second in the reverse order.
fn two_uris(n: usize, open: char, joiner: char, part: fn(usize) -> String) -> [Uri; 2] {
    let parts: Vec<String> = (0..n).map(part).collect();
    let reversed: Vec<String> = parts.iter().rev().cloned().collect();
    [parts, reversed].map(|parts| {
        let text = format!("sip:bob@example.com{open}{}", parts.join(&joiner.to_string()));
        Uri::parse(&SipStr::owned(&text)).expect("the fixture parses")
    })
}

fn compared_uris([a, b]: [Uri; 2]) -> Op {
    assert!(a.reproduces(&b));
    Box::new(move || {
        black_box(a.reproduces(&b));
    })
}

fn uri_params(n: usize) -> Op {
    compared_uris(two_uris(n, ';', ';', |k| format!("p{k}=v{k}")))
}

fn uri_headers(n: usize) -> Op {
    compared_uris(two_uris(n, '?', '&', |k| format!("h{k}=v{k}")))
}

#[test]
fn uri_parameters_are_compared_in_linear_time() {
    assert_linear("Uri::reproduces", "uri-parameters", uri_params);
}

#[test]
fn escaped_headers_are_compared_in_linear_time() {
    assert_linear("Uri::reproduces", "escaped headers", uri_headers);
}
