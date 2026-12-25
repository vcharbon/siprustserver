use std::sync::Arc;

use metric_catalogue::OVERFLOW;
use sip_message::parser::custom::CustomParser;
use sip_message::parser::SipParser;
use sip_message::{Method, Transport};

use super::row::KINDS;
use super::*;
use crate::limit::Over;
use crate::stream::Insecure;

const TLS_IN: (Transport, OpenedBy) = (Transport::Tls, OpenedBy::Peer);

fn name(text: &str) -> PeerName {
    PeerName::new(text).expect("a peer name")
}

fn series(text: &str) -> usize {
    text.lines().filter(|line| !line.starts_with('#')).count()
}

/// Counts something in every family for `peer`.
fn meet(traffic: &Traffic, peer: Option<&PeerName>) {
    let row = traffic.met(peer);
    let mut connection = Counted::open(row.clone(), TLS_IN);
    connection.ended = CloseReason::PeerClosed;
    row.message(Transport::Tls, Direction::In, MessageKind::of_written(b"INVITE sip:a SIP/2.0"));
    row.dialled(DialResult::Opened);
    row.unreached();
    row.strayed();
    row.limited(Over::Refused, MessageKind::of_method("INVITE"));
}

#[test]
fn the_number_of_series_is_bounded_whatever_the_number_of_peers() {
    let traffic = Traffic::of_at_most(8);
    for n in 0..10_000 {
        meet(&traffic, Some(&name(&format!("box-{n}.example.net"))));
    }
    let text = traffic.prometheus_text();
    assert_eq!(series(&text), (8 + 1) * FAMILIES.len());
    let past = format!("sip_net_dials_total{{peer=\"{OVERFLOW}\",result=\"opened\"}} 9992");
    assert!(text.contains(&past), "{text}");
    for family in FAMILIES {
        assert_eq!(family.check(&text), Ok(()));
    }
    let first = traffic.of(Some(&name("box-0.example.net")));
    assert_eq!(first.dials(DialResult::Opened), 1, "one met before the bound keeps its own");
}

/// A route may state any name, one a caller chose included.
#[test]
fn a_name_no_endpoint_met_takes_no_label() {
    let traffic = Traffic::of_at_most(8);
    for n in 0..100 {
        let ghost = name(&format!("ghost-{n}.example.net"));
        traffic.of(Some(&ghost)).unreached();
        assert_eq!(traffic.label(&ghost), OVERFLOW);
    }
    assert_eq!(traffic.past_the_bound.messages_unreached(), 100);
    let trunk = name("trunk.example.net");
    traffic.met(Some(&trunk));
    traffic.of(Some(&trunk)).unreached();
    assert_eq!(traffic.label(&trunk), "trunk.example.net");
    assert_eq!(series(&traffic.prometheus_text()), 2);
}

#[test]
fn the_labels_kept_for_other_uses_name_no_peer() {
    let traffic = Traffic::default();
    for kept in [NOBODY, OVERFLOW] {
        traffic.met(Some(&name(kept))).unreached();
    }
    assert_eq!(traffic.of(None).messages_unreached(), 0);
    assert_eq!(traffic.past_the_bound.messages_unreached(), 2);
    assert_eq!(series(&traffic.prometheus_text()), 1);
}

#[test]
fn a_group_shares_one_label_and_a_grouping_that_fails_loses_no_count() {
    let grouping: Grouping = Arc::new(|peer| {
        assert_ne!(peer.as_str(), "broken", "no group");
        name(if peer.as_str().ends_with(".small.example") { "small" } else { peer.as_str() })
    });
    let traffic = Traffic::of_at_most(2).grouped_by(grouping);
    for peer in ["a.small.example", "b.small.example", "large", "broken"] {
        traffic.met(Some(&name(peer))).unreached();
    }
    let of = |label: &str| traffic.apart(name(label)).map(|row| row.messages_unreached());
    assert_eq!((of("small"), of("large"), of("third")), (Some(2), Some(1), None));
    let label = |peer: &str| traffic.label(&name(peer));
    assert_eq!((label("c.small.example"), label("large")), ("small".into(), "large".into()));
    assert_eq!((label("third"), label("broken")), (OVERFLOW.into(), OVERFLOW.into()));
    assert_eq!(traffic.past_the_bound.messages_unreached(), 1);
}

#[test]
fn a_method_is_counted_by_its_name_only_where_this_stack_knows_it() {
    let kind = |line: &str| MessageKind::of_written(line.as_bytes()).label();
    for method in Method::NATIVE_TOKENS {
        assert_eq!(kind(&format!("{method} sip:a@192.0.2.1 SIP/2.0\r\n")), method);
    }
    for line in ["INVENTED sip:a SIP/2.0", "invite sip:a SIP/2.0", "", "\u{fffd} x", "SIP/2.0 "] {
        assert_eq!(kind(line), "other", "{line:?}");
    }
    for (line, class) in [("SIP/2.0 100 Trying", "1xx"), ("SIP/2.0 699 No", "6xx")] {
        assert_eq!(kind(line), class);
    }
    assert_eq!(KINDS.len(), Method::NATIVE_TOKENS.len() + 1 + 6);
}

#[test]
fn a_message_received_is_of_the_kind_it_is_written_as() {
    let rest = "Via: SIP/2.0/TLS 192.0.2.1;branch=z9hG4bK-1\r\nFrom: <sip:a@192.0.2.1>;tag=1\r\n\
                To: <sip:b@192.0.2.2>;tag=2\r\nCall-ID: one\r\nCSeq: 1 METHOD\r\nMax-Forwards: 70\r\n\
                Content-Length: 0\r\n\r\n";
    for (line, method) in [
        ("BYE sip:b@192.0.2.2 SIP/2.0", "BYE"),
        ("INVENTED sip:b@192.0.2.2 SIP/2.0", "INVENTED"),
        ("SIP/2.0 404 Not Found", "INVITE"),
    ] {
        let text = format!("{line}\r\n{}", rest.replace("METHOD", method));
        let message = CustomParser::new().parse(text.as_bytes()).expect("parses");
        assert_eq!(MessageKind::of(&message), MessageKind::of_written(text.as_bytes()), "{line}");
    }
}

#[test]
fn a_connection_is_open_until_it_is_dropped_however_it_ends() {
    let row: Arc<Row> = Arc::default();
    let first = Counted::open(row.clone(), TLS_IN);
    let mut second = Counted::open(row.clone(), TLS_IN);
    assert_eq!(row.open_now(TLS_IN), 2);
    assert_eq!(row.open_now((Transport::Tls, OpenedBy::ThisSide)), 0);
    second.ended = CloseReason::PeerUnfit;
    drop((first, second));
    assert_eq!((row.open_now(TLS_IN), row.opened_so_far(TLS_IN)), (0, 2));
    assert_eq!(row.closed_for(TLS_IN, CloseReason::PeerUnfit), 1);
    assert_eq!(row.closed_for(TLS_IN, CloseReason::Fault), 1, "one nobody said the end of");
}

#[test]
fn each_result_of_a_dial_is_counted_apart() {
    let row = Row::default();
    let results: Vec<_> = DialResult::all().collect();
    for result in &results {
        row.dialled(*result);
    }
    assert_eq!(results.len(), Insecure::ALL.len() + 3);
    assert!(results.iter().all(|result| row.dials(*result) == 1));
}
