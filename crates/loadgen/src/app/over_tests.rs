use super::*;
use clap::Parser;

#[derive(Parser)]
struct Line {
    #[command(flatten)]
    over: OverArgs,
}

fn at(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 9], port))
}

fn stated(line: &str) -> OverArgs {
    let line = Line::try_parse_from(["loadgen"].into_iter().chain(line.split_whitespace()));
    line.unwrap_or_else(|refused| panic!("{refused}")).over
}

/// Why the flags `line` are refused to parties at `ports`, toward 192.0.2.1:5060.
fn refusal(line: &str, ports: [u16; 3], changes_datagrams: bool) -> Option<String> {
    let [alice, bob, charlie] = ports.map(at);
    let roles = [("alice", alice), ("bob", bob), ("charlie", charlie)];
    let target = "192.0.2.1:5060".parse().expect("an address");
    let fabric = fabric(&stated(line), &roles, target, changes_datagrams, &Clock::test_at(0));
    fabric.err().map(|refused| refused.to_string())
}

const APART: [u16; 3] = [6000, 6001, 6002];
const SHARED: [u16; 3] = [6000, 6000, 6000];
const TO: &str = "--outside sip1.example@192.0.2.1:5060";
const TO_ANOTHER: &str = "--outside sip2.example@192.0.2.1:5061";

#[test]
fn a_run_goes_where_every_party_can() {
    for (line, ports, changes_datagrams) in [
        (String::new(), APART, true),
        (format!("--transport tcp {TO}"), APART, false),
        (format!("--transport tcp {TO}"), SHARED, false),
        (format!("--party-transport alice=tcp {TO}"), APART, true),
        (format!("--party-transport bob=tcp {TO_ANOTHER} --no-listen bob"), APART, false),
        (format!("--transport tcp --party-transport alice=udp,bob=udp {TO_ANOTHER}"), APART, false),
    ] {
        assert_eq!(refusal(&line, ports, changes_datagrams), None, "{line}");
    }
}

#[test]
fn what_no_party_can_do_is_refused_before_a_socket_is_bound() {
    for (line, ports, changes_datagrams, says) in [
        ("--transport tcp".to_string(), APART, false, "--target 192.0.2.1:5060 is no --outside"),
        (format!("--party-transport alice=tcp {TO_ANOTHER}"), APART, false, "is no --outside"),
        (format!("--party-transport alice=tcp {TO}/tls"), APART, false, "is no --outside"),
        ("--party-transport bob=tcp".to_string(), APART, false, "no --outside address is for it"),
        (format!("--transport tcp {TO}"), APART, true, "no party is on UDP"),
        (format!("--transport tls {TO}"), APART, false, "--tls-dir"),
        (format!("--party-transport bob=tcp {TO}"), SHARED, false, "one endpoint"),
        (format!("--transport tcp --no-listen bob {TO}"), SHARED, false, "one endpoint"),
        ("--no-listen bob".to_string(), APART, false, "on udp"),
        ("--party-transport dave=udp".to_string(), APART, false, "\"dave\" is no party"),
        ("--no-listen dave".to_string(), APART, false, "\"dave\" is no party"),
    ] {
        let why = refusal(&line, ports, changes_datagrams).unwrap_or_default();
        assert!(why.contains(says), "{line}: {why:?}");
    }
}

#[test]
fn an_outside_address_is_for_every_party_on_connections_or_those_of_one_transport() {
    let args = stated("--outside a.example@192.0.2.1:5060/tcp,b.example@192.0.2.1:5061/tls,c.example@192.0.2.2:5060");
    let names = |over| args.outsides_of(over).into_iter().map(|one| one.name).collect::<Vec<_>>();
    assert_eq!(names(Over::Tcp), ["a.example", "c.example"]);
    assert_eq!(names(Over::Tls), ["b.example", "c.example"]);
    for wrong in ["a.example@192.0.2.1:5060/udp", "a.example", "/tls"] {
        assert!(wrong.parse::<Outside>().is_err(), "{wrong:?}");
    }
}

/// Why the parties of the file `stated` are refused to a run whose parties are at
/// [`APART`], toward 192.0.2.1:5060; the file is named after `case`.
fn refusal_of_file(case: &str, stated: serde_json::Value, faults: bool) -> Option<String> {
    let file = std::env::temp_dir().join(format!("parties-{case}-{}", std::process::id()));
    std::fs::write(&file, stated.to_string()).expect("written");
    let why = refusal(&format!("--parties {}", file.display()), APART, faults);
    std::fs::remove_file(&file).expect("removed");
    why
}

#[test]
fn a_file_states_each_party_on_connections_by_its_address() {
    let party = |port: u16, to: &str| serde_json::json!({ "address": at(port), "transport": "tcp", "outsides": [to] });
    let (target, elsewhere) = ("192.0.2.1:5060", "192.0.2.1:5061");
    for (case, parties, faults) in [
        ("caller", vec![party(6000, target)], true),
        ("callee", vec![party(6001, elsewhere)], true),
        ("all", vec![party(6000, target), party(6001, target), party(6002, target)], false),
    ] {
        assert_eq!(refusal_of_file(case, parties.into(), faults), None, "{case}");
    }
    for (case, parties, faults, says) in [
        ("nobody", vec![party(6009, target)], false, "no party of the run is at 192.0.2.9:6009"),
        ("astray", vec![party(6000, elsewhere)], false, "alice calls 192.0.2.1:5060"),
        ("no-datagram", [6000, 6001, 6002].map(|port| party(port, target)).into(), true, "UDP"),
        ("unread", vec![serde_json::json!({ "address": at(6000) })], false, "missing field"),
    ] {
        let why = refusal_of_file(case, parties.into(), faults).unwrap_or_default();
        assert!(why.contains(says), "{case}: {why:?}");
    }
}

/// A call pinned to a party on connections states how it is reached, from the flags as
/// from the file; a system that routes its calls itself is told nothing.
#[test]
fn a_pin_states_the_way_to_a_party_on_connections() {
    let roles = [("alice", at(6000)), ("bob", at(6001))];
    let target = "192.0.2.1:5060".parse().expect("an address");
    let over = |line: &str| {
        fabric(&stated(line), &roles, target, false, &Clock::test_at(0)).expect("a fabric")
    };
    let way = Way { transport: Some("tcp"), peer: None };
    let pinned = EgressPolicy::ApiCallPinOver(BTreeMap::from([(at(6001), way)]));
    let connected = over(&format!("--party-transport bob=tcp {TO}"));
    assert_eq!(connected.pinned(EgressPolicy::ApiCallPin), pinned);
    assert_eq!(connected.pinned(EgressPolicy::Transparent), EgressPolicy::Transparent);
    assert_eq!(over("").pinned(EgressPolicy::ApiCallPin), EgressPolicy::ApiCallPin);
}
