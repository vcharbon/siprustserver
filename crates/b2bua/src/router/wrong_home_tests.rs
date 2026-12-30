//! Which home a message under a Call-ID, or bearing a call mark, belongs to
//! on a node of two homes: a request or a response the SIP index found by
//! its Call-ID alone, one whose mark names a leg, a Call-ID no leg holds, a
//! mark naming no leg, and a leg that failed.

use call::Call;
use sip_message::generators::OutOfDialogMethod;
use sip_message::generators::{generate_out_of_dialog_request, GenerateOutOfDialogRequestOpts};
use sip_message::header::{self, Uri, Via};
use sip_message::SipStr;

use super::*;
use crate::config::{B2buaConfig, Home};

const NORTH: u8 = 0;
const SOUTH: u8 = 1;

fn uri(text: &str) -> Uri {
    Uri::parse(&SipStr::owned(text)).expect("readable URI")
}

/// A node whose first home is north, at its own address, and whose second
/// is south.
fn config() -> B2buaConfig {
    let home = |name: &str, ip: &str| Home {
        transport: sip_message::Transport::Udp,
        name: name.into(),
        ip: ip.parse().expect("an address"),
        port: 5060,
        contact_host: None,
        contact_port: None,
        realm: None,
    };
    B2buaConfig {
        sip_local_ip: "192.0.2.10".into(),
        sip_local_port: 5060,
        homes: vec![home("north", "192.0.2.10"), home("south", "198.51.100.10")],
        ..Default::default()
    }
}

/// A call whose caller's leg `a`, under `alice-1555`, lives on the north
/// home and whose dialled leg `b-1`, under `1-alice-1555`, on the south one.
fn call() -> Call {
    let invite = generate_out_of_dialog_request(
        OutOfDialogMethod::Invite,
        &GenerateOutOfDialogRequestOpts {
            request_uri: Some(uri("sip:1555@198.51.100.1")),
            call_id: "alice-1555".into(),
            from: Some(
                header::From::from_uri(uri("sip:alice@192.0.2.1"))
                    .with_tag(SipStr::from_static("atag")),
            ),
            to: Some(header::To::from_uri(uri("sip:1555@198.51.100.1"))),
            cseq: 1,
            via: Some(Via::udp("192.0.2.1", 5060).with_branch(SipStr::from_static("z9hG4bKa"))),
            contact: Some(header::Contact::from_uri(uri("sip:alice@192.0.2.1:5060"))),
            max_forwards: Some(70),
            body: Vec::new(),
            content_type: None,
            extra_headers: vec![],
        },
    )
    .expect("the caller's INVITE");
    let mut call = crate::initial_invite::build_initial_call(
        &invite,
        "192.0.2.1:5060".parse().unwrap(),
        &B2buaConfig::default(),
        &mut sip_ids::TurnIds::fixed(1),
        0,
    );
    let mut b = call.a_leg.clone();
    b.leg_id = "b-1".into();
    b.call_id = "1-alice-1555".into();
    b.home = Some("south".into());
    call::helpers::add_b_leg(&mut call, b);
    call
}

/// Found by its Call-ID alone, a message is the home's of the leg holding
/// that Call-ID, and off any other home.
#[test]
fn a_message_found_by_its_call_id_belongs_to_the_home_of_the_leg_holding_it() {
    let (config, call) = (config(), call());
    assert!(!is_off_home(&config, &call, "alice-1555", None, NORTH));
    assert!(is_off_home(&config, &call, "alice-1555", None, SOUTH));
    assert!(!is_off_home(&config, &call, "1-alice-1555", None, SOUTH));
    assert!(is_off_home(&config, &call, "1-alice-1555", None, NORTH));
}

/// A mark naming a leg of another home than the arrival's is off home
/// whatever Call-ID the message bears, its own leg's or one no leg holds.
#[test]
fn a_mark_naming_a_leg_of_another_home_is_off_home_whatever_its_call_id() {
    let (config, call) = (config(), call());
    assert!(is_off_home(&config, &call, "1-alice-1555", Some("a"), SOUTH));
    assert!(is_off_home(&config, &call, "forged-1555", Some("a"), SOUTH));
    assert!(is_off_home(&config, &call, "alice-1555", Some("b-1"), NORTH));
    assert!(!is_off_home(&config, &call, "alice-1555", Some("a"), NORTH));
}

/// A Call-ID no leg holds, with no mark, names no leg: it is off every home.
/// With a mark it is the home's of the leg the mark names.
#[test]
fn a_call_id_no_leg_holds_is_off_home_unless_a_mark_names_a_leg_of_it() {
    let (config, call) = (config(), call());
    assert!(is_off_home(&config, &call, "forged-1555", None, NORTH));
    assert!(is_off_home(&config, &call, "forged-1555", None, SOUTH));
    assert!(!is_off_home(&config, &call, "forged-1555", Some("b-1"), SOUTH));
}

/// A mark naming a leg the call does not hold is off every home, whatever
/// Call-ID the message bears.
#[test]
fn a_mark_naming_no_leg_of_the_call_is_off_every_home() {
    let (config, call) = (config(), call());
    assert!(is_off_home(&config, &call, "alice-1555", Some("zz"), NORTH));
    assert!(is_off_home(&config, &call, "1-alice-1555", Some("zz"), SOUTH));
    assert!(is_off_home(&config, &call, "forged-1555", Some("zz"), SOUTH));
}

/// A leg lives on its home whatever its state: a leg whose INVITE took a
/// non-2xx final is its home's by its mark and its Call-ID, holds that
/// Call-ID there for a trip, and stays off the other home.
#[test]
fn a_failed_leg_lives_on_its_home() {
    let config = config();
    let mut call = call();
    *call.b_legs[0].invite_final_sent_mut() = Some(503);
    assert!(!is_off_home(&config, &call, "1-alice-1555", None, SOUTH));
    assert!(!is_off_home(&config, &call, "1-alice-1555", Some("b-1"), SOUTH));
    assert!(holds_on_home(&config, &call, "1-alice-1555", SOUTH));
    assert!(is_off_home(&config, &call, "1-alice-1555", None, NORTH));
    assert!(is_off_home(&config, &call, "1-alice-1555", Some("b-1"), NORTH));
}

/// A Call-ID two legs hold, one on each home, is either home's.
#[test]
fn a_call_id_held_on_both_homes_is_either_homes() {
    let config = config();
    let mut call = call();
    call.b_legs[0].call_id = "alice-1555".into();
    assert!(!is_off_home(&config, &call, "alice-1555", None, NORTH));
    assert!(!is_off_home(&config, &call, "alice-1555", None, SOUTH));
    assert!(holds_on_home(&config, &call, "alice-1555", SOUTH));
}

/// The authenticated peer `name`, or nobody known.
fn of(name: Option<&str>) -> Sender<'_> {
    Sender::of(name, None)
}

/// The call of [`call`], the caller's leg with `box7` and the dialled one with
/// `box8`.
fn call_of_peers() -> Call {
    let mut call = call();
    call.a_leg.peer = Some(Box::new(call::LegPeer::named("box7")));
    call.b_legs[0].peer = Some(Box::new(call::LegPeer::named("box8")));
    call
}

/// A message is of a leg when it comes from its peer on its home, both.
#[test]
fn a_message_of_a_known_peer_is_of_the_leg_it_has_on_that_home() {
    let (config, mut call) = (config(), call_of_peers());
    let strays = |call: &Call, id: &str, marked: Option<&str>, whence: Whence<'_>| {
        is_of_another_peer(&config, call, id, (Wrote::Request, marked), whence)
    };
    for marked in [None, Some("a")] {
        assert!(!strays(&call, "alice-1555", marked, (NORTH, of(Some("box7")))));
        assert!(strays(&call, "alice-1555", marked, (SOUTH, of(Some("box7")))));
        assert!(strays(&call, "alice-1555", marked, (NORTH, of(Some("box8")))));
        assert!(strays(&call, "alice-1555", marked, (NORTH, of(None))));
    }
    assert!(strays(&call, "alice-1555", Some("b-1"), (NORTH, of(Some("box7")))));
    call.a_leg.peer = None;
    assert!(strays(&call, "alice-1555", None, (NORTH, of(Some("box7")))), "nobody's");
    assert!(!strays(&call, "alice-1555", None, (NORTH, of(None))));
    call.b_legs[0].peer = None;
    assert!(!strays(&call, "alice-1555", None, (SOUTH, of(None))), "homes alone are judged");
    assert!(strays(&call, "alice-1555", None, (NORTH, of(Some("box7")))), "nobody's");
}

/// Homes of one realm are one home to the peer of a leg, whose messages come on either; to
/// another peer, and on a home of another realm or of none, the leg is out of reach.
#[test]
fn a_leg_lives_on_every_home_of_its_realm_with_its_own_peer_alone() {
    let (mut config, mut call) = (config(), call());
    let named = |home: &Home, name: &str, realm: Option<&str>| Home {
        name: name.into(),
        realm: realm.map(str::to_string),
        ..home.clone()
    };
    let south = config.homes[1].clone();
    config.homes[1] = named(&south, "south", Some("outside"));
    config.homes.push(named(&south, "beside", Some("outside")));
    config.homes.push(named(&south, "elsewhere", Some("other")));
    config.homes.push(named(&south, "alone", None));
    call.b_legs[0].peer = Some(Box::new(call::LegPeer::named("carrier")));
    for (home, whose, expected) in [
        (SOUTH, "carrier", None),
        (2, "carrier", None),
        (2, "another", Some(Stray::OfAnotherPeer)),
        (3, "carrier", Some(Stray::OffHome)),
        (4, "carrier", Some(Stray::OffHome)),
        (NORTH, "carrier", Some(Stray::OffHome)),
    ] {
        let found = stray(
            &config,
            &call,
            "1-alice-1555",
            (Wrote::Request, Some("b-1")),
            (home, Sender::Peer(whose)),
        );
        assert_eq!(found, expected, "from {whose} on home {home}");
        assert_eq!(holds_on_home(&config, &call, "1-alice-1555", home), home == 1 || home == 2);
    }
}

/// Where nobody is authenticated a zone stands for a peer; a dialled leg nothing of whose
/// callee came is with no zone, and may take an answer of any.
#[test]
fn a_message_of_another_zone_is_of_no_leg_with_its_own() {
    let (config, mut call) = (config(), call());
    let judged = |call: &Call, id: &str, wrote: Wrote, whence: Whence<'_>| {
        is_of_another_peer(&config, call, id, (wrote, None), whence)
    };
    let strays = |call: &Call, id: &str, whence: Whence<'_>| {
        let [asks, answers] =
            [Wrote::Request, Wrote::Answer].map(|wrote| judged(call, id, wrote, whence));
        assert_eq!(asks, answers, "{id} {whence:?}");
        asks
    };
    assert!(!strays(&call, "alice-1555", (NORTH, Sender::Unknown)), "no zone is told");
    call.a_leg.zone = Some("core".into());
    assert!(!strays(&call, "alice-1555", (NORTH, Sender::In("core"))));
    assert!(strays(&call, "alice-1555", (NORTH, Sender::In("edge"))));
    assert!(strays(&call, "alice-1555", (NORTH, Sender::Peer("core"))), "a name is no zone");
    assert!(strays(&call, "alice-1555", (NORTH, Sender::Unknown)));
    assert!(strays(&call, "alice-1555", (SOUTH, Sender::In("core"))));
    let edge = (SOUTH, Sender::In("edge"));
    assert!(judged(&call, "1-alice-1555", Wrote::Request, edge), "not heard yet");
    assert!(!judged(&call, "1-alice-1555", Wrote::Answer, edge), "a transaction tells");
    call.b_legs[0].zone = Some("core".into());
    assert!(strays(&call, "1-alice-1555", (SOUTH, Sender::In("edge"))));
}
