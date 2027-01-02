//! The relay's anchor as a port that grants secured sides: what it opens, what
//! it refuses rather than ignore, and what a statement of a side is held to.

use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorSideId, Answer, Far, FarKeys, FarSecurity,
    KeyRef, Open, RelayKey, Release, Renew, SideSecurity, SrtpSuite,
};
use media_anchor::RelayAnchor;
use media_relay::RelayHandle;
use media_relay_core::{Direction, Interface, RelayConfig, Side};
use sip_net_testkit::SimulatedSignalingNetwork;
use srtp::{sdes, MasterKey, Suite};

use crate::scene::{ALICE_MEDIA, FIRST_PORT, PAIR, RELAY_IP};

const CALL: &str = "w0|call-1@192.0.2.10|tag";
const ELSEWHERE: &str = "192.0.2.66:40000";
const CALLER: AnchorSideId = AnchorSideId::Caller;

fn relay() -> RelayHandle {
    let config = RelayConfig::new(RELAY_IP, FIRST_PORT, 8, Duration::from_secs(30)).unwrap();
    media_relay::spawn(Arc::new(SimulatedSignalingNetwork::new(1)), config).0
}

fn securing(relay: &RelayHandle) -> RelayAnchor {
    RelayAnchor::new(relay.clone(), PAIR).securing()
}

fn every_suite() -> SideSecurity {
    SideSecurity::Secured { suites: SrtpSuite::ALL.to_vec() }
}

/// The caller side secured as `security` says, the callee's in the clear.
fn opening(security: SideSecurity) -> Open {
    let mut open = Open::new(CALL, PAIR);
    open.caller.security = security;
    open
}

fn party(suite: Suite, first: u8) -> Arc<MasterKey> {
    let octets: Vec<u8> = (first..).take(suite.key_len() + suite.salt_len()).collect();
    let (key, salt) = octets.split_at(suite.key_len());
    Arc::new(MasterKey::new(suite, key, salt).unwrap())
}

fn key_ref(key: &Arc<MasterKey>) -> KeyRef {
    KeyRef { key: Some(key.clone()), ..not_at_hand() }
}

/// A key the node has the handle of alone.
fn not_at_hand() -> KeyRef {
    KeyRef::named(format!("{}.{}", "ab".repeat(16), "ab".repeat(4)).parse().unwrap())
}

/// Alice's side stated at `at`, in the clear.
fn facing(at: &str) -> Far {
    let flowing = b2bua::anchor::Direction::SendRecv;
    Far::new(CALL, CALLER, at.parse().unwrap(), None, flowing)
}

/// Alice's side stated at `at`, under `ours` and her key.
fn stated(at: &str, ours: &RelayKey) -> Far {
    let suite = ours.key.suite();
    let keys = FarKeys {
        suite: SrtpSuite::ALL.into_iter().find(|served| served.name() == suite.name()).unwrap(),
        party: key_ref(&party(suite, 0x10)),
        ours: key_ref(&ours.key),
        relay_tag: ours.tag,
    };
    let far = facing(at);
    far.with_security(FarSecurity::Secured(Some(keys)))
}

async fn sent(anchor: &RelayAnchor, far: Far) -> Answer {
    anchor.send(&AnchorCommand::Far(far)).await.unwrap()
}

/// Where the relay has Alice.
async fn alice(relay: &RelayHandle) -> Option<std::net::SocketAddr> {
    let report = relay.query(RelayAnchor::relay_session(CALL)).await.unwrap()?;
    report.side(Side::A).unwrap().stated.map(|far| far.rtp)
}

fn values(grant: &AnchorGrant) -> Vec<(u32, String)> {
    let keys = grant.keys.caller.iter();
    keys.map(|key| (key.tag, sdes::write(&key.key).as_str().to_owned())).collect()
}

#[tokio::test(start_paused = true)]
async fn what_the_relay_does_not_serve_is_refused_and_opens_nothing() {
    let relay = relay();
    let plain = RelayAnchor::new(relay.clone(), PAIR);
    assert!(!plain.secures_media());
    assert!(plain.open(&opening(every_suite())).await.is_err(), "a side asked secured");
    let open = opening_on(Some("inner"), None);
    assert!(plain.open(&open).await.is_err(), "a relay that names no interface");
    assert_eq!(relay.status().await.unwrap().counters.sessions, 0);
    let every = plain.clone().serving_every_interface();
    every.open(&open).await.expect("on the relay's first, where the host says so");
    let renew = Renew { session: CALL.to_owned(), side: CALLER, security: every_suite() };
    assert!(plain.renew(&renew).await.is_err(), "nor is a side secured later");
    relay.close().await.unwrap();
}

fn opening_on(caller: Option<&str>, callee: Option<&str>) -> Open {
    let mut open = Open::new(CALL, PAIR);
    open.caller.interface = caller.map(Into::into);
    open.callee.interface = callee.map(Into::into);
    open
}

#[tokio::test(start_paused = true)]
async fn each_side_is_granted_an_address_of_the_interface_it_names_or_the_call_is_refused() {
    let interface =
        |name, ip: &str| Interface::new(name, ip.parse().unwrap(), FIRST_PORT, 8).unwrap();
    let both = [interface("inner", "203.0.113.1"), interface("outer", "2001:db8::1")];
    let config = RelayConfig::on(both, Duration::from_secs(30)).unwrap();
    let relay = media_relay::spawn(Arc::new(SimulatedSignalingNetwork::new(1)), config).0;
    let anchor = RelayAnchor::new(relay.clone(), PAIR);
    for (caller, callee) in [(Some("elsewhere"), None), (Some("inner"), Some("elsewhere"))] {
        let refused = anchor.open(&opening_on(caller, callee)).await;
        assert!(refused.is_err(), "{caller:?} {callee:?}");
        let counters = relay.status().await.unwrap().counters;
        assert_eq!((counters.sessions, counters.free_pairs), (0, 16), "nothing stays open");
    }
    let grant = anchor.open(&opening_on(Some("outer"), Some("inner"))).await.unwrap();
    let at = |text: &str| text.parse::<std::net::SocketAddr>().unwrap();
    let after_the_pair_refused = FIRST_PORT + 2;
    let inner = at(&format!("203.0.113.1:{after_the_pair_refused}"));
    let outer = at(&format!("[2001:db8::1]:{FIRST_PORT}"));
    assert_eq!((grant.caller, grant.callee), (outer, inner));
    for (caller, callee) in [("inner", "inner"), ("outer", "elsewhere"), ("outer", "outer")] {
        let refused = anchor.open(&opening_on(Some(caller), Some(callee))).await;
        assert!(refused.is_err(), "{caller} {callee}: held on others");
        assert_eq!(relay.status().await.unwrap().counters.sessions, 1, "and it stays");
    }
    relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_opening_is_keyed_as_asked_and_repeated_answers_the_same_keys() {
    let relay = relay();
    let anchor = securing(&relay);
    assert!(anchor.secures_media());
    let open = opening(every_suite());
    let first = anchor.open(&open).await.unwrap();
    assert!(open.keyed_by(&first.keys), "one key a suite, in order: {first:?}");
    let other = securing(&relay);
    let again = other.open(&open).await.unwrap();
    assert_eq!((again.caller, again.callee), (first.caller, first.callee));
    assert_eq!(values(&again), values(&first), "whichever node asks");
    relay.close().await.unwrap();
}

/// The call it has goes on.
#[tokio::test(start_paused = true)]
async fn a_session_asked_otherwise_is_refused_and_stays() {
    let relay = relay();
    let anchor = securing(&relay);
    let first = anchor.open(&opening(every_suite())).await.unwrap();
    let mut callee_too = opening(every_suite());
    callee_too.callee.security = every_suite();
    let fewer = SideSecurity::Secured { suites: vec![SrtpSuite::ALL[0]] };
    for (row, open) in [
        ("in the clear", opening(SideSecurity::Plain)),
        ("one suite", opening(fewer)),
        ("the other side too", callee_too),
    ] {
        assert!(anchor.open(&open).await.is_err(), "{row}");
        assert_eq!(anchor.list().await.unwrap().len(), 1, "{row}: the session is held still");
    }
    let again = anchor.open(&opening(every_suite())).await.unwrap();
    assert_eq!(values(&again), values(&first));
    relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_statement_is_held_to_the_keys_granted() {
    let relay = relay();
    let anchor = securing(&relay);
    let grant = anchor.open(&opening(every_suite())).await.unwrap();
    let [first, second] = [&grant.keys.caller[0], &grant.keys.caller[1]];
    assert_eq!(sent(&anchor, stated(ALICE_MEDIA, first)).await, Answer::Taken);
    let of_none = RelayKey { tag: first.tag, key: party(first.key.suite(), 0x60) };
    let of_another_tag = RelayKey { tag: second.tag, key: first.key.clone() };
    let mut not_here = stated(ELSEWHERE, first);
    let mut misnamed = stated(ELSEWHERE, first);
    if let FarSecurity::Secured(Some(keys)) = &mut not_here.security {
        keys.ours = not_at_hand();
    }
    if let FarSecurity::Secured(Some(keys)) = &mut misnamed.security {
        keys.suite = SrtpSuite::ALL[1];
    }
    let rows = [
        ("a key never granted", stated(ELSEWHERE, &of_none)),
        ("under another's name", stated(ELSEWHERE, &of_another_tag)),
        ("another of the side's keys", stated(ELSEWHERE, second)),
        ("a key not at hand", not_here),
        ("another suite", misnamed),
        ("in the clear", facing(ELSEWHERE)),
    ];
    let refused = rows.len();
    for (row, far) in rows {
        let answer = sent(&anchor, far).await;
        assert!(matches!(answer, Answer::Refused(_)), "{row}: {answer:?}");
        assert_eq!(alice(&relay).await, Some(ALICE_MEDIA.parse().unwrap()), "{row}");
    }
    assert_eq!(anchor.refused(), refused as u64);
    relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_secured_side_stated_with_no_key_is_closed() {
    let relay = relay();
    let anchor = securing(&relay);
    let grant = anchor.open(&opening(every_suite())).await.unwrap();
    let ours = &grant.keys.caller[0];
    assert_eq!(sent(&anchor, stated(ALICE_MEDIA, ours)).await, Answer::Taken);
    let far = facing(ALICE_MEDIA);
    let closed = far.with_security(FarSecurity::Secured(None));
    assert_eq!(sent(&anchor, closed).await, Answer::Taken);
    let report = relay.query(RelayAnchor::relay_session(CALL)).await.unwrap().unwrap();
    let side = report.side(Side::A).unwrap().stated.unwrap();
    assert!(side.rtp.ip().is_unspecified() && side.rtcp.is_none(), "{side:?}");
    assert_eq!(side.direction, Direction::Inactive);
    assert_eq!(sent(&anchor, stated(ALICE_MEDIA, ours)).await, Answer::Taken, "opened again");
    relay.close().await.unwrap();
}

/// A key the side had is refused once it has another: renewed, released and
/// opened again under its name, or on a relay started again.
#[tokio::test(start_paused = true)]
async fn a_key_the_side_had_is_refused() {
    let first_relay = relay();
    let anchor = securing(&first_relay);
    let open = opening(every_suite());
    let grant = anchor.open(&open).await.unwrap();
    let mut former = grant.keys.caller.clone();
    let renew = Renew { session: CALL.to_owned(), side: CALLER, security: every_suite() };
    let renewed = anchor.renew(&renew).await.unwrap();
    assert!(renew.keyed_by(&renewed), "one key a suite, in order");
    for key in &former {
        let answer = sent(&anchor, stated(ALICE_MEDIA, key)).await;
        assert!(matches!(answer, Answer::Refused(_)), "after a renewal: {answer:?}");
    }
    assert_eq!(sent(&anchor, stated(ALICE_MEDIA, &renewed[0])).await, Answer::Taken);
    former.extend(renewed);

    let release = AnchorCommand::Release(Release::new(CALL));
    assert!(matches!(anchor.send(&release).await.unwrap(), Answer::Released(_)));
    assert!(anchor.renew(&renew).await.is_err(), "released");
    anchor.open(&open).await.unwrap();
    let second_relay = relay();
    let restarted = securing(&second_relay);
    restarted.open(&open).await.unwrap();
    for (row, anchor) in [("opened again", &anchor), ("a relay started again", &restarted)] {
        for key in &former {
            let answer = sent(anchor, stated(ALICE_MEDIA, key)).await;
            assert!(matches!(answer, Answer::Refused(_)), "{row}: {answer:?}");
        }
    }
    first_relay.close().await.unwrap();
    second_relay.close().await.unwrap();
}

/// Its session's id is this one's, as of two names with one hash.
#[tokio::test(start_paused = true)]
async fn a_name_whose_session_another_name_holds_is_refused_and_ends_nothing() {
    let relay = relay();
    let session = RelayAnchor::relay_session(CALL);
    for side in [Side::A, Side::B] {
        relay.open(session, "another", side).await.unwrap();
    }
    let refused = securing(&relay).open(&Open::new(CALL, PAIR)).await;
    assert!(refused.is_err(), "{refused:?}");
    let names = relay.names().await.unwrap();
    assert!(names.held.contains("another") && names.released == 0, "{names:?}");
    relay.close().await.unwrap();
}
