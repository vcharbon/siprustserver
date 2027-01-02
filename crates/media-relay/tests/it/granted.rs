//! The keys a side is granted at its opening and at a renewal, and what a
//! statement of the side is held to.

use std::sync::Arc;

use media_relay::{AllocateFailure, ExpectFarFailure, RenewFailure, SideGrant, StatedKeys};
use media_relay_core::{Direction, FarAddress, FarChange, SessionId, Side};
use srtp::{sdes, Lifetime, MasterKey, Suite};

use crate::keyring::{copy, party_key, SUITE};
use crate::plain::{Costs, Plain};

const SESSION: SessionId = SessionId(1);
const NAME: &str = "w0|call-1@192.0.2.10|tag";
const ALICE: &str = "192.0.2.10:49170";

fn alice() -> FarAddress {
    FarAddress::new(ALICE.parse().unwrap())
}

fn written(key: &MasterKey) -> String {
    sdes::write(key).as_str().to_owned()
}

/// The tag, suite and value of each key of `grant`.
fn keys(grant: &SideGrant) -> Vec<(u32, Suite, String)> {
    grant.keys.iter().map(|own| (own.tag, own.key.suite(), written(&own.key))).collect()
}

/// The first key of `grant`, and the `n`th of a party.
fn stated(grant: &SideGrant, n: u8) -> StatedKeys {
    let own = &grant.keys[0];
    let party = Arc::new(party_key(own.key.suite(), n));
    StatedKeys { tag: own.tag, ours: own.key.clone(), party }
}

async fn opened(scene: &Plain, side: Side, suites: &[Suite]) -> SideGrant {
    scene.relay.open_secured(SESSION, NAME, side, suites).await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_side_is_granted_a_key_of_each_suite_asked_and_the_same_when_asked_again() {
    let scene = Plain::new(Costs::default());
    let first = opened(&scene, Side::A, &Suite::ALL).await;
    let suites: Vec<Suite> = first.keys.iter().map(|own| own.key.suite()).collect();
    assert_eq!(suites, Suite::ALL);
    let again = opened(&scene, Side::A, &Suite::ALL).await;
    assert_eq!((again.ports, keys(&again)), (first.ports, keys(&first)));
    assert!(opened(&scene, Side::B, &[]).await.keys.is_empty(), "a side in the clear has none");
    scene.relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn no_key_is_granted_twice() {
    let scene = Plain::new(Costs::default());
    let mut granted = Vec::new();
    for _ in 0..3 {
        for side in [Side::A, Side::B] {
            granted.push(opened(&scene, side, &[SUITE, SUITE]).await);
            let keys = scene.relay.renew(SESSION, side, &[SUITE]).await.unwrap();
            granted.push(SideGrant { ports: granted[0].ports, keys });
        }
        scene.relay.release(SESSION).await.unwrap();
    }
    let mut values: Vec<String> = granted.iter().flat_map(keys).map(|(_, _, key)| key).collect();
    assert_eq!(values.len(), 18);
    values.sort_unstable();
    values.dedup();
    assert_eq!(values.len(), 18);
    scene.relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_held_side_asked_otherwise_is_refused_and_stays_as_it_is() {
    let scene = Plain::new(Costs::default());
    let a = opened(&scene, Side::A, &[SUITE]).await;
    opened(&scene, Side::B, &[]).await;
    for (side, suites) in [
        (Side::A, [].as_slice()),
        (Side::A, [Suite::AeadAes256Gcm].as_slice()),
        (Side::A, [SUITE, Suite::AeadAes256Gcm].as_slice()),
        (Side::B, [SUITE].as_slice()),
    ] {
        let refused = scene.relay.open_secured(SESSION, NAME, side, suites).await;
        assert!(matches!(refused, Err(AllocateFailure::HeldOtherwise)), "{side:?} {suites:?}");
    }
    assert_eq!(keys(&opened(&scene, Side::A, &[SUITE]).await), keys(&a));
    scene.relay.close().await.unwrap();
}

/// Two names one id is drawn for: the second has nothing of the first's.
#[tokio::test(start_paused = true)]
async fn a_session_held_under_another_name_is_refused() {
    let scene = Plain::new(Costs::default());
    let first = opened(&scene, Side::A, &[SUITE]).await;
    for side in [Side::A, Side::B] {
        let refused = scene.relay.open_secured(SESSION, "another", side, &[SUITE]).await;
        assert!(matches!(refused, Err(AllocateFailure::OtherName)), "{side:?}: {refused:?}");
    }
    let names = scene.relay.names().await.unwrap();
    assert_eq!(names.held.into_iter().collect::<Vec<_>>(), [NAME]);
    assert_eq!(keys(&opened(&scene, Side::A, &[SUITE]).await), keys(&first));
    scene.relay.close().await.unwrap();
}

/// Each of them with the address of another party, which the side must not take.
#[tokio::test(start_paused = true)]
async fn a_statement_under_a_key_not_granted_is_refused_and_changes_nothing() {
    let scene = Plain::new(Costs::default());
    let a = opened(&scene, Side::A, &[SUITE]).await;
    let b = opened(&scene, Side::B, &[SUITE]).await;
    let state = |side, keys, far| scene.relay.expect_secured_far(SESSION, side, far, keys, None);
    let held = stated(&a, 1);
    assert_eq!(state(Side::A, Some(held.clone()), alice()).await, Ok(FarChange::Changed));

    let elsewhere = FarAddress::new("192.0.2.66:40000".parse().unwrap());
    let of_none = Arc::new(party_key(SUITE, 9));
    let of_b = b.keys[0].clone();
    for (ours, tag) in [(of_none, held.tag), (of_b.key.clone(), held.tag), (of_b.key, of_b.tag)] {
        let keys = StatedKeys { tag, ours, ..held.clone() };
        let refused = state(Side::A, Some(keys), elsewhere).await;
        assert_eq!(refused, Err(ExpectFarFailure::NotGranted(tag)));
    }
    let other_tag = StatedKeys { tag: held.tag + 7, ..held.clone() };
    let refused = state(Side::A, Some(other_tag), elsewhere).await;
    assert_eq!(refused, Err(ExpectFarFailure::NotGranted(held.tag + 7)));

    let report = scene.relay.query(SESSION).await.unwrap().unwrap();
    assert_eq!(report.side(Side::A).unwrap().stated, Some(alice()));
    assert_eq!(state(Side::A, Some(held), alice()).await, Ok(FarChange::Unchanged));
    scene.relay.close().await.unwrap();
}

/// Each key drawn is known for the session's life, so they are bounded: past it
/// the side keeps those it has.
#[tokio::test(start_paused = true)]
async fn a_renewal_past_the_keys_of_a_session_is_refused() {
    let scene = Plain::new(Costs::default());
    opened(&scene, Side::A, &Suite::ALL).await;
    let mut last = Vec::new();
    for _ in 1..12_288 / 3 {
        last = scene.relay.renew(SESSION, Side::A, &Suite::ALL).await.unwrap();
    }
    let past = scene.relay.renew(SESSION, Side::A, &[SUITE]).await;
    assert!(matches!(past, Err(RenewFailure::NoKey(_))), "{past:?}");
    let keys = StatedKeys {
        tag: last[0].tag,
        ours: last[0].key.clone(),
        party: Arc::new(party_key(last[0].key.suite(), 1)),
    };
    let stated = scene.relay.expect_secured_far(SESSION, Side::A, alice(), Some(keys), None).await;
    assert_eq!(stated, Ok(FarChange::Changed));
    scene.relay.close().await.unwrap();
}

/// Under it the party's numbers would be spent under a key of ours.
#[tokio::test(start_paused = true)]
async fn a_party_that_states_a_key_of_the_relays_is_refused() {
    let scene = Plain::new(Costs::default());
    let a = opened(&scene, Side::A, &[SUITE]).await;
    let b = opened(&scene, Side::B, &[SUITE]).await;
    for reflected in [&a, &b] {
        let party = Arc::new(copy(&reflected.keys[0].key));
        let keys = StatedKeys { party, ..stated(&a, 1) };
        let refused =
            scene.relay.expect_secured_far(SESSION, Side::A, alice(), Some(keys), None).await;
        assert_eq!(refused, Err(ExpectFarFailure::OwnKey));
    }
    let report = scene.relay.query(SESSION).await.unwrap().unwrap();
    assert_eq!(report.side(Side::A).unwrap().stated, None);
    scene.relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_key_of_the_relays_stated_with_a_lifetime_is_still_its_own() {
    let scene = Plain::new(Costs::default());
    let a = opened(&scene, Side::A, &[SUITE]).await;
    let party = copy(&a.keys[0].key).with_lifetime(Lifetime::new(1 << 20).unwrap());
    let keys = StatedKeys { party: Arc::new(party), ..stated(&a, 1) };
    let refused = scene.relay.expect_secured_far(SESSION, Side::A, alice(), Some(keys), None).await;
    assert_eq!(refused, Err(ExpectFarFailure::OwnKey));
    scene.relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn what_is_granted_and_stated_prints_no_key() {
    let mut scene = Plain::new(Costs::default());
    let a = opened(&scene, Side::A, &Suite::ALL).await;
    let keys = stated(&a, 1);
    let relay = &scene.relay;
    let taken = relay.expect_secured_far(SESSION, Side::A, alice(), Some(keys.clone()), None).await;
    let report = relay.query(SESSION).await;
    relay.renew(SESSION, Side::A, &[SUITE]).await.unwrap();
    let late = relay.expect_secured_far(SESSION, Side::A, alice(), Some(keys.clone()), None).await;
    let error = late.unwrap_err().to_string();
    assert!(relay.expire(SESSION).await.unwrap());
    let (notice, status) = (scene.notices.try_recv().unwrap(), relay.status().await);
    let granted = format!("{a:?} {:?} {keys:?} {relay:#?}", a.keys);
    let printed = format!("{granted} {taken:?} {report:?} {late:?} {error} {notice:?} {status:?}");
    for key in a.keys.iter().map(|own| &own.key).chain([&keys.party]) {
        let value = written(key);
        let value = value.strip_prefix("inline:").unwrap_or(&value);
        assert!(value.len() >= 40 && !printed.contains(value), "{printed}");
    }
    scene.relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_statement_says_its_side_is_secured_as_it_is() {
    let scene = Plain::new(Costs::default());
    let a = opened(&scene, Side::A, &[SUITE]).await;
    opened(&scene, Side::B, &[]).await;
    let relay = &scene.relay;
    let closed = FarAddress { rtcp: None, ..FarAddress::new("0.0.0.0:9".parse().unwrap()) }
        .with_direction(Direction::Inactive);

    let in_the_clear = relay.expect_far(SESSION, Side::A, alice()).await;
    assert_eq!(in_the_clear, Err(ExpectFarFailure::SecuredOtherwise(Side::A)));
    for (keys, far) in [(Some(stated(&a, 1)), alice()), (None, closed)] {
        let keyed = relay.expect_secured_far(SESSION, Side::B, far, keys, None).await;
        assert_eq!(keyed, Err(ExpectFarFailure::SecuredOtherwise(Side::B)));
    }
    let unkeyed = relay.expect_secured_far(SESSION, Side::A, alice(), None, None).await;
    assert!(unkeyed.is_err(), "a side open to a party has its keys: {unkeyed:?}");
    let closes = relay.expect_secured_far(SESSION, Side::A, closed, None, None).await;
    assert_eq!(closes, Ok(FarChange::Changed));
    scene.relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_key_is_the_sides_until_its_renewal_or_its_sessions_end() {
    let scene = Plain::new(Costs::default());
    let relay = &scene.relay;
    let state = |keys| relay.expect_secured_far(SESSION, Side::A, alice(), Some(keys), None);
    let first = opened(&scene, Side::A, &[SUITE]).await;
    let former = stated(&first, 1);
    let drawn = relay.renew(SESSION, Side::A, &[Suite::AeadAes256Gcm]).await.unwrap();
    let renewed = SideGrant { ports: first.ports, keys: drawn };
    assert_ne!(renewed.keys[0].tag, former.tag, "a tag names one key of the session");
    assert_eq!(state(former.clone()).await, Err(ExpectFarFailure::NotGranted(former.tag)));
    assert_eq!(state(stated(&renewed, 2)).await, Ok(FarChange::Changed));
    let again = opened(&scene, Side::A, &[Suite::AeadAes256Gcm]).await;
    assert_eq!(keys(&again), keys(&renewed), "what the side holds since");

    relay.release(SESSION).await.unwrap();
    opened(&scene, Side::A, &[SUITE]).await;
    assert_eq!(state(former.clone()).await, Err(ExpectFarFailure::NotGranted(former.tag)));
    scene.relay.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn nothing_held_is_nothing_renewed() {
    let scene = Plain::new(Costs::default());
    let of_none = scene.relay.renew(SESSION, Side::A, &[SUITE]).await;
    assert_eq!(of_none.map(|keys| keys.len()), Err(RenewFailure::NotHeld));
    opened(&scene, Side::A, &[SUITE]).await;
    let of_no_side = scene.relay.renew(SESSION, Side::B, &[SUITE]).await;
    assert_eq!(of_no_side.map(|keys| keys.len()), Err(RenewFailure::NotHeld));
    scene.relay.close().await.unwrap();
}
