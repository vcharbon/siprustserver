//! A session is known by its name alone, the name the B2BUA gives it: any
//! anchor on the relay releases a session another anchor allocated, an
//! allocation repeated under one name answers the sides the relay holds for
//! it, and two names hold relay sessions of their own.

use std::collections::BTreeSet;

use b2bua::anchor::{AnchorCommand, AnchorGrant, AnchorPort, Answer, Open, Probe, Release};
use media_anchor::RelayAnchor;

use crate::scene::{Anchored, PAIR, RELAY_IP};

/// A name a call's session could carry.
const CALL_1: &str = "w0|call-1@192.0.2.10|tag-1#mark1";
/// Another call's.
const CALL_2: &str = "w0|call-2@192.0.2.10|tag-2#mark2";

/// What `port` answers the release of the session named `name`.
async fn release(port: &RelayAnchor, name: &str) -> Answer {
    port.send(&AnchorCommand::Release(Release::new(name))).await.unwrap()
}

/// The names in `names`.
fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| name.to_string()).collect()
}

/// Any anchor on the relay releases a session by its name, whichever anchor
/// allocated it: any node holding the call's record releases its session. A
/// repeated release, and one of a name the relay holds nothing for, free
/// nothing more and are no refusal.
#[tokio::test(start_paused = true)]
async fn another_anchor_instance_releases_a_session_by_its_name() {
    let anchored = Anchored::new("anchor-session-names", 8).await;
    let other = RelayAnchor::new(anchored.relay.clone(), RELAY_IP, PAIR);
    let grant = anchored.anchor.open(&Open::new(CALL_1, PAIR)).await.unwrap();
    let again = other.open(&Open::new(CALL_1, PAIR)).await.unwrap();
    assert_eq!(again, grant, "one name, the same sides");
    assert_eq!(anchored.sessions().await, 1);

    assert!(matches!(release(&other, CALL_1).await, Answer::Released(_)));
    assert_eq!(release(&other, CALL_1).await, Answer::NotHeld, "released already");
    assert_eq!(release(&other, CALL_2).await, Answer::NotHeld, "never opened");
    assert_eq!(other.refused(), 0, "a release frees what the relay holds under its name");
    assert_eq!(anchored.sessions().await, 0, "the other anchor released the session");
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn two_anchor_instances_on_one_relay_hold_sessions_of_their_own() {
    let anchored = Anchored::new("anchor-two-instances", 8).await;
    let other = RelayAnchor::new(anchored.relay.clone(), RELAY_IP, PAIR);
    let mine = anchored.anchor.open(&Open::new(CALL_1, PAIR)).await.unwrap();
    let theirs = other.open(&Open::new(CALL_2, PAIR)).await.unwrap();
    let ports = |grant: &AnchorGrant| [grant.caller.port(), grant.callee.port()];
    let (mine_ports, their_ports) = (ports(&mine), ports(&theirs));
    assert!(
        mine_ports.iter().all(|port| !their_ports.contains(port)),
        "each name's session has ports of its own: {mine_ports:?} {their_ports:?}"
    );
    assert_eq!(anchored.sessions().await, 2);

    release(&other, CALL_2).await;
    assert_eq!(other.refused(), 0);
    assert_eq!(anchored.sessions().await, 1, "the other name's release leaves mine held");

    release(&anchored.anchor, CALL_1).await;
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}

/// The relay lists the names of the sessions it holds, whichever port opened
/// them, and its probe counts every named session it granted, once whatever
/// the openings repeated, and every one it released, once whatever the
/// releases repeated.
#[tokio::test(start_paused = true)]
async fn the_relay_lists_the_names_it_holds_and_probes_what_it_granted_and_released() {
    let anchored = Anchored::new("anchor-list-and-probe", 8).await;
    let other = RelayAnchor::new(anchored.relay.clone(), RELAY_IP, PAIR);
    anchored.anchor.open(&Open::new(CALL_1, PAIR)).await.unwrap();
    other.open(&Open::new(CALL_2, PAIR)).await.unwrap();
    other.open(&Open::new(CALL_1, PAIR)).await.unwrap();
    assert_eq!(anchored.anchor.list().await.unwrap(), names(&[CALL_1, CALL_2]));
    assert_eq!(other.list().await.unwrap(), names(&[CALL_1, CALL_2]), "one relay, one list");

    release(&other, CALL_1).await;
    release(&other, CALL_1).await;
    let probe = Probe { held: names(&[CALL_2]), granted: 2, released: 1 };
    assert_eq!(anchored.anchor.probe().await.unwrap(), probe);
    release(&anchored.anchor, CALL_2).await;
    assert_eq!(other.list().await.unwrap(), BTreeSet::new());
    let probe = Probe { held: BTreeSet::new(), granted: 2, released: 2 };
    assert_eq!(other.probe().await.unwrap(), probe, "every session granted is released");
    anchored.finish().await;
}
