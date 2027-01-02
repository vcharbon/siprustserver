//! No key the relay drew for a session is taken for a party's, one it speaks
//! under no more included.

use std::sync::Arc;

use media_relay::{ExpectFarFailure, GrantedKey, StatedKeys};
use media_relay_core::{FarAddress, SessionId, Side};
use srtp::Suite;

use crate::keyring::{copy, SUITE};
use crate::plain::{Costs, Plain};

const SESSION: SessionId = SessionId(1);

#[tokio::test(start_paused = true)]
async fn a_key_drawn_before_a_renewal_is_no_partys() {
    let scene = Plain::new(Costs::default());
    let relay = &scene.relay;
    let mut drawn: Vec<GrantedKey> = Vec::new();
    for side in [Side::A, Side::B] {
        drawn.extend(relay.open_secured(SESSION, "n", side, &Suite::ALL).await.unwrap().keys);
    }
    drawn.extend(relay.renew(SESSION, Side::B, &[SUITE]).await.unwrap());
    let current = relay.renew(SESSION, Side::A, &[SUITE]).await.unwrap().remove(0);
    for before in &drawn {
        let party = Arc::new(copy(&before.key));
        let keys = StatedKeys { tag: current.tag, ours: current.key.clone(), party };
        let far = FarAddress::new("192.0.2.10:49170".parse().unwrap());
        let stated = relay.expect_secured_far(SESSION, Side::A, far, Some(keys), None).await;
        assert_eq!(stated, Err(ExpectFarFailure::OwnKey), "drawn as {}", before.tag);
    }
    scene.relay.close().await.unwrap();
}
