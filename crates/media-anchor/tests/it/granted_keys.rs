//! The keys the relay grants a secured side (ADR-0095): each is on the wire
//! toward that side's party and nowhere else, as each party's own is on the
//! wire it came on.

use b2bua::anchor::AnchorSideId;
use b2bua_harness::settle_until;
use srtp::Suite;

use crate::rekeyed::renewed;
use crate::reoffer::REOFFER;
use crate::scene::{ANSWER, HOP, OFFER};
use crate::sealed_keys::{encoded, Canary};
use crate::secured::{
    key, line, secured_callee, secured_caller, securing, stated, under, Secured, GCM_128, GCM_256,
    SHA1_80,
};

/// The keys the relay granted `side`, one a suite.
fn granted(secured: &Secured, side: AnchorSideId) -> Vec<Canary> {
    let suites = [GCM_256, GCM_128, SHA1_80].map(|name| Suite::from_name(name).unwrap());
    let keys = secured.port.granted(side);
    assert_eq!(keys.len(), suites.len(), "a key a suite");
    suites.into_iter().zip(&keys).map(|(suite, params)| Canary::stated(suite, params)).collect()
}

/// A traced call with a re-INVITE to a new address, under a new key of the
/// secured party's, either side secured, alice's renewed as she moves: the
/// relay's keys, those a renewal replaced included, and the party's are
/// on that party's wire, and absent from the record, the trace, the log, what
/// is printed of the relay's openings and commands, the CDR, the metrics and
/// every message given to the other party. The record and the trace name the
/// key in use by its handle.
#[tokio::test(start_paused = true)]
async fn a_granted_key_is_on_the_wire_of_its_own_side_alone() {
    for by_alice in [true, false] {
        let (_guard, log) = observe_testkit::test_buffer();
        let (name, security, side) = if by_alice {
            ("granted-to-the-caller-side", secured_caller(), AnchorSideId::Caller)
        } else {
            ("granted-to-the-callee-side", secured_callee(), AnchorSideId::Callee)
        };
        let secured = Secured::new(name, security).await;
        let scene = &secured.anchored.scene;
        let (first, second) = (key(GCM_256, 0x90), key(GCM_256, 0xb8));
        let write = |keyed: bool, sdp: &str, params: &str| match keyed {
            true => securing(sdp, &[line(1, GCM_256, params)]),
            false => sdp.to_string(),
        };
        let invite = scene.alice.invite(&scene.bob).with_sdp(&write(by_alice, OFFER, &first));
        let mut call = invite.through(scene.b2bua.addr).send().await;
        let mut uas = scene.bob.receive("INVITE").await;
        let mut to_bob = vec![uas.request().image().to_vec()];
        uas.respond(200, "OK").with_sdp(&write(!by_alice, ANSWER, &first)).await;
        let mut to_alice = vec![call.expect(200).await.image().to_vec()];
        let mut dialog = call.ack().await;
        scene.bob.receive("ACK").await;
        let opened = granted(&secured, side);
        let mut reinvite = dialog.reinvite(Some(&write(by_alice, REOFFER, &second))).await;
        let mut uas = scene.bob.receive("INVITE").await;
        to_bob.push(uas.request().image().to_vec());
        let answer = ANSWER.replace("2808844564 IN", "2808844565 IN");
        uas.respond(200, "OK").with_sdp(&write(!by_alice, &answer, &second)).await;
        let ok = reinvite.expect(200).await;
        to_alice.push(ok.image().to_vec());
        dialog.ack(None).await;
        scene.bob.receive("ACK").await;
        scene.h.advance(HOP).await;
        let call_ref = call::derive_call_ref("w0", dialog.call_id(), dialog.local_tag());
        let standing = scene.b2bua.live_call(&call_ref).expect("the call stands");
        scene.hangup(&mut dialog).await;
        settle_until(|| !scene.b2bua.cdr_records().is_empty()).await;

        let keys = secured.port.granted(side);
        let given = if by_alice { ok.body().to_vec() } else { uas.request().body().to_vec() };
        assert_eq!(stated(&given), under(&[line(1, GCM_256, &keys[0])]), "on its own wire");
        let log = log.lines().join("\n");
        let ended = scene.b2bua.terminated_calls();
        assert!(!ended.is_empty(), "the call as it ended");
        let mut places: Vec<(&str, Vec<u8>)> = vec![
            ("the log and the trace", log.clone().into_bytes()),
            ("the call printed", format!("{standing:?}{ended:?}").into_bytes()),
            ("the CDR", format!("{:?}", scene.b2bua.cdr_records()).into_bytes()),
            ("the openings", format!("{:?}", secured.anchored.openings()).into_bytes()),
            ("the commands", format!("{:?}", secured.anchored.commands()).into_bytes()),
            ("the metrics", format!("{:?}", scene.b2bua.relay_counts()).into_bytes()),
        ];
        places.extend([&standing].into_iter().chain(&ended).map(|c| ("the record", encoded(c))));
        let plain = if by_alice { to_bob } else { to_alice };
        places.extend(plain.into_iter().map(|image| ("the other party's wire", image)));
        let suite = Suite::from_name(GCM_256).unwrap();
        let hers = [&first, &second].map(|params| Canary::stated(suite, params));
        assert_eq!(renewed(&secured).is_empty(), !by_alice, "alice alone moves");
        for key in opened.iter().chain(&granted(&secured, side)).chain(&hers) {
            for (place, text) in &places {
                key.is_absent(place, text);
            }
        }
        let record = String::from_utf8_lossy(&encoded(&standing)).into_owned();
        assert!(record.contains("AEAD_AES_256_GCM sealed:"), "the record names the key");
        assert!(log.contains("RTP/SAVP"), "the trace has the secured descriptions");
        assert_eq!(scene.b2bua.relay_counts().unwrap().keys_stopped, 0);
        secured.finish().await;
    }
}
