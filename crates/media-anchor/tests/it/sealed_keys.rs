//! A relay that secures media: the keys the parties state are the B2BUA's to
//! take, so each is on the wire it arrived on and nowhere else (ADR-0095).

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, Open, Probe, Unreachable,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::{Call, CallBodyCodec, MsgpackCodec};
use media_anchor::RelayAnchor;
use sip_message::generators::InDialogMethod;
use srtp::{sdes, MasterKey, Suite};

use crate::scene::{Anchored, ANSWER, HOP, OFFER};

/// The relay's anchor, as one of a relay that secures media.
struct Securing(RelayAnchor);

#[async_trait]
impl AnchorPort for Securing {
    fn pair(&self) -> &str {
        self.0.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.0.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.0.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.0.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.0.probe().await
    }

    fn secures_media(&self) -> bool {
        true
    }
}

pub(crate) async fn secured(name: &str) -> Anchored {
    let route = |port| B2buaSut::route_all_to("127.0.0.1", port).keep_terminated_calls();
    Anchored::through(name, 8, |anchor| Arc::new(Securing(anchor)), route).await
}

/// A test key and every form a leak of it could take.
pub(crate) struct Canary {
    pub(crate) params: String,
    forms: Vec<Vec<u8>>,
}

impl Canary {
    /// The key of `suite` whose octets count up from `first`.
    pub(crate) fn new(suite: Suite, first: u8) -> Self {
        let octets: Vec<u8> = (first..).take(suite.key_len() + suite.salt_len()).collect();
        let (key, salt) = octets.split_at(suite.key_len());
        Self::stated(suite, sdes::write(&MasterKey::new(suite, key, salt).unwrap()).as_str())
    }

    /// The key of `suite` a description states as `params`.
    pub(crate) fn stated(suite: Suite, params: &str) -> Self {
        let params = params.to_string();
        let base64 = params.strip_prefix("inline:").unwrap().to_string();
        let octets = octets_of(&base64);
        let key = &octets[..suite.key_len()];
        let hex: String = key.iter().map(|octet| format!("{octet:02x}")).collect();
        let debug = format!("{key:?}");
        let debug = debug.trim_matches(['[', ']']).to_string();
        let forms = vec![
            base64.trim_end_matches('=').into(),
            hex.to_uppercase().into(),
            hex.into(),
            debug.into(),
            key.to_vec(),
        ];
        Self { params, forms }
    }

    /// Whether `text` holds the key as a description states it.
    pub(crate) fn is_stated_in(&self, text: &[u8]) -> bool {
        let stated = &self.forms[0];
        text.windows(stated.len()).any(|seen| seen == stated)
    }

    /// Asserts that `text`, named `place`, holds no form of the key.
    pub(crate) fn is_absent(&self, place: &str, text: &[u8]) {
        for form in &self.forms {
            let found = text.windows(form.len()).any(|seen| seen == form);
            assert!(!found, "{place} holds {:?}", String::from_utf8_lossy(form));
        }
    }
}

/// The octets `base64` writes.
fn octets_of(base64: &str) -> Vec<u8> {
    let alphabet: Vec<u8> =
        (b'A'..=b'Z').chain(b'a'..=b'z').chain(b'0'..=b'9').chain(*b"+/").collect();
    let sextet = |c: u8| alphabet.iter().position(|of| *of == c).map(|at| at as u32);
    let sextets: Vec<u32> = base64.bytes().map_while(sextet).collect();
    let octets = sextets.chunks(4).flat_map(|four| {
        let word = (0..4).fold(0, |word, at| word << 6 | four.get(at).copied().unwrap_or(0));
        word.to_be_bytes()[1..four.len()].to_vec()
    });
    octets.collect()
}

/// `call`'s record as it is stored, each body in it byte for byte.
pub(crate) fn encoded(call: &Call) -> Vec<u8> {
    MsgpackCodec::new().encode(call).expect("the record encodes")
}

/// One traced call of parties that state keys, valid, of a suite that is not
/// served and in a capability, with a re-INVITE to hold under a new one: each
/// is read, and is absent from what the other party is given and from the
/// record, the trace, the log, the relay's commands and the call's end.
#[tokio::test(start_paused = true)]
async fn a_key_is_nowhere_but_on_its_own_wire() {
    let (_guard, log) = observe_testkit::test_buffer();
    let hers = Canary::new(Suite::AeadAes256Gcm, 0x10);
    let unserved = Canary::new(Suite::AesCm128HmacSha1_80, 0x48);
    let capable = Canary::new(Suite::AesCm128HmacSha1_80, 0x70);
    let his = Canary::new(Suite::AesCm128HmacSha1_80, 0x98);
    let on_hold = Canary::new(Suite::AeadAes128Gcm, 0xc0);
    let offer = format!(
        "{OFFER}a=crypto:1 AEAD_AES_256_GCM {}|2^40\r\na=crypto:2 AES_CM_128_HMAC_SHA1_32 {}\r\n\
         a=acap:1 crypto:3 AES_CM_128_HMAC_SHA1_80 {}\r\n",
        hers.params, unserved.params, capable.params
    );
    let answer = format!("{ANSWER}a=crypto:1 AES_CM_128_HMAC_SHA1_80 {}\r\n", his.params);
    let hold = format!(
        "{}a=sendonly\r\na=crypto:1 AEAD_AES_128_GCM {}\r\n",
        OFFER.replace("2890844526 IN", "2890844527 IN"),
        on_hold.params
    );
    let held = ANSWER.replace("2808844564 IN", "2808844565 IN") + "a=recvonly\r\n";

    let anchored = secured("anchored-sealed-keys").await;
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(&offer);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let mut given = vec![uas.request().image().to_vec()];
    uas.respond(200, "OK").with_sdp(&answer).await;
    given.push(call.expect(200).await.image().to_vec());
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    let mut reinvite = dialog.request(InDialogMethod::Invite, Some(&hold)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    given.push(uas.request().image().to_vec());
    uas.respond(200, "OK").with_sdp(&held).await;
    given.push(reinvite.expect(200).await.image().to_vec());
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    let call_ref = call::derive_call_ref("w0", dialog.call_id(), dialog.local_tag());
    let standing = scene.b2bua.live_call(&call_ref).expect("the call stands");
    scene.hangup(&mut dialog).await;
    settle_until(|| !scene.b2bua.cdr_records().is_empty()).await;

    let log = log.lines().join("\n");
    let ended = scene.b2bua.terminated_calls();
    let records: Vec<Vec<u8>> = [&standing].into_iter().chain(&ended).map(encoded).collect();
    assert!(records.len() > 1, "the call standing, and as it ended");
    let mut places: Vec<(&str, Vec<u8>)> = vec![
        ("the log and the trace", log.clone().into_bytes()),
        ("the call printed", format!("{standing:?}{ended:?}").into_bytes()),
        ("the CDR", format!("{:?}", scene.b2bua.cdr_records()).into_bytes()),
        ("the relay's openings", format!("{:?}", anchored.openings()).into_bytes()),
        ("the relay's commands", format!("{:?}", anchored.commands()).into_bytes()),
        ("the metrics", format!("{:?}", scene.b2bua.relay_counts()).into_bytes()),
    ];
    places.extend(records.into_iter().map(|record| ("the record", record)));
    places.extend(given.into_iter().map(|message| ("a message given to the other", message)));
    for key in [&hers, &unserved, &capable, &his, &on_hold] {
        for (place, text) in &places {
            key.is_absent(place, text);
        }
    }
    let standing = String::from_utf8_lossy(&encoded(&standing)).into_owned();
    assert!(standing.contains("AEAD_AES_256_GCM sealed:"), "the record has the line, sealed");
    assert!(log.contains("AEAD_AES_256_GCM sealed:"), "the trace has the line, sealed");
    assert!(log.contains("AES_CM_128_HMAC_SHA1_32 refused:suite"), "and the refused one");
    assert_eq!(scene.b2bua.relay_counts().unwrap().keys_stopped, 0);
    anchored.finish().await;
}

/// A key bob states where no description is, in the text of his answer to an
/// INFO, does not reach alice: she is answered without it, and the call ends
/// on both sides.
#[tokio::test(start_paused = true)]
async fn a_message_that_would_relay_a_key_is_not_sent_and_the_call_ends() {
    let anchored = secured("anchored-stopped-key").await;
    let scene = &anchored.scene;
    let invite = scene.alice.invite(&scene.bob).with_sdp(OFFER);
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;

    let mut info = dialog.request(InDialogMethod::Info, None).await;
    let his = Canary::new(Suite::AeadAes256Gcm, 0x10);
    let text = format!("a=crypto:1 AEAD_AES_256_GCM {}\r\n", his.params);
    let mut asked = scene.bob.receive("INFO").await;
    asked.respond(200, "OK").with_body("text/plain", text.into_bytes()).await;
    let answered = info.expect(200).await;
    his.is_absent("the answer", answered.image());
    assert_eq!(answered.body().as_ref(), b"");
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(scene.b2bua.relay_counts().unwrap().keys_stopped, 1);
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "the call's end released the session");
    anchored.finish().await;
}
