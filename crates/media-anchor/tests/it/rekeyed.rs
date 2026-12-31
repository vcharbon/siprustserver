//! An answered call one of whose sides is secured, and the re-offers its
//! parties make of each other: each description at an address, a direction
//! and a version of its own, a secured party's under one line of its own.

use b2bua::anchor::AnchorSideId;
use scenario_harness::{Agent, Dialog};
use sip_message::SipResponse;

use crate::scene::{ANSWER, HOP, OFFER};
use crate::secured::{line, securing, stated, Secured, GCM_256};

/// What a party of the call describes, `nth` versions after its first.
#[derive(Clone, Copy)]
pub struct Says<'a> {
    pub nth: u64,
    /// The port its stream is received at; `None`: its first.
    pub port: Option<u16>,
    /// The direction, where it states one.
    pub direction: Option<&'a str>,
    /// Its key, where it speaks SRTP, under suite [`GCM_256`].
    pub key: Option<&'a str>,
}

impl<'a> Says<'a> {
    pub fn plain(nth: u64) -> Self {
        Self { nth, port: None, direction: None, key: None }
    }

    pub fn under(self, key: &'a str) -> Self {
        Self { key: Some(key), ..self }
    }

    pub fn at(self, port: u16) -> Self {
        Self { port: Some(port), ..self }
    }

    pub fn flowing(self, direction: &'a str) -> Self {
        Self { direction: Some(direction), ..self }
    }

    /// Alice's description, `bob`'s where he is the author.
    pub fn sdp(self, bob: bool) -> String {
        let (first, version, home) =
            if bob { (ANSWER, 2_808_844_564, 5004) } else { (OFFER, 2_890_844_526, 49170) };
        let sdp = first
            .replace(&format!("{version} IN"), &format!("{} IN", version + self.nth))
            .replace(&format!("audio {home}"), &format!("audio {}", self.port.unwrap_or(home)));
        let direction = self.direction.map(|direction| format!("a={direction}\r\n"));
        let sdp = sdp + &direction.unwrap_or_default();
        match self.key {
            Some(key) => securing(&sdp, &[line(1, GCM_256, key)]),
            None => sdp,
        }
    }
}

/// Alice's dialog and bob's, once he answered her INVITE: each description
/// their first, under the key given where there is one.
pub async fn answered(
    secured: &Secured,
    hers: Option<&str>,
    his: Option<&str>,
) -> (Dialog, Dialog) {
    let scene = &secured.anchored.scene;
    let first = |key| Says { key, ..Says::plain(0) };
    let invite = scene.alice.invite(&scene.bob).with_sdp(&first(hers).sdp(false));
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&first(his).sdp(true)).await;
    call.expect(200).await;
    let alices = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    (alices, uas.dialog())
}

/// `by`'s re-INVITE offering `offer`, answered 200 with `answer` by `to`,
/// then acknowledged: the transport and lines `to` was offered, and those
/// `by` was answered.
pub async fn reoffers(
    secured: &Secured,
    by: &mut Dialog,
    to: &Agent,
    (offer, answer): (&str, &str),
) -> [(String, Vec<String>); 2] {
    let mut reinvite = by.reinvite(Some(offer)).await;
    let mut asked = to.receive("INVITE").await;
    let offered = stated(asked.request().body());
    asked.respond(200, "OK").with_sdp(answer).await;
    let given = stated(reinvite.expect(200).await.body());
    by.ack(None).await;
    to.receive("ACK").await;
    secured.anchored.scene.h.advance(HOP).await;
    [offered, given]
}

/// The relay's key toward `side`'s party, for the suite every party here
/// speaks.
pub fn ours(secured: &Secured, side: AnchorSideId) -> String {
    secured.port.granted(side)[0].clone()
}

/// The sides whose keys the relay was asked to renew, in order.
pub fn renewed(secured: &Secured) -> Vec<AnchorSideId> {
    secured.port.renewals().into_iter().map(|(side, _)| side).collect()
}

/// Asserts that no key of the relay's was told with two addresses: a relay
/// whose far address moves starts its packet counter again, and would
/// protect other media under the keystream it used.
pub fn no_key_is_told_at_two_addresses(secured: &Secured) {
    let mut at = std::collections::BTreeMap::new();
    for told in secured.port.stated() {
        let b2bua_harness::ToldSecurity::Keyed { ours, .. } = told.security else { continue };
        let first = *at.entry(ours).or_insert(told.rtp);
        assert_eq!(first, told.rtp, "one key at two addresses: {:?}", secured.port.stated());
    }
}

/// The status and the body's description of `response`.
pub fn answer_of(response: &SipResponse) -> (u16, (String, Vec<String>)) {
    (response.status(), stated(response.body()))
}
