//! Under an owned origin every session description the B2BUA sends on a
//! dialog states that dialog's own origin (RFC 3264 §8, RFC 4566 §5.2),
//! whatever reaches it: a peer's `o=` line no reader accepts, replaced as
//! text; two descriptions one octet apart, one version apart; a second
//! session-level `o=` line, which leaves removed; the answer the
//! B2BUA composes in its own PRACK (RFC 3262 §5), on an early dialog and on a
//! confirmed one, and in the ACK of a straggling fork's 2xx; and a failure
//! final's capability description (RFC 3261 §21.4.26), no step of the
//! session, which states the dialog's current origin and advances nothing.
//! Each call is full, terminated and reaped, the RFC audit on, anchored on
//! the relay and plain.

use std::net::SocketAddr;

use b2bua::config::{LegOrigin, OwnedOrigin};
use b2bua_harness::{B2buaScene, B2buaSut, B2buaSutBuilder};
use scenario_harness::{Dialog, WaiverScope};
use sip_message::generators::InDialogMethod;

use crate::origin_property::model::{Ledger, Owned, Versions};
use crate::scene::{Anchored, RELAY_IP};

const ALICE_SID: u64 = 2890844526;
const BOB_SID: u64 = 2808844564;
/// The rule a reliable provisional to an INVITE that did not ask for one
/// breaks (RFC 3262 §3).
const UNASKED_RELIABLE: &str = "reliable-needs-client-opt-in";

fn owning(bob_port: u16) -> B2buaSutBuilder {
    B2buaSut::route_all_to("127.0.0.1", bob_port)
        .tune(|c| c.leg_origin = LegOrigin::Owned(OwnedOrigin::default()))
}

fn sdp(origin: &str, ip: &str, port: u16, direction: &str) -> String {
    format!(
        "v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na={direction}\r\n"
    )
}

fn alice(version: u64, port: u16, direction: &str) -> String {
    sdp(&format!("alice {ALICE_SID} {version} IN IP4 192.0.2.10"), "192.0.2.10", port, direction)
}

fn bob(version: u64, port: u16, direction: &str) -> String {
    sdp(&format!("bob {BOB_SID} {version} IN IP4 198.51.100.20"), "198.51.100.20", port, direction)
}

/// The `o=` value of `body`.
fn origin(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    text.split("\r\n").find_map(|l| l.strip_prefix("o=")).expect("an o= line").to_string()
}

/// The `o=` value of `body` without its version.
fn identity(body: &[u8]) -> Vec<String> {
    let o = origin(body);
    o.split(' ').enumerate().filter(|(i, _)| *i != 2).map(|(_, f)| f.to_string()).collect()
}

/// `body`'s lines but its `o=` lines.
fn apart_from_origin(body: &[u8]) -> Vec<Vec<u8>> {
    body.split(|&b| b == b'\n').filter(|l| !l.starts_with(b"o=")).map(<[u8]>::to_vec).collect()
}

/// The version of `body`'s `o=` line.
fn version(body: &[u8]) -> u64 {
    origin(body).split(' ').nth(2).and_then(|v| v.parse().ok()).expect("a session version")
}

/// The scene of a case, anchored on the relay or plain.
enum Stage {
    Anchored(Box<Anchored>),
    Plain(Box<B2buaScene>),
}

impl Stage {
    async fn new(name: &str, anchored: bool) -> Self {
        match anchored {
            true => Self::Anchored(Box::new(Anchored::with(name, 8, owning).await)),
            false => Self::Plain(Box::new(B2buaScene::with_b2bua(name, owning).await)),
        }
    }

    fn scene(&self) -> &B2buaScene {
        match self {
            Self::Anchored(a) => &a.scene,
            Self::Plain(s) => s,
        }
    }

    /// Finish the scene, the layer audit accepting `peer_findings`: a rule
    /// each and the peer that breaks it on purpose.
    async fn finish(self, peer_findings: &[(&str, SocketAddr)]) {
        match self {
            Self::Anchored(a) => drop(a.finish_with_peer_finding(peer_findings).await),
            Self::Plain(s) => drop((*s).finish().await),
        }
    }
}

/// Every description each party receives, judged as one session a dialog
/// under the origin the B2BUA owns.
struct Judge {
    ledger: Ledger,
    owned: Owned,
}

impl Judge {
    fn new(s: &B2buaScene, anchored: bool) -> Self {
        let address = if anchored { RELAY_IP.to_string() } else { s.b2bua.addr.ip().to_string() };
        let owned = Owned { user: "-".into(), address, foreign_ids: vec![ALICE_SID, BOB_SID] };
        Self { ledger: Ledger::default(), owned }
    }

    fn alice(&mut self, tag: Option<&str>, body: &[u8]) {
        let dialog = tag.expect("the B2BUA's tag on alice's dialog");
        self.ledger.received("alice", dialog, body, Versions::Exact, Some(&self.owned));
    }

    fn bob(&mut self, call_id: &str, body: &[u8]) {
        self.ledger.received("bob", call_id, body, Versions::Exact, Some(&self.owned));
    }
}

/// alice's call to bob answered: alice's dialog, bob's, bob's Call-ID, and
/// the answer alice received.
async fn answered(s: &B2buaScene, j: &mut Judge) -> (Dialog, Dialog, String, Vec<u8>) {
    let offer = alice(1, 49170, "sendrecv");
    let mut call = s.alice.invite(&s.bob).with_sdp(&offer).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let call_id = uas.request().call_id().as_str().to_string();
    j.bob(&call_id, uas.request().body());
    uas.respond(200, "OK").with_sdp(&bob(1, 5004, "sendrecv")).await;
    let ok = call.expect(200).await;
    j.alice(ok.to().tag(), ok.body());
    let a = call.ack().await;
    s.bob.receive("ACK").await;
    (a, uas.dialog(), call_id, ok.body().to_vec())
}

/// alice re-offers under an `o=` line whose version no 64-bit integer holds
/// (RFC 3264 §5 bounds it): bob receives the dialog's own origin, one up.
async fn an_unreadable_origin(anchored: bool) {
    let stage = Stage::new(&format!("owned-bodies-unreadable-{anchored}"), anchored).await;
    let s = stage.scene();
    let mut j = Judge::new(s, anchored);
    let (mut a, _b, call_id, _) = answered(s, &mut j).await;
    let odd = sdp(
        &format!("alice {ALICE_SID} 99999999999999999999 IN IP4 192.0.2.10"),
        "192.0.2.10",
        49172,
        "sendrecv",
    );
    let mut reinvite = a.reinvite(Some(&odd)).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    j.bob(&call_id, at_bob.request().body());
    at_bob.respond(200, "OK").with_sdp(&bob(2, 5006, "sendrecv")).await;
    let ok = reinvite.expect(200).await;
    j.alice(ok.to().tag(), ok.body());
    a.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut a).await;
    stage.finish(&[]).await;
}

#[tokio::test(start_paused = true)]
async fn an_origin_no_reader_accepts_leaves_as_the_dialogs_own_plain() {
    an_unreadable_origin(false).await;
}

#[tokio::test(start_paused = true)]
async fn an_origin_no_reader_accepts_leaves_as_the_dialogs_own_anchored() {
    an_unreadable_origin(true).await;
}

/// alice's description at `version`, its `s=` the one octet `octet`, which is
/// no UTF-8, under the charset it states (RFC 4566 §6 `a=charset`).
fn alice_octet(version: u64, octet: u8) -> Vec<u8> {
    let mut body =
        format!("v=0\r\no=alice {ALICE_SID} {version} IN IP4 192.0.2.10\r\ns=").into_bytes();
    body.push(octet);
    body.extend_from_slice(
        b"\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\na=charset:ISO-8859-1\r\nm=audio 49170 RTP/AVP 0\r\na=sendrecv\r\n",
    );
    body
}

/// alice re-offers twice, her `s=` one octet that is no UTF-8 (RFC 4566 §5.3:
/// an octet string), another octet the second time: the two descriptions
/// differ, so bob receives each one version up, its octet as alice wrote it.
async fn two_descriptions_one_octet_apart(anchored: bool) {
    let stage = Stage::new(&format!("owned-bodies-octets-{anchored}"), anchored).await;
    let s = stage.scene();
    let mut j = Judge::new(s, anchored);
    let (mut a, _b, _, _) = answered(s, &mut j).await;
    let mut received = Vec::new();
    for (alice_version, octet) in [(2, 0xe9u8), (3, 0xe8)] {
        let mut reinvite = a
            .send_request(InDialogMethod::Invite)
            .with_body("application/sdp", alice_octet(alice_version, octet))
            .send_cancellable()
            .await;
        let mut at_bob = s.bob.receive("INVITE").await;
        let got = at_bob.request().body().to_vec();
        assert!(got.windows(3).any(|w| w == [b'=', octet, b'\r']), "the octet as alice wrote it");
        received.push((identity(&got), version(&got)));
        at_bob.respond(200, "OK").with_sdp(&bob(1, 5004, "sendrecv")).await;
        let ok = reinvite.expect(200).await;
        j.alice(ok.to().tag(), ok.body());
        a.ack(None).await;
        s.bob.receive("ACK").await;
    }
    assert_eq!(received[0].0, received[1].0, "one session on bob's dialog");
    let versions: Vec<u64> = received.iter().map(|(_, v)| *v).collect();
    assert_eq!(versions, [2, 3], "each changed description one version up");
    s.hangup(&mut a).await;
    stage.finish(&[]).await;
}

#[tokio::test(start_paused = true)]
async fn two_descriptions_one_octet_apart_leave_one_version_apart_plain() {
    two_descriptions_one_octet_apart(false).await;
}

#[tokio::test(start_paused = true)]
async fn two_descriptions_one_octet_apart_leave_one_version_apart_anchored() {
    two_descriptions_one_octet_apart(true).await;
}

/// The second session-level `o=` line of alice's re-offer.
const SECOND_ORIGIN: &str = "o=alice 1 1 IN IP4 203.0.113.9\r\n";

/// alice re-offers a description stating a second session-level `o=` line
/// (RFC 4566 §5 allows one): bob receives one, the dialog's own at the next
/// version, the second gone; on a plain call every other byte as alice wrote
/// it.
async fn two_session_origins(anchored: bool) {
    let stage = Stage::new(&format!("owned-bodies-two-origins-{anchored}"), anchored).await;
    let s = stage.scene();
    let mut j = Judge::new(s, anchored);
    let (mut a, _b, call_id, _) = answered(s, &mut j).await;
    let offer = alice(2, 49172, "sendrecv");
    let s_line = offer.find("\r\ns=").expect("an s= line") + 2;
    let doubled = format!("{}{SECOND_ORIGIN}{}", &offer[..s_line], &offer[s_line..]);
    let mut reinvite = a.reinvite(Some(&doubled)).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    let got = at_bob.request().body().to_vec();
    let origins = got.split(|&b| b == b'\n').filter(|l| l.starts_with(b"o=")).count();
    assert_eq!(origins, 1, "one o= line: {}", String::from_utf8_lossy(&got));
    j.bob(&call_id, &got);
    if !anchored {
        assert_eq!(apart_from_origin(&got), apart_from_origin(offer.as_bytes()), "alice's bytes");
    }
    at_bob.respond(200, "OK").with_sdp(&bob(2, 5006, "sendrecv")).await;
    let ok = reinvite.expect(200).await;
    j.alice(ok.to().tag(), ok.body());
    a.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut a).await;
    stage.finish(&[]).await;
}

#[tokio::test(start_paused = true)]
async fn a_second_session_origin_leaves_removed_plain() {
    two_session_origins(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_second_session_origin_leaves_removed_anchored() {
    two_session_origins(true).await;
}

/// bob refuses alice's re-offer with a 488 carrying capabilities that differ
/// from his answer: alice receives them under her dialog's current origin,
/// the version the last description there stated, and the next description
/// there is one up.
async fn a_refusal_with_a_description(anchored: bool) {
    let stage = Stage::new(&format!("owned-bodies-488-{anchored}"), anchored).await;
    let s = stage.scene();
    let mut j = Judge::new(s, anchored);
    let (mut a, mut b, call_id, a_answer) = answered(s, &mut j).await;
    let mut reinvite = a.reinvite(Some(&alice(2, 49172, "sendrecv"))).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    j.bob(&call_id, at_bob.request().body());
    at_bob.respond(488, "Not Acceptable Here").with_sdp(&bob(7, 5008, "sendrecv")).await;
    s.bob.receive("ACK").await;
    let refused = reinvite.expect(488).await;
    let held = &a_answer;
    assert_ne!(apart_from_origin(refused.body()), apart_from_origin(held), "another description");
    assert_eq!(identity(refused.body()), identity(held), "the dialog's origin");
    assert_eq!(version(refused.body()), version(held), "the version advances not");

    let mut reinvite = b.reinvite(Some(&bob(2, 5004, "sendonly"))).await;
    let mut at_alice = s.alice.receive("INVITE").await;
    j.alice(at_alice.request().from().tag(), at_alice.request().body());
    at_alice.respond(200, "OK").with_sdp(&alice(3, 49170, "recvonly")).await;
    let ok = reinvite.expect(200).await;
    j.bob(&call_id, ok.body());
    b.ack(None).await;
    s.alice.receive("ACK").await;
    s.hangup(&mut a).await;
    stage.finish(&[]).await;
}

#[tokio::test(start_paused = true)]
async fn a_failure_finals_description_states_the_dialogs_origin_and_advances_nothing_plain() {
    a_refusal_with_a_description(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_failure_finals_description_states_the_dialogs_origin_and_advances_nothing_anchored() {
    a_refusal_with_a_description(true).await;
}

/// alice's offerless INVITE, without 100rel: bob offers in a reliable 183
/// nobody asked for (his own deviation from RFC 3262 §3, waived on him),
/// which the B2BUA PRACKs itself with an answer of its own composing (§5),
/// every stream rejected (RFC 3264 §6); bob's 200 repeats the offer, alice
/// answers in her ACK, then re-offers. Every description bob receives states
/// his dialog's own origin, one up per change; the ACK he receives is bare,
/// the PRACK having answered his offer.
async fn the_stacks_own_prack_answer(anchored: bool) {
    let stage = Stage::new(&format!("owned-bodies-prack-{anchored}"), anchored).await;
    let s = stage.scene();
    let why = "bob sends a reliable provisional the INVITE did not ask for";
    s.h.waive(WaiverScope::rule(UNASKED_RELIABLE, why).on_party("bob"));
    let mut j = Judge::new(s, anchored);
    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let call_id = uas.request().call_id().as_str().to_string();
    let offer = bob(1, 5004, "sendrecv");
    uas.respond(183, "Session Progress").with_sdp(&offer).reliable(1).await;
    let preview = call.expect(183).await;
    j.alice(preview.to().tag(), preview.body());
    let mut prack = s.bob.receive("PRACK").await;
    j.bob(&call_id, prack.request().body());
    prack.respond(200, "OK").await;
    uas.respond(200, "OK").with_sdp(&offer).await;
    let ok = call.expect(200).await;
    j.alice(ok.to().tag(), ok.body());
    let mut a = call.ack_with(Some(&alice(1, 49170, "sendrecv"))).await;
    let ack = s.bob.receive("ACK").await;
    j.bob(&call_id, ack.request().body());
    let mut reinvite = a.reinvite(Some(&alice(2, 49172, "sendrecv"))).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    j.bob(&call_id, at_bob.request().body());
    at_bob.respond(200, "OK").with_sdp(&bob(2, 5006, "sendrecv")).await;
    let ok = reinvite.expect(200).await;
    j.alice(ok.to().tag(), ok.body());
    a.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut a).await;
    assert_eq!(j.ledger.judged, 5, "every description both parties received judged");
    let bob = s.bob.addr();
    stage.finish(&[(UNASKED_RELIABLE, bob)]).await;
}

#[tokio::test(start_paused = true)]
async fn the_stacks_own_prack_answer_states_the_dialogs_origin_plain() {
    the_stacks_own_prack_answer(false).await;
}

#[tokio::test(start_paused = true)]
async fn the_stacks_own_prack_answer_states_the_dialogs_origin_anchored() {
    the_stacks_own_prack_answer(true).await;
}

/// alice's offerless INVITE forks: two forks preview on their own tags, the
/// second answers with its offer, alice answers in her ACK; the first fork
/// answers late, and the B2BUA ACKs that straggler with an answer of its own
/// composing that rejects every stream (RFC 3264 §6), then releases it. The
/// straggler's ACK states the session of bob's leg, the forks sharing the
/// INVITE's, at the version one above the one the answered dialog reached
/// (the limit the contract states); then alice re-offers on the answered
/// dialog.
async fn a_straggling_forks_ack(anchored: bool) {
    let stage = Stage::new(&format!("owned-bodies-straggler-{anchored}"), anchored).await;
    let s = stage.scene();
    let mut j = Judge::new(s, anchored);
    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let call_id = uas.request().call_id().as_str().to_string();
    let first = sdp("bob 1111 1 IN IP4 198.51.100.20", "198.51.100.20", 5004, "sendrecv");
    let second = sdp("carol 2222 1 IN IP4 198.51.100.30", "198.51.100.30", 6004, "sendrecv");
    uas.respond(183, "Session Progress").with_to_tag("fork1").with_sdp(&first).await;
    let preview = call.expect(183).await;
    j.alice(preview.to().tag(), preview.body());
    uas.respond(183, "Session Progress").with_to_tag("fork2").with_sdp(&second).await;
    let preview = call.expect(183).await;
    j.alice(preview.to().tag(), preview.body());
    uas.adopt_to_tag("fork2");
    uas.respond(200, "OK").with_sdp(&second).await;
    let ok = call.expect(200).await;
    j.alice(ok.to().tag(), ok.body());
    let mut a = call.ack_with(Some(&alice(1, 49170, "sendrecv"))).await;
    let answered_ack = s.bob.receive("ACK").await.request().body().to_vec();
    j.bob(&format!("{call_id}|fork2"), &answered_ack);

    uas.respond(200, "OK").with_to_tag("fork1").with_sdp(&first).await;
    let straggler_ack = s.bob.receive("ACK").await.request().body().to_vec();
    j.bob(&format!("{call_id}|fork1"), &straggler_ack);
    assert_eq!(identity(&straggler_ack), identity(&answered_ack), "the session of bob's leg");
    assert_eq!(version(&straggler_ack), version(&answered_ack) + 1, "the answered dialog's next");
    let mut bye = s.bob.receive("BYE").await;
    bye.respond(200, "OK").await;

    let mut reinvite = a.reinvite(Some(&alice(2, 49172, "sendrecv"))).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    j.bob(&format!("{call_id}|fork2"), at_bob.request().body());
    let reanswer = sdp("carol 2222 2 IN IP4 198.51.100.30", "198.51.100.30", 6006, "sendrecv");
    at_bob.respond(200, "OK").with_sdp(&reanswer).await;
    let ok = reinvite.expect(200).await;
    j.alice(ok.to().tag(), ok.body());
    a.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut a).await;
    assert_eq!(j.ledger.judged, 7, "every description both parties received judged");
    stage.finish(&[]).await;
}

#[tokio::test(start_paused = true)]
async fn a_straggling_forks_ack_states_the_legs_session_plain() {
    a_straggling_forks_ack(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_straggling_forks_ack_states_the_legs_session_anchored() {
    a_straggling_forks_ack(true).await;
}

/// The rule a UAS breaks that answers an INVITE 2xx while a reliable
/// provisional carrying an offer is not PRACKed (RFC 3262 §3).
const EARLY_2XX: &str = "delay-2xx-on-unacked-reliable-1xx-with-sdp";
/// The rule a UAC breaks that never PRACKs a reliable provisional.
const UNACKED_RELIABLE: &str = "unacked-reliable-provisional";

/// alice's offerless INVITE asks for 100rel; bob offers in a reliable 183,
/// shown to alice reliably, and answers 200 before her PRACK (his own
/// deviation from RFC 3262 §3, which the B2BUA relays to alice); alice ACKs
/// with no answer and never PRACKs. The B2BUA PRACKs bob's 183 itself on his
/// confirmed dialog as her ACK leaves, its answer rejecting every stream (RFC
/// 3262 §5, RFC 3264 §6), at his dialog's first version; alice's re-offer
/// then reaches bob one version up.
async fn the_stacks_own_prack_on_a_confirmed_dialog(anchored: bool) {
    let stage = Stage::new(&format!("owned-bodies-confirmed-prack-{anchored}"), anchored).await;
    let s = stage.scene();
    let bob_deviates = "bob answers 200 before his reliable offer is PRACKed";
    s.h.waive(WaiverScope::rule(EARLY_2XX, bob_deviates).on_party("bob"));
    let relayed = "the B2BUA relays bob's early 200 before alice PRACKed the 183 it showed her";
    s.h.waive(WaiverScope::rule(EARLY_2XX, relayed).on_party("b2bua"));
    let alice_deviates = "alice never PRACKs the reliable 183 shown to her before the 200";
    s.h.waive(WaiverScope::rule(UNACKED_RELIABLE, alice_deviates).on_party("alice"));
    let mut j = Judge::new(s, anchored);
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_header("Supported", "100rel")
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    let call_id = uas.request().call_id().as_str().to_string();
    let offer = bob(1, 5004, "sendrecv");
    uas.respond(183, "Session Progress").with_sdp(&offer).reliable(1).await;
    let preview = call.expect(183).await;
    j.alice(preview.to().tag(), preview.body());
    uas.respond(200, "OK").with_sdp(&offer).await;
    let ok = call.expect(200).await;
    j.alice(ok.to().tag(), ok.body());
    let mut a = call.ack().await;
    let mut prack = s.bob.receive("PRACK").await;
    let answer = prack.request().body().to_vec();
    j.bob(&call_id, &answer);
    assert_eq!(version(&answer), 1, "the first description on bob's dialog");
    prack.respond(200, "OK").await;
    let ack = s.bob.receive("ACK").await;
    assert!(ack.request().body().is_empty(), "the PRACK answered bob's offer: a bare ACK");

    let mut reinvite = a.reinvite(Some(&alice(1, 49172, "sendrecv"))).await;
    let mut at_bob = s.bob.receive("INVITE").await;
    let reoffer = at_bob.request().body().to_vec();
    j.bob(&call_id, &reoffer);
    assert_eq!(version(&reoffer), 2, "one up on bob's confirmed dialog");
    at_bob.respond(200, "OK").with_sdp(&bob(2, 5006, "sendrecv")).await;
    let ok = reinvite.expect(200).await;
    j.alice(ok.to().tag(), ok.body());
    a.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut a).await;
    assert_eq!(j.ledger.judged, 5, "every description both parties received judged");
    let (alice, bob) = (s.alice.addr(), s.bob.addr());
    let b2bua = s.b2bua.addr;
    stage.finish(&[(EARLY_2XX, bob), (EARLY_2XX, b2bua), (UNACKED_RELIABLE, alice)]).await;
}

#[tokio::test(start_paused = true)]
async fn the_stacks_own_prack_on_a_confirmed_dialog_states_its_origin_plain() {
    the_stacks_own_prack_on_a_confirmed_dialog(false).await;
}

#[tokio::test(start_paused = true)]
async fn the_stacks_own_prack_on_a_confirmed_dialog_states_its_origin_anchored() {
    the_stacks_own_prack_on_a_confirmed_dialog(true).await;
}
