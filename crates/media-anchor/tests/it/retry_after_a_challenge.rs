//! A caller's retry after a challenge (RFC 3261 §22.2: the same Call-ID and
//! From tag, a higher CSeq, §8.1.3.5), on a call whose callee leg the B2BUA
//! states an origin of its own on. The retry is a call of its own: its leg is
//! dialled on the challenged leg's Call-ID again (ADR-0059) under a From tag
//! of its own, so its INVITE opens a session of its own (§12): another sess-id
//! at the first version, whatever the CSeq step, its relay session apart from
//! the first. Both calls end reaped, each relay session released, no limiter
//! hold and no lock left.

use std::time::Duration;

use b2bua::config::{LegOrigin, OwnedOrigin};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::{ClientInvite, Party, WaiverScope};

use crate::origin_property::model::{Ledger, Versions};
use crate::scene::{Anchored, ANSWER, OFFER};

const CALL_ID: &str = "challenged@192.0.2.10";
/// The rule a retry more than one CSeq higher breaks.
const CSEQ_RULE: &str = "cseq-in-dialog-order";
const FROM_TAG: &str = "challenged-from-tag";
/// Past the simulated transit of a request and its answer.
const TRANSIT: Duration = Duration::from_millis(500);

/// alice's INVITE under the challenged identity, its CSeq `cseq`, carrying
/// her credentials where `authorized`.
async fn invite(s: &B2buaScene, cseq: u32, authorized: bool) -> ClientInvite {
    let mut invite = s.alice.invite(&s.bob).identity(CALL_ID, FROM_TAG).cseq(cseq);
    if authorized {
        invite = invite.with_header(
            "Proxy-Authorization",
            "Digest username=\"alice\", realm=\"bob\", nonce=\"n1\", uri=\"sip:bob@127.0.0.1\", \
             response=\"0123456789abcdef0123456789abcdef\"",
        );
    }
    invite.with_sdp(OFFER).through(s.b2bua.addr).send().await
}

/// The `o=` fields of `body`.
fn origin(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    let o = text.lines().find_map(|l| l.strip_prefix("o=")).expect("an o= line");
    o.split(' ').map(str::to_string).collect()
}

/// The INVITE bob receives, judged by `ledger` on its Call-ID and From tag;
/// the From tag and the `o=` fields.
fn judged(ledger: &mut Ledger, req: &sip_message::SipRequest) -> (String, Vec<String>) {
    let tag = req.from().tag().expect("a From tag").to_string();
    let dialog = format!("{} {tag}", req.call_id().as_str());
    ledger.received("bob", &dialog, req.body(), Versions::Rfc, None);
    (tag, origin(req.body()))
}

/// The challenge, then the retry at a CSeq `step` higher answered and ended,
/// both calls reaped, every INVITE bob receives judged by `ledger`: the
/// retry's INVITE under another From tag and another sess-id, both at the
/// first version.
async fn challenged_then_retried(s: &B2buaScene, ledger: &mut Ledger, step: u32) {
    if step != 1 {
        let why = "alice retries more than one CSeq higher on purpose (RFC 3261 §8.1.3.5)";
        s.h.waive(WaiverScope::rule(CSEQ_RULE, why).on_party("alice"));
    }
    let first_cseq = Party::Caller.first_cseq();
    let mut first = invite(s, first_cseq, false).await;
    let mut uas = s.bob.receive("INVITE").await;
    let call_id = uas.request().call_id().as_str().to_string();
    let (first_tag, first_origin) = judged(ledger, uas.request());
    uas.respond(407, "Proxy Authentication Required")
        .with_header("Proxy-Authenticate", "Digest realm=\"bob\", nonce=\"n1\"")
        .await;
    s.bob.receive("ACK").await;
    first.expect(407).await;
    s.h.advance(TRANSIT).await;

    let mut retry = invite(s, first_cseq + step, true).await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(uas.request().call_id().as_str(), call_id, "the retry's leg reuses the Call-ID");
    let (retry_tag, retry_origin) = judged(ledger, uas.request());
    assert_ne!(retry_tag, first_tag, "the retry's leg is dialled under a From tag of its own");
    assert_ne!(retry_origin[1], first_origin[1], "the retry's session is a session of its own");
    assert_eq!(first_origin[2], retry_origin[2], "both sessions open at the first version");
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    retry.expect(200).await;
    let mut dialog = retry.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.cdr_records().len() == 2 && s.b2bua.is_reaped()).await;
    assert_eq!(s.b2bua.new_calls().total(), 2, "each attempt is a call of its own");
}

fn owning(bob_port: u16) -> b2bua_harness::B2buaSutBuilder {
    B2buaSut::route_all_to("127.0.0.1", bob_port)
        .tune(|c| c.leg_origin = LegOrigin::Owned(OwnedOrigin::default()))
}

async fn anchored_retry(name: &str, step: u32) {
    let anchored = Anchored::with(name, 8, owning).await;
    let mut ledger = Ledger::default();
    challenged_then_retried(&anchored.scene, &mut ledger, step).await;
    assert_eq!(ledger.judged, 2, "both INVITEs judged");
    assert_eq!(anchored.sessions_allocated(), 2, "each call allocated a relay session");
    let [first, retry] = [0, 1].map(|n| anchored.openings()[n].session.clone());
    assert_ne!(first, retry, "a session's name is one call's alone");
    assert_eq!(anchored.sessions().await, 0, "both relay sessions released");
    let alice = anchored.scene.alice.addr();
    match step {
        1 => drop(anchored.finish().await),
        _ => drop(anchored.finish_with_peer_finding(&[(CSEQ_RULE, alice)]).await),
    }
}

async fn plain_retry(name: &str, step: u32) {
    let s = B2buaScene::with_b2bua(name, owning).await;
    let mut ledger = Ledger::default();
    challenged_then_retried(&s, &mut ledger, step).await;
    assert_eq!(ledger.judged, 2, "both INVITEs judged");
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_retry_after_a_challenge_opens_an_owned_session_of_its_own_and_leaks_nothing_anchored() {
    anchored_retry("owned-origin-retry-anchored", 1).await;
}

#[tokio::test(start_paused = true)]
async fn a_retry_after_a_challenge_opens_an_owned_session_of_its_own_and_leaks_nothing_plain() {
    plain_retry("owned-origin-retry-plain", 1).await;
}

/// A CSeq two higher, alice's own deviation from §8.1.3.5, waived on her:
/// the retry's session is a session of its own all the same.
#[tokio::test(start_paused = true)]
async fn a_retry_two_cseqs_higher_opens_an_owned_session_of_its_own_anchored() {
    anchored_retry("owned-origin-retry-two-anchored", 2).await;
}

#[tokio::test(start_paused = true)]
async fn a_retry_two_cseqs_higher_opens_an_owned_session_of_its_own_plain() {
    plain_retry("owned-origin-retry-two-plain", 2).await;
}
