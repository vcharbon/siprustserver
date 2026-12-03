//! A caller's retry after a challenge (RFC 3261 §22.2: the same Call-ID and
//! From tag, the CSeq one higher, §8.1.3.5), on a call whose callee leg the
//! B2BUA states an origin of its own on. The retry is a call of its own: its
//! leg is dialled on the challenged leg's Call-ID again (ADR-0059), and the
//! origin the B2BUA owns there continues the challenged INVITE's session at
//! the next version, its relay session apart from the first. Both calls end
//! reaped, each relay session released, no limiter hold and no lock left.

use std::time::Duration;

use b2bua::config::{LegOrigin, OwnedOrigin};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::{ClientInvite, Party};

use crate::origin_property::model::{Ledger, Versions};
use crate::scene::{Anchored, ANSWER, OFFER};

const CALL_ID: &str = "challenged@192.0.2.10";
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

/// The challenge, then the retry answered and ended, both calls reaped,
/// every INVITE bob receives judged on its Call-ID by `ledger`.
async fn challenged_then_retried(s: &B2buaScene, ledger: &mut Ledger) {
    let first_cseq = Party::Caller.first_cseq();
    let mut first = invite(s, first_cseq, false).await;
    let mut uas = s.bob.receive("INVITE").await;
    let call_id = uas.request().call_id().as_str().to_string();
    ledger.received("bob", &call_id, uas.request().body(), Versions::Rfc, None);
    uas.respond(407, "Proxy Authentication Required")
        .with_header("Proxy-Authenticate", "Digest realm=\"bob\", nonce=\"n1\"")
        .await;
    s.bob.receive("ACK").await;
    first.expect(407).await;
    s.h.advance(TRANSIT).await;

    let mut retry = invite(s, first_cseq + 1, true).await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(uas.request().call_id().as_str(), call_id, "the retry's leg reuses the Call-ID");
    ledger.received("bob", &call_id, uas.request().body(), Versions::Rfc, None);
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

#[tokio::test(start_paused = true)]
async fn a_retry_after_a_challenge_continues_the_owned_origin_and_leaks_nothing_anchored() {
    let anchored = Anchored::with("owned-origin-retry-anchored", 8, owning).await;
    let mut ledger = Ledger::default();
    challenged_then_retried(&anchored.scene, &mut ledger).await;
    assert_eq!(ledger.judged, 2, "both INVITEs judged on one Call-ID");
    assert_eq!(anchored.sessions_allocated(), 2, "each call allocated a relay session");
    assert_eq!(anchored.sessions().await, 0, "both relay sessions released");
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_retry_after_a_challenge_continues_the_owned_origin_and_leaks_nothing_plain() {
    let s = B2buaScene::with_b2bua("owned-origin-retry-plain", owning).await;
    let mut ledger = Ledger::default();
    challenged_then_retried(&s, &mut ledger).await;
    assert_eq!(ledger.judged, 2, "both INVITEs judged on one Call-ID");
    s.finish().await;
}
