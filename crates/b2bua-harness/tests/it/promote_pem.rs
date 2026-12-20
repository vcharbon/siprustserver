//! promote18xPemTo200 — `relayFirst18xTo180` strategy `promote-pem-to-200`.
//!
//! The B2BUA promotes Bob's first `183 + SDP + P-Early-Media` into a synthetic
//! 200 OK toward Alice, opens a promotion window (Alice's in-dialog requests are
//! gated), confirms silently on Bob's real 200, and resyncs Alice with a
//! re-INVITE when Bob's final SDP differs from the promoted early-media SDP.

use b2bua_harness::{hangup, settle_until, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::{Harness, Party};
use sip_message::error::SipParseError;
use sip_message::header::kind::TokenKind;
use sip_message::header::{
    Allow, HeaderName, HeaderValue, ParamValue, Reason, Supported, TokenListHeader,
};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const EARLY: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
const FINAL_DIFF: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";

/// The `cause` a request's SIP Reason states (RFC 3326 §2).
fn reason_cause(req: &sip_message::SipRequest) -> Option<String> {
    let reasons = req.list::<Reason>().expect("readable Reason");
    let reason = sip_message::header::reason_for(&reasons, "SIP")?;
    Some(reason.param("cause").and_then(ParamValue::as_str)?.to_string())
}

/// Whether an option-tag list header states `token`. An absent header states
/// nothing; one no reader accepts is a defect the test must not hide.
fn has_token<K: TokenKind>(
    header: Option<Result<TokenListHeader<K>, SipParseError>>,
    token: &str,
) -> bool {
    header.is_some_and(|h| h.expect("readable option-tag list").contains(token))
}

async fn b2bua_pem(h: &Harness, name: &str, addr: &str, dest_port: u16) -> B2buaSut {
    B2buaSut::route_all_to_with_18x("127.0.0.1", dest_port, RelayFirst18xStrategy::PromotePemTo200)
        .start(h, name, addr)
        .await
}

#[tokio::test]
async fn promote_pem_happy_no_resync() {
    let h = Harness::with_transit_delay("promote-pem-happy-no-resync", 0);
    let alice = h.agent("alice", "127.0.0.1:5801").await;
    let bob = h.agent("bob", "127.0.0.1:5811").await;
    let b2bua = b2bua_pem(&h, "b2bua", "127.0.0.1:5821", 5811).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;

    let mut uas = bob.receive("INVITE").await;

    // Bob: 183 + SDP + P-Early-Media → promotion fires. Bob advertises a set
    // of his own, which is what the promoted 200 relays to alice.
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_header("Allow", "INVITE, ACK, BYE, CANCEL")
        .with_header("Supported", "100rel, timer, path")
        .with_sdp(EARLY)
        .await;

    // Alice sees a 200 OK carrying bob's early SDP, P-Early-Media stripped,
    // bob's Allow verbatim and his Supported minus the 100rel and timer the
    // service may not claim on her behalf (no reliable provisional reached
    // her, and the promoted 200 states no session interval).
    let ok = call.expect(200).await;
    assert!(!ok.body().is_empty(), "synthetic 200 carries bob's early SDP");
    assert_eq!(ok.body(), EARLY.as_bytes(), "early SDP relayed verbatim");
    assert!(ok.raw(HeaderName::PEarlyMedia).next().is_none(), "P-Early-Media stripped");
    let allow = ok.token_set::<Allow>().expect("an Allow").expect("readable Allow");
    assert_eq!(allow.to_wire(), "INVITE, ACK, BYE, CANCEL", "bob's Allow relayed verbatim");
    assert!(!has_token(ok.token_set::<Supported>(), "100rel"), "no 100rel");
    assert!(!has_token(ok.token_set::<Supported>(), "timer"), "no timer");
    assert!(has_token(ok.token_set::<Supported>(), "path"), "bob's other tag relayed");

    // Alice ACKs — absorbed locally; bob receives nothing yet.
    let mut dialog = call.ack().await;

    // Bob now sends 200 OK with the SAME SDP → no resync.
    uas.respond(200, "OK").with_sdp(EARLY).await;

    // B2BUA generates the local ACK toward bob.
    bob.receive("ACK").await;

    // Normal teardown.
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

/// Regression guard: same packet flow with the policy OFF → alice sees a 183
/// (not a synthetic 200), body + P-Early-Media survive the default relay.
#[tokio::test]
async fn no_policy_control() {
    let h = Harness::with_transit_delay("promote-pem-no-policy-control", 0);
    let alice = h.agent("alice", "127.0.0.1:5808").await;
    let bob = h.agent("bob", "127.0.0.1:5818").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5818).start(&h, "b2bua", "127.0.0.1:5828").await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;

    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;

    // Default relay-provisional fires — alice sees a 183, NOT a synthetic 200,
    // the SDP body survives the relay, and the callee's RFC 5009 early-media
    // authorization reaches her with it (§16.6): without it she has no standing
    // to render the early media the body describes.
    let p183 = call.expect(183).await;
    assert!(!p183.body().is_empty(), "183 body survives the default relay");
    let early_media = p183.raw_text(sip_message::HeaderName::PEarlyMedia).next();
    assert_eq!(
        early_media.as_ref().map(|v| v.as_str()),
        Some("sendrecv"),
        "the callee's P-Early-Media rides the relayed 183"
    );

    uas.respond(200, "OK").with_sdp(EARLY).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

#[tokio::test]
async fn resync_sdp_changed() {
    let h = Harness::with_transit_delay("promote-pem-resync-sdp-changed", 0);
    let alice = h.agent("alice", "127.0.0.1:5802").await;
    let bob = h.agent("bob", "127.0.0.1:5812").await;
    let b2bua = b2bua_pem(&h, "b2bua", "127.0.0.1:5822", 5812).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;

    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    let ok = call.expect(200).await;
    assert_eq!(ok.body(), EARLY.as_bytes());

    let mut dialog = call.ack().await;

    // Bob's 200 OK with DIFFERENT SDP triggers a resync re-INVITE on the a-leg.
    uas.respond(200, "OK").with_sdp(FINAL_DIFF).await;
    bob.receive("ACK").await;

    // Alice receives the resync re-INVITE carrying bob's new SDP + Allow/Supported.
    let mut resync = alice.receive("INVITE").await;
    let req = resync.request();
    assert!(
        String::from_utf8_lossy(req.body()).contains("m=audio 30000"),
        "resync re-INVITE carries bob's new SDP",
    );
    let allow = req.token_set::<Allow>().expect("an Allow").expect("readable Allow");
    assert!(allow.contains("INVITE"), "Allow on resync re-INVITE, got {}", allow.to_wire());
    assert!(req.token_set::<Supported>().is_some(), "Supported on resync re-INVITE");

    resync.respond(200, "OK").with_sdp(OFFER).await;
    // B2BUA's ACK to alice's 200 closes the window.
    alice.receive("ACK").await;

    // After the window closes, in-dialog flows resume — alice's INFO is relayed
    // to bob (NOT 488'd).
    let mut info = dialog.request(sip_message::generators::InDialogMethod::Info, None).await;
    bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;

    hangup(&mut dialog, &bob).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

#[tokio::test]
async fn b_fails_post_promote() {
    let h = Harness::with_transit_delay("promote-pem-b-fails-post-promote", 0);
    let alice = h.agent("alice", "127.0.0.1:5803").await;
    let bob = h.agent("bob", "127.0.0.1:5813").await;
    let b2bua = b2bua_pem(&h, "b2bua", "127.0.0.1:5823", 5813).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;

    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let _dialog = call.ack().await;

    // Bob fails — alice already saw 200 OK, so the failure cannot be relayed as a
    // routing failure. begin-termination BYEs the confirmed a-leg with a Reason.
    uas.respond(503, "Service Unavailable").await;
    bob.receive("ACK").await; // the b2bua completes bob's reject txn (§17.1.1.3)

    let mut bye = alice.receive("BYE").await;
    assert_eq!(
        reason_cause(bye.request()),
        Some("503".to_string()),
        "BYE carries Reason cause=503"
    );
    bye.respond(200, "OK").await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

#[tokio::test]
async fn resync_failed_by_a() {
    let h = Harness::with_transit_delay("promote-pem-resync-failed-by-a", 0);
    let alice = h.agent("alice", "127.0.0.1:5804").await;
    let bob = h.agent("bob", "127.0.0.1:5814").await;
    let b2bua = b2bua_pem(&h, "b2bua", "127.0.0.1:5824", 5814).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;

    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let _dialog = call.ack().await;

    uas.respond(200, "OK").with_sdp(FINAL_DIFF).await;
    bob.receive("ACK").await;

    // Resync re-INVITE arrives on alice — alice rejects with 488.
    let mut resync = alice.receive("INVITE").await;
    resync.respond(488, "Not Acceptable Here").await;

    // The B2BUA ACKs alice's 488 (RFC 3261 §17.1.1.3) before tearing down.
    alice.receive("ACK").await;

    // begin-termination BYEs both legs with Reason cause=488.
    let mut a_bye = alice.receive("BYE").await;
    assert_eq!(
        reason_cause(a_bye.request()),
        Some("488".to_string()),
        "alice BYE carries Reason cause=488",
    );
    a_bye.respond(200, "OK").await;
    let mut b_bye = bob.receive("BYE").await;
    assert_eq!(
        reason_cause(b_bye.request()),
        Some("488".to_string()),
        "bob BYE carries Reason cause=488",
    );
    b_bye.respond(200, "OK").await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

#[tokio::test]
async fn a_bye_during_window() {
    let h = Harness::with_transit_delay("promote-pem-a-bye-during-window", 0);
    let alice = h.agent("alice", "127.0.0.1:5805").await;
    let bob = h.agent("bob", "127.0.0.1:5815").await;
    let b2bua = b2bua_pem(&h, "b2bua", "127.0.0.1:5825", 5815).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;

    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let mut dialog = call.ack().await;

    // Alice hangs up before bob's final response.
    let mut bye = dialog.bye().await;
    bye.expect(200).await;

    // CANCEL targets bob's still-open INVITE transaction.
    bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    bob.receive("ACK").await; // the b2bua completes bob's 487 txn (§17.1.1.3)

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

#[tokio::test]
async fn forking_resync() {
    let h = Harness::with_transit_delay("promote-pem-forking-resync", 0);
    let alice = h.agent("alice", "127.0.0.1:5806").await;
    let bob = h.agent("bob", "127.0.0.1:5816").await;
    let b2bua = b2bua_pem(&h, "b2bua", "127.0.0.1:5826", 5816).await;

    const FORK_T1: &str = "fork-tag-promoting-1";
    const FORK_T2: &str = "fork-tag-winning-2";

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;

    // 183 + PEM with To-tag FORK_T1 (promote with that SDP).
    uas.respond(183, "Session Progress")
        .with_to_tag(FORK_T1)
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    let ok = call.expect(200).await;
    assert_eq!(ok.body(), EARLY.as_bytes());
    let mut dialog = call.ack().await;

    // Winning fork: 200 OK with To-tag FORK_T2 ≠ FORK_T1, different SDP.
    uas.respond(200, "OK").with_to_tag(FORK_T2).with_sdp(FINAL_DIFF).await;

    // The B2BUA-emitted local ACK toward bob carries the WINNING fork's To-tag.
    let ack = bob.receive("ACK").await;
    assert_eq!(
        ack.request().to().tag(),
        Some(FORK_T2),
        "local ACK re-seeded onto the winning fork tag",
    );

    // Alice receives the resync re-INVITE carrying the winning fork's SDP.
    let mut resync = alice.receive("INVITE").await;
    assert!(
        String::from_utf8_lossy(resync.request().body()).contains("m=audio 30000"),
        "resync re-INVITE carries the winning fork SDP",
    );
    resync.respond(200, "OK").with_sdp(OFFER).await;
    alice.receive("ACK").await;

    hangup(&mut dialog, &bob).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

#[tokio::test]
async fn in_dialog_rejection() {
    use sip_message::generators::InDialogMethod;

    let h = Harness::with_transit_delay("promote-pem-in-dialog-rejection", 0);
    let alice = h.agent("alice", "127.0.0.1:5807").await;
    let bob = h.agent("bob", "127.0.0.1:5817").await;
    let b2bua = b2bua_pem(&h, "b2bua", "127.0.0.1:5827", 5817).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;

    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let mut dialog = call.ack().await;

    // While the window is open, alice's in-dialog requests are refused; a
    // bodyless UPDATE offers nothing and crosses no request of the stack's on
    // her dialog, so it is answered 200 (RFC 3311 §5.2, RFC 3261 §21.4.27).
    let mut update = dialog.request(InDialogMethod::Update, None).await;
    update.expect(200).await;

    let mut info = dialog.request(InDialogMethod::Info, None).await;
    info.expect(488).await;

    // Now bob answers; SDP unchanged → no resync, window closes.
    uas.respond(200, "OK").with_sdp(EARLY).await;
    bob.receive("ACK").await;

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

/// alice re-INVITEs before ACKing the promoted 200: her INVITE's 2xx is
/// un-ACKed, so the window's refusal is the 491 with the configured
/// `Retry-After`, not a plain 491.
#[tokio::test]
async fn a_reinvite_before_the_promoted_200_is_acked_carries_the_configured_retry_after() {
    use b2bua::config::RetryAfterRange;
    use b2bua_harness::stated_by_response;
    use scenario_harness::WaiverScope;
    use sip_message::generators::InDialogMethod;

    let h = Harness::with_transit_delay("promote-pem-reinvite-before-ack", 0);
    h.waive(
        WaiverScope::rule(
            "no-re-invite-while-invite-in-progress",
            "alice deliberately re-INVITEs before ACKing the promoted 200",
        )
        .on_party("alice"),
    );
    let alice = h.agent("alice", "127.0.0.1:5844").await;
    let bob = h.agent("bob", "127.0.0.1:5845").await;
    let b2bua =
        B2buaSut::route_all_to_with_18x("127.0.0.1", 5845, RelayFirst18xStrategy::PromotePemTo200)
            .tune(|c| c.glare_retry_after = Some(RetryAfterRange { min_sec: 2, max_sec: 2 }))
            .start(&h, "b2bua", "127.0.0.1:5846")
            .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;

    let mut early = call.send_request(InDialogMethod::Invite).with_sdp(OFFER).send().await;
    let refused = early.expect(491).await;
    assert_eq!(stated_by_response(&refused, "Retry-After").as_deref(), Some("2"));

    let mut dialog = call.ack().await;
    uas.respond(200, "OK").with_sdp(EARLY).await;
    bob.receive("ACK").await;
    hangup(&mut dialog, &bob).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

/// alice offers in an early UPDATE after a reliable answer, relayed to bob and
/// unanswered; bob's 183 + P-Early-Media promotes the call; alice sends a
/// second UPDATE (`second`, an offer or bodyless). Her first is still pending,
/// so the window's refusal is RFC 3311 §5.2's 500, not a plain 491.
async fn second_update_in_the_window_over_a_pending_one(
    name: &str,
    ports: (&str, u16, &str),
    second: Option<&str>,
) {
    use b2bua_harness::stated_by_response;
    use sip_message::generators::InDialogMethod;

    const REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
    const REANSWER: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
    let (alice_addr, bob_port, b2bua_addr) = ports;
    let h = Harness::with_transit_delay(name, 0);
    let alice = h.agent("alice", alice_addr).await;
    let bob = h.agent("bob", &format!("127.0.0.1:{bob_port}")).await;
    let b2bua = b2bua_pem(&h, "b2bua", b2bua_addr, bob_port).await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    // A reliable 180 answers alice's offer; she PRACKs it.
    uas.respond(180, "Ringing").reliable(1).with_sdp(EARLY).await;
    let ringing = call.expect(180).await;
    let a_tag = ringing.to().tag().expect("an early dialog").to_string();
    let rseq = stated_by_response(&ringing, "RSeq").expect("a reliable 180");
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&a_tag)
        .with_rack(&format!("{rseq} {} INVITE", Party::Caller.first_cseq()))
        .send()
        .await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    // alice's early UPDATE offer reaches bob, who holds his answer.
    let mut u1 = call
        .send_request(InDialogMethod::Update)
        .with_to_tag(&a_tag)
        .with_sdp(REOFFER)
        .send()
        .await;
    let mut bob_u1 = bob.receive("UPDATE").await;

    // bob's 183 + P-Early-Media promotes the call.
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let mut dialog = call.ack().await;

    let mut u2 = match second {
        Some(sdp) => dialog.request(InDialogMethod::Update, Some(sdp)).await,
        None => dialog.request(InDialogMethod::Update, None).await,
    };
    let refused = u2.expect(500).await;
    let secs: u32 = stated_by_response(&refused, "Retry-After")
        .expect("the 500 carries a Retry-After")
        .parse()
        .expect("delta-seconds");
    assert!(secs <= 10, "{secs}");

    bob_u1.respond(200, "OK").with_sdp(REANSWER).await;
    u1.expect(200).await;
    // The final states bob's session as the UPDATE left it (RFC 3264 §8).
    uas.respond(200, "OK").with_sdp(REANSWER).await;
    bob.receive("ACK").await;
    hangup(&mut dialog, &bob).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

#[tokio::test]
async fn a_second_update_offer_in_the_window_over_a_pending_one_is_refused_500() {
    const REOFFER2: &str = "v=0\r\no=alice 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
    second_update_in_the_window_over_a_pending_one(
        "promote-pem-second-update-offer",
        ("127.0.0.1:5834", 5835, "127.0.0.1:5836"),
        Some(REOFFER2),
    )
    .await;
}

#[tokio::test]
async fn a_bodyless_update_in_the_window_over_a_pending_one_is_refused_500() {
    second_update_in_the_window_over_a_pending_one(
        "promote-pem-second-update-bodyless",
        ("127.0.0.1:5809", 5819, "127.0.0.1:5829"),
        None,
    )
    .await;
}

/// Bob's 200 reaches the B2BUA before alice ACKs the promoted 200: her INVITE
/// transaction is still in progress on her dialog, so the resync re-INVITE may
/// not leave yet (RFC 3261 §14.1). Bob is ACKed at once; the resync leaves on
/// her ACK.
#[tokio::test(start_paused = true)]
async fn the_resync_waits_for_the_callers_ack_of_the_promoted_200() {
    let h = Harness::with_transit_delay("promote-pem-resync-waits-for-the-ack", 0);
    let alice = h.agent("alice", "127.0.0.1:5864").await;
    let bob = h.agent("bob", "127.0.0.1:5865").await;
    let b2bua = b2bua_pem(&h, "b2bua", "127.0.0.1:5866", 5865).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;

    uas.respond(200, "OK").with_sdp(FINAL_DIFF).await;
    bob.receive("ACK").await;
    h.advance(std::time::Duration::from_millis(100)).await;
    assert!(
        alice.try_receive_tolerating("INVITE", &[]).await.is_none(),
        "no resync before her ACK"
    );

    let mut dialog = call.ack().await;
    let mut resync = alice.receive("INVITE").await;
    assert!(
        String::from_utf8_lossy(resync.request().body()).contains("m=audio 30000"),
        "the resync re-INVITE carries bob's final SDP",
    );
    resync.respond(200, "OK").with_sdp(OFFER).await;
    alice.receive("ACK").await;

    hangup(&mut dialog, &bob).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

/// A's ACK of a refusal of her re-INVITE is hers to a final ≥300, not to the
/// promoted 200: the promotion's rule absorbing her ACK of that 200 takes it
/// once, and her ACK of the refusal (RFC 3261 §17.1.1.3) adds no CDR line.
#[tokio::test]
async fn her_ack_of_a_refused_reinvite_adds_no_absorbed_ack_line() {
    use sip_message::generators::InDialogMethod;

    let h = Harness::with_transit_delay("promote-pem-refused-reinvite-ack", 0);
    let alice = h.agent("alice", "127.0.0.1:6871").await;
    let bob = h.agent("bob", "127.0.0.1:6872").await;
    let b2bua =
        B2buaSut::route_all_to_with_18x("127.0.0.1", 6872, RelayFirst18xStrategy::PromotePemTo200)
            .keep_terminated_calls()
            .start(&h, "b2bua", "127.0.0.1:6873")
            .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(EARLY)
        .await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    let mut reinvite = dialog.request(InDialogMethod::Invite, Some(OFFER)).await;
    reinvite.expect(491).await;
    uas.respond(200, "OK").with_sdp(EARLY).await;
    bob.receive("ACK").await;
    hangup(&mut dialog, &bob).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let calls = b2bua.terminated_calls();
    let absorbed = calls[0]
        .cdr_events
        .iter()
        .filter(|e| e.reason.as_deref() == Some("promote-pem-to-200:ack-absorbed"))
        .count();
    assert_eq!(absorbed, 1, "one ack-absorbed line, for her ACK of the promoted 200");
    let _ = h.finish().await;
}
