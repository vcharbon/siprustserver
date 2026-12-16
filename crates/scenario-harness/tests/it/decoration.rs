//! A decorated UA: every message it sends on a dialog carries its extension
//! headers in its odd header block, and the call completes with an RFC audit
//! that charges nothing.

use scenario_harness::decoration::Decoration;
use scenario_harness::head_quirks::HeadQuirks;
use scenario_harness::Harness;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 49180 RTP/AVP 0\r\n";

fn decoration(name: &str) -> Decoration {
    Decoration {
        headers: vec![(name.into(), "a; b=c, \"d\" 😀".into())],
        quirks: HeadQuirks::from_bits(u16::MAX),
        reason: Some(String::new()),
    }
}

#[tokio::test(start_paused = true)]
async fn a_decorated_dialog_carries_its_headers_both_ways_and_completes() {
    let h = Harness::new("decoration-dialog").describe(
        "Both parties add an extension header and an odd header block to every \
         in-dialog request and response; the initial INVITE stays as built",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    alice.decorate(decoration("X-Fz-Alice"));
    bob.decorate(decoration("X-Fz-Bob"));

    let mut call = alice.invite(&bob).with_sdp(OFFER).send().await;
    let mut uas = bob.receive("INVITE").await;
    let invite = String::from_utf8_lossy(uas.request().image()).into_owned();
    assert!(!invite.contains("X-Fz-Alice"), "the initial INVITE stays as built:\n{invite}");

    uas.respond(200, "OK").with_sdp(ANSWER).send().await;
    let ok = call.expect(200).await;
    let ok = String::from_utf8_lossy(ok.image()).into_owned();
    assert!(ok.starts_with("SIP/2.0 200 \r\n"), "bob's 200 has an empty reason:\n{ok}");
    assert!(ok.contains("X-Fz-Bob \t:a; b"), "bob's 200 is decorated:\n{ok}");
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    let mut uas_bye = bob.receive("BYE").await;
    let sent = String::from_utf8_lossy(uas_bye.request().image()).into_owned();
    assert!(sent.contains("X-Fz-Alice \t:a; b"), "alice's BYE is decorated:\n{sent}");
    uas_bye.respond(200, "OK").send().await;
    bye.expect(200).await;

    h.finish().await;
}
