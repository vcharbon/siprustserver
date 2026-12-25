//! The streams of an offer this stack makes itself, in a transfer's a-realign
//! re-INVITE (RFC 3725 §4.1), refused for now and sent again (RFC 3261
//! §14.1): they are the transferee's session's once she answers (RFC 3264
//! §8).

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Agent, Dialog, Harness, WaiverScope};
use sip_message::generators::InDialogMethod;

use crate::common::reinvite_retry::{request_pending, retry_of};

const ALICE_PORT: u16 = 7741;
const BOB_PORT: u16 = 7742;
const B2BUA_PORT: u16 = 7743;
const CHARLIE_PORT: u16 = 7744;

/// A description of `user`, the `version`th of its session, with `media` its
/// media sections.
fn described(user: &str, version: u64, media: &[String]) -> String {
    format!(
        "v=0\r\no={user} 1 {version} IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n{}",
        media.concat()
    )
}

fn audio(port: u16) -> String {
    format!("m=audio {port} RTP/AVP 8\r\n")
}

fn video(port: u16) -> String {
    format!("m=video {port} RTP/AVP 96\r\n")
}

/// The media sections of `body`, in order.
fn media_of(body: &[u8]) -> Vec<String> {
    let body = String::from_utf8_lossy(body);
    body.split_inclusive("\r\n").filter(|l| l.starts_with("m=")).map(str::to_string).collect()
}

/// A's call transferred by B to C.
struct Transferred {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    charlie: Agent,
    alice_dialog: Dialog,
    charlie_dialog: Dialog,
}

impl Transferred {
    /// A and B talk on audio alone; B REFERs A to C, whose realign offer adds
    /// a video. The a-realign re-INVITE carries both to A, who refuses it 491
    /// and answers it once it came again; the ACK to C carries her answer and
    /// B is released.
    async fn new(name: &str) -> Self {
        let h = Harness::with_transit_delay(name, 1);
        let alice = h.agent("alice", &format!("127.0.0.1:{ALICE_PORT}")).await;
        let bob = h.agent("bob", &format!("127.0.0.1:{BOB_PORT}")).await;
        let charlie = h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await;
        let charlie = charlie.transfer_target();
        let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", BOB_PORT)
            .start(&h, "b2bua", &format!("127.0.0.1:{B2BUA_PORT}"))
            .await;

        let invite = alice.invite(&bob).with_sdp(&described("alice", 1, &[audio(10000)]));
        let mut call = invite.through(b2bua.addr).send().await;
        let mut bob_uas = bob.receive("INVITE").await;
        bob_uas.respond(200, "OK").with_sdp(&described("bob", 1, &[audio(20000)])).await;
        call.expect(200).await;
        let alice_dialog = call.ack().await;
        bob.receive("ACK").await;

        let x_api_call = format!(
            r#"{{"refer_key":"refer-allow-c","destination":{{"host":"127.0.0.1","port":{CHARLIE_PORT}}}}}"#
        );
        let mut bob_dialog = bob_uas.dialog();
        let mut refer = bob_dialog
            .send_request(InDialogMethod::Refer)
            .with_header("Refer-To", &format!("<sip:charlie@127.0.0.1:{CHARLIE_PORT}>"))
            .with_header("X-Api-Call", &x_api_call)
            .send()
            .await;
        refer.expect(202).await;
        bob.receive("NOTIFY").await.respond(200, "OK").await;
        let mut charlie_uas = charlie.receive("INVITE").await;
        charlie_uas.respond(200, "OK").with_sdp(&described("charlie", 1, &[audio(30000)])).await;
        charlie.receive("ACK").await;
        bob.receive("NOTIFY").await.respond(200, "OK").await;

        let mut c_realign = charlie.receive("INVITE").await;
        let offer = described("charlie", 2, &[audio(30002), video(30004)]);
        c_realign.respond(200, "OK").with_sdp(&offer).await;
        let mut refused = alice.receive("INVITE").await;
        request_pending(&mut refused, &alice).await;
        let mut a_realign = retry_of(&refused, &alice).await;
        a_realign
            .respond(200, "OK")
            .with_sdp(&described("alice", 2, &[audio(10002), video(10004)]))
            .await;
        alice.receive("ACK").await;
        charlie.receive("ACK").await;
        bob.receive("BYE").await.respond(200, "OK").await;
        let charlie_dialog = charlie_uas.dialog();
        Self { h, b2bua, alice, charlie, alice_dialog, charlie_dialog }
    }

    async fn finish(mut self) {
        let mut bye = self.alice_dialog.bye().await;
        self.charlie.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        self.h.finish().await;
    }
}

/// The realign adds a video to an audio call; A refuses it 491 and accepts
/// it once it leaves again as it was: the video is a stream of her session.
/// C's next offer drops it (RFC 3264 §8 forbids it): A receives it at port 0.
#[tokio::test(start_paused = true)]
async fn a_stream_of_an_own_offer_accepted_on_its_retry_stays() {
    let mut t = Transferred::new("own-offer-streams-retried").await;
    t.h.waive(
        WaiverScope::rule(
            "re-offer-m-line-count-monotonic",
            "charlie drops a slot on purpose: what alice receives is what this test asserts",
        )
        .on_party("charlie"),
    );
    let shorter = described("charlie", 3, &[audio(30006)]);
    let mut reinvite = t.charlie_dialog.request(InDialogMethod::Invite, Some(&shorter)).await;
    let mut at_alice = t.alice.receive("INVITE").await;
    assert_eq!(
        media_of(at_alice.request().body()),
        [audio(30006), video(0)],
        "the video A holds, at port 0"
    );
    let answer = described("alice", 3, &[audio(10006), video(0)]);
    at_alice.respond(200, "OK").with_sdp(&answer).await;
    let ok = reinvite.expect(200).await;
    assert_eq!(media_of(ok.body()), [audio(10006)], "C's one m-line");
    t.charlie_dialog.ack(None).await;
    t.alice.receive("ACK").await;
    t.finish().await;
}
