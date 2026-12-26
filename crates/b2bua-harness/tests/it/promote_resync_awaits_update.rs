//! The resync of an early-media promotion while an UPDATE offer relayed to the
//! caller A has no final (RFC 3311 §5.2). B's INVITE forks (RFC 3261 §12.1.2):
//! the first fork's reliable 183 is promoted to A's 200 and PRACKed, that fork
//! offers in an UPDATE, then the second fork answers with a session of its own.
//! The re-INVITE offering it to A waits for her final to the UPDATE offer (RFC
//! 3264 §4), and for her ACK of the promoted 200 where that is due as well (RFC
//! 3261 §14.1): it leaves in the turn of the later of the two.

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::callflow::hangup;
use scenario_harness::{Agent, ClientInvite, Dialog, Harness, InDialogTxn, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::common::sdp::apart_from_origin;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
/// The first fork's answer in its 183, promoted, then its offer in the UPDATE.
const FIRST_EARLY: &str = "v=0\r\no=first 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
const FIRST_SECOND: &str = "v=0\r\no=first 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
/// The second fork's answer in its 200, which the resync offers A.
const SECOND_FINAL: &str = "v=0\r\no=second 5 1 IN IP4 192.0.2.21\r\ns=-\r\nc=IN IP4 192.0.2.21\r\nt=0 0\r\nm=audio 21000 RTP/AVP 8\r\n";
/// A's answers to the UPDATE offer and to the resync.
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
const ALICE_THIRD: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";

const FIRST: &str = "fork-first";
const SECOND: &str = "fork-second";

/// Past every round trip on the harness's 1 ms hops, short of the first repeat
/// of an UPDATE or of a 2xx (T1).
const SETTLED: Duration = Duration::from_millis(50);

/// The parties once the second fork answered, the first's UPDATE offer at A.
struct Resynced {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    /// A's INVITE, answered by the promoted 200.
    call: ClientInvite,
    /// Her dialog, once she ACKed that 200.
    dialog: Option<Dialog>,
    /// The UPDATE at the first fork, and at A.
    asked: InDialogTxn,
    held: ServerTxn,
}

impl Resynced {
    /// A ACKs the promoted 200 at once where `she_acks`. Nothing leaves toward
    /// her as the second fork answers.
    async fn due(name: &str, she_acks: bool) -> Resynced {
        let h = Harness::with_transit_delay(name, 1);
        let alice = h.agent_auto("alice").await;
        let bob = h.agent_auto("bob").await;
        let (host, port) = (bob.addr().ip().to_string(), bob.addr().port());
        let strategy = RelayFirst18xStrategy::PromotePemTo200;
        let b2bua = B2buaSut::route_all_to_with_18x(&host, port, strategy)
            .tune(|c| c.keepalive_interval_sec = 3_600)
            .start(&h, "b2bua", &h.next_addr().to_string())
            .await;

        let invite = alice.invite(&bob).with_sdp(OFFER).with_header("Supported", "100rel");
        let mut call = invite.through(b2bua.addr).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(183, "Session Progress")
            .with_to_tag(FIRST)
            .with_header("P-Early-Media", "sendrecv")
            .with_sdp(FIRST_EARLY)
            .reliable(1)
            .await;
        call.expect(200).await;
        let mut dialog = None;
        if she_acks {
            dialog = Some(call.ack().await);
        }
        bob.receive("PRACK").await.respond(200, "OK").await;
        uas.adopt_to_tag(FIRST);
        let asked = uas.dialog().request(InDialogMethod::Update, Some(FIRST_SECOND)).await;
        let held = alice.receive("UPDATE").await;

        uas.adopt_to_tag(SECOND);
        uas.respond(200, "OK").with_sdp(SECOND_FINAL).await;
        bob.receive("ACK").await;
        let t = Resynced { h, b2bua, alice, bob, call, dialog, asked, held };
        t.still_waits("her final to the UPDATE offer").await;
        t
    }

    /// No INVITE left toward A while `awaited` is due.
    async fn still_waits(&self, awaited: &str) {
        self.h.advance(SETTLED).await;
        let left = self.invites_to_alice();
        assert!(left.is_empty(), "the resync waits for {awaited}: {left:?}");
    }

    /// When each INVITE the stack sent A left.
    fn invites_to_alice(&self) -> Vec<u64> {
        let (stack, alice): (SocketAddr, SocketAddr) = (self.b2bua.addr, self.alice.addr());
        let wire = self.h.wire_entries();
        let sent = wire.iter().filter(|e| e.from == stack && e.to == alice);
        sent.filter(|e| e.raw.starts_with(b"INVITE ")).map(|e| e.sent_ms).collect()
    }

    /// A answers the UPDATE offer, and the first fork hears it.
    async fn she_answers(&mut self) {
        self.held.respond(200, "OK").with_sdp(ALICE_SECOND).await;
        self.asked.expect(200).await;
    }

    /// The resync left as the stack took A's last message whose start line
    /// begins `start`: it offers the second fork's session, she answers it, and
    /// they talk until she hangs up.
    async fn completes_on(mut self, start: &str) {
        self.h.advance(SETTLED).await;
        let wire = self.h.wire_entries();
        let hers = wire.iter().filter(|e| e.from == self.alice.addr());
        let last = hers.filter(|e| e.raw.starts_with(start.as_bytes())).next_back();
        let taken = last.and_then(|e| e.received_ms);
        assert!(taken.is_some(), "the stack took {start:?}");
        assert_eq!(self.invites_to_alice().first().copied(), taken, "in the turn of {start:?}");

        let mut resync = self.alice.receive("INVITE").await;
        assert_eq!(
            apart_from_origin(&String::from_utf8_lossy(resync.request().body())),
            apart_from_origin(SECOND_FINAL),
            "the resync offers the second fork's session",
        );
        resync.respond(200, "OK").with_sdp(ALICE_THIRD).await;
        self.alice.receive("ACK").await;
        hangup(self.dialog.as_mut().expect("she ACKed her 200"), &self.bob).await;
        assert!(self.b2bua.take_model_violations().is_empty(), "no re-INVITE was refused");
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

/// A ACKed the promoted 200: her final to the UPDATE offer releases the resync.
#[tokio::test(start_paused = true)]
async fn the_resync_leaves_with_the_callers_final_to_the_update() {
    let mut t = Resynced::due("promote-resync-awaits-update", true).await;
    t.she_answers().await;
    t.completes_on("SIP/2.0 200 ").await;
}

/// Her ACK comes first: the UPDATE offer still open holds the resync.
#[tokio::test(start_paused = true)]
async fn the_ack_releases_no_resync_while_the_update_is_open() {
    let mut t = Resynced::due("promote-resync-ack-then-update-final", false).await;
    t.dialog = Some(t.call.ack().await);
    t.still_waits("her final to the UPDATE offer").await;
    t.she_answers().await;
    t.completes_on("SIP/2.0 200 ").await;
}

/// Her final to the UPDATE comes first: the ACK still due holds the resync.
#[tokio::test(start_paused = true)]
async fn the_update_final_releases_no_resync_while_the_ack_is_due() {
    let mut t = Resynced::due("promote-resync-update-final-then-ack", false).await;
    t.she_answers().await;
    t.still_waits("her ACK of the promoted 200").await;
    t.dialog = Some(t.call.ack().await);
    t.completes_on("ACK ").await;
}
