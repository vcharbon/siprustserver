//! **The ACK of a refused re-INVITE takes the path of that INVITE, whichever
//! worker sends it** (RFC 3261 §17.1.1.2, §17.1.1.3). The re-INVITE leaves on
//! its dialog's route set, both routes the front proxy recorded. Its target
//! refuses it and misses the ACK, lost on its way to him or with the worker.
//! The worker is lost. The one that serves the call next ACKs the next copy of
//! his final on the same Request-URI and Route, to the same next hop; an ACK a
//! restarted worker sends again is the message it sent first. The call's
//! decision states a header on every message: the re-INVITE carries it and no
//! ACK of its refusal does, whichever worker and layer sends it.
//!
//! ```text
//!   alice ──re-INVITE──▶ b1 ──re-INVITE, Route: P;outbound, P──▶ P ──▶ bob
//!                        b1 ◀──488──────────────────────────────────── bob
//!                        b1 ──ACK, Route: P;outbound, P──▶ P ──▶ ✗
//!                         ✗ b1 is lost
//!   b1 restarted, or b2 ◀──488 (Timer G)────────────────────────────── bob
//!                        ──ACK, Route: P;outbound, P──▶ P ──▶ bob
//! ```
//!
//! The timing axes: the loss 500 ms after the refusal, its record replicated,
//! or as the backup applied it and before the ACK left; the next copy of the
//! final T1 after the call is served again. No verdict depends on in-order
//! draining. The run's audit judges no worker, so a call one worker serves
//! alone, its restart included, is held to the full suite as well.

use b2bua::decision::HeaderUpdate;
use call::features::StatedHeaders;
use scenario_harness::rfc_timers::T1;
use sip_message::header::HeaderName;
use sip_message::SipRequest;

use super::*;

/// Which party refuses the other's re-INVITE.
#[derive(Clone, Copy)]
enum Refuser {
    Bob,
    Alice,
}

/// Where the ACK he misses is lost.
#[derive(Clone, Copy, PartialEq)]
enum Missed {
    /// Past the front proxy, on its way to him.
    OnItsWay,
    /// With the worker, before it left.
    WithTheWorker,
}

/// The header the decision states on every message.
const STATED: &str = "X-Stated";

/// Every call to bob, [`STATED`] on every message of it.
fn stating() -> Arc<dyn CallDecisionEngine> {
    let engine = ScriptedDecisionEngine::builder().fallback(|_req| {
        let mut stated = StatedHeaders::default();
        stated.every_message.insert(STATED.into(), HeaderUpdate::line("s"));
        let mut route = route_to_processing_refer("127.0.0.1", 5070);
        route.features.stated_headers = Some(stated);
        NewCallResponse::Route(route)
    });
    Arc::new(engine.build())
}

/// Whether `request` carries [`STATED`].
fn states(request: &SipRequest) -> bool {
    request.raw(HeaderName::from(STATED)).next().is_some()
}

/// The Request-URI, the Route rows and the next hop `sent` left with.
fn path(sent: &(SipRequest, std::net::SocketAddr)) -> (String, Vec<String>, String) {
    let (request, to) = sent;
    let routes = request.raw(HeaderName::Route).map(str::to_string).collect();
    (request.request_uri().text().into_owned(), routes, to.to_string())
}

impl Scene {
    /// The requests of `method` the workers sent for the INVITE `held` answers,
    /// each with the address it went to.
    fn workers_sent(
        &self,
        method: Method,
        held: &ServerTxn,
    ) -> Vec<(SipRequest, std::net::SocketAddr)> {
        let invite = held.request();
        let workers = [self.b1.sip_addr(), self.b2.sip_addr()];
        let parser = CustomParser::new();
        let entries = self.fh.sip_entries();
        let from_workers = entries.iter().filter(|e| workers.contains(&e.from));
        from_workers
            .filter_map(|e| match parser.parse(&e.raw) {
                Ok(SipMessage::Request(r)) => Some((r, e.to)),
                _ => None,
            })
            .filter(|(r, _)| {
                *r.method() == method
                    && r.call_id() == invite.call_id()
                    && r.cseq().seq() == invite.cseq().seq()
            })
            .collect()
    }

    /// Every ACK the workers sent for `held` took the path of its INVITE, which
    /// states both routes the front proxy recorded, and leaves out the header
    /// the INVITE carries for the decision; there are `acks` of them.
    fn acks_took_the_invites_path(&self, held: &ServerTxn, acks: usize) {
        let invites = self.workers_sent(Method::Invite, held);
        let sent = invites.first().expect("a worker sent the re-INVITE");
        assert!(states(&sent.0), "the re-INVITE carries the stated header");
        let invite = path(sent);
        assert_eq!(invite.1.len(), 2, "the re-INVITE states the proxy's two routes: {invite:?}");
        let sent = self.workers_sent(Method::Ack, held);
        assert_eq!(sent.len(), acks, "the ACKs the workers sent");
        for ack in &sent {
            assert_eq!(path(ack), invite, "an ACK takes the path of its INVITE");
            assert!(!states(&ack.0), "the ACK of a refusal carries no stated header");
        }
    }
}

/// `refuser` refuses the other party's re-INVITE 488 and misses its ACK where
/// `missed` says, and `next` serves the call after the loss: his next copy
/// draws the one ACK that reaches him, on the path of the re-INVITE.
async fn refused(name: &str, refuser: Refuser, missed: Missed, next: Next) {
    let mut s = Scene::answered_deciding(name, no_service, stating()).await;
    let (sender, offer, target, label) = match refuser {
        Refuser::Bob => (&mut s.alice_dialog, REOFFER, s.bob.clone(), "bob"),
        Refuser::Alice => (&mut s.bob_dialog, BOB_SECOND, s.alice.clone(), "alice"),
    };
    let mut round = sender.reinvite(Some(offer)).await;
    let mut held = target.receive("INVITE").await;
    let cseq = held.request().cseq().seq();
    match missed {
        Missed::OnItsWay => {
            s.fh.cut_signalling_inbound(label, target.addr(), &[]);
            held.respond(488, "Not Acceptable Here").await;
            round.expect(488).await;
            s.fh.advance(SETTLED).await;
            s.fh.restore_signalling(label, target.addr());
            s.acks_took_the_invites_path(&held, 1);
            s.through_the_loss(next).await;
        }
        Missed::WithTheWorker => {
            s.fh.advance(REPLICATE).await;
            let turn = s.fh.turn_points().turns(&s.call_ref).len() + 1;
            let applied = s.fh.turn_points().arm(TurnAt { turn, point: TurnPoint::Applied });
            held.respond(488, "Not Acceptable Here").await;
            let reached = applied.await.expect("the backup applies the refusal");
            s.worker_lost();
            reached.release();
            s.served_again(next).await;
        }
    }
    let before = s.workers_sent(Method::Ack, &held).len();
    s.fh.advance(T1).await;
    assert!(target.repeat_unacked_finals().await, "he awaits his ACK");
    s.fh.advance(SETTLED).await;
    if missed == Missed::WithTheWorker {
        round.expect(488).await;
    }
    assert_eq!(s.reached(&target, "ACK ", cseq), 1 + before, "his copy draws one ACK");
    target.sight_queued().await;
    assert!(!target.repeat_unacked_finals().await, "he awaits no ACK");

    scenario_harness::callflow::hangup(&mut s.alice_dialog, &s.bob).await;
    if next == Next::Restarted {
        s.fh.assert_full_rfc_clean(name);
    }
    s.acks_took_the_invites_path(&held, 1 + before);
    s.ends(name, &[]).await;
}

#[tokio::test(start_paused = true)]
async fn a_restarted_worker_acks_a_copy_on_the_route_of_its_reinvite() {
    refused("ack-route-restart", Refuser::Bob, Missed::OnItsWay, Next::Restarted).await;
}

#[tokio::test(start_paused = true)]
async fn a_restarted_worker_first_acks_on_the_route_of_its_reinvite() {
    refused("ack-route-restart-first", Refuser::Bob, Missed::WithTheWorker, Next::Restarted).await;
}

#[tokio::test(start_paused = true)]
async fn the_backup_acks_a_copy_on_the_route_of_the_reinvite() {
    refused("ack-route-backup", Refuser::Bob, Missed::OnItsWay, Next::Backup).await;
}

#[tokio::test(start_paused = true)]
async fn the_backup_first_acks_on_the_route_of_the_reinvite() {
    refused("ack-route-backup-first", Refuser::Bob, Missed::WithTheWorker, Next::Backup).await;
}

#[tokio::test(start_paused = true)]
async fn the_backup_a_copy_brings_the_call_to_acks_on_the_route_of_the_reinvite() {
    let next = Next::BackupOnAMessage;
    refused("ack-route-reactive", Refuser::Bob, Missed::OnItsWay, next).await;
}

#[tokio::test(start_paused = true)]
async fn a_restarted_worker_acks_the_caller_on_the_route_of_her_reinvite() {
    let name = "ack-route-caller-restart";
    refused(name, Refuser::Alice, Missed::OnItsWay, Next::Restarted).await;
}

#[tokio::test(start_paused = true)]
async fn the_backup_acks_the_caller_on_the_route_of_her_reinvite() {
    let name = "ack-route-caller-backup";
    refused(name, Refuser::Alice, Missed::OnItsWay, Next::Backup).await;
}
