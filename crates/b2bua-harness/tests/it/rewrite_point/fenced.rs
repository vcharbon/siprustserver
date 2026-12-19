//! The notes of a turn's messages reach the sink as the messages leave: a
//! turn fenced off as stuck after its write sends nothing, and notes nothing.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::rewrite::{Noted, Outbound, Rewrite};
use b2bua::turn_probe::{Hold, TurnMark, TurnPoint, TurnProbe};
use b2bua::{StuckDischarge, TurnProbes};
use b2bua_harness::{B2buaScene, B2buaSut};
use tokio::sync::{oneshot, Notify};

/// The note every message is handed with.
const HANDED: &str = "handed";

/// [`super::marking`], noting [`HANDED`] on each message.
fn noting(out: &Outbound<'_>) -> Rewrite {
    Rewrite { notes: vec![HANDED], ..super::marking(out) }
}

/// How long the host gives the discharge.
const DISCHARGE_WITHIN: Duration = Duration::from_secs(1);

/// Past RFC 3261 Timer F (64·T1): a BYE no final answered ends its dialog
/// at its client transaction's timeout (§12.2.1.2).
const TIMER_F: Duration = Duration::from_secs(33);

/// Holds the first turn that logs its write once armed, handing the test the
/// task it runs on and its call, until released.
struct HeldOnceLogged {
    armed: AtomicBool,
    reached: Mutex<Option<oneshot::Sender<(tokio::task::Id, String)>>>,
    release: Arc<Notify>,
}

impl TurnProbe for HeldOnceLogged {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        if mark.point != TurnPoint::Logged || !self.armed.swap(false, Ordering::SeqCst) {
            return None;
        }
        let task = tokio::task::try_id()?;
        let reached = self.reached.lock().unwrap().take()?;
        let _ = reached.send((task, mark.call_ref.to_string()));
        let release = self.release.clone();
        Some(Box::pin(async move { release.notified().await }))
    }
}

/// The caller's BYE turn logs its write and is read stuck there: the host
/// discharges the call, fencing the turn off, and the turn, let go, sends
/// neither the BYE toward the callee nor the `200` toward the caller, and
/// notes neither. The caller's BYE ends her dialog at its timeout; the
/// callee's meets a call this node no longer holds and is answered `481`
/// (RFC 3261 §12.2.2).
#[tokio::test(start_paused = true)]
async fn a_turn_fenced_off_after_its_write_notes_nothing() {
    let noted: Arc<Mutex<Vec<Noted>>> = Arc::default();
    let sink = noted.clone();
    let (sender, reached) = oneshot::channel();
    let probe = Arc::new(HeldOnceLogged {
        armed: AtomicBool::new(false),
        reached: Mutex::new(Some(sender)),
        release: Arc::new(Notify::new()),
    });
    let given = probe.clone();
    let s = B2buaScene::with_b2bua("rewrite-point-fenced", move |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob)
            .turn_probe(TurnProbes::new(given))
            .rewrite_notes(Arc::new(move |n| sink.lock().unwrap().push(n)))
            .tune(|c| c.outbound_rewrite = Some(noting))
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(super::OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(super::ANSWER).await;
    call.expect(200).await;
    let mut alice = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob = uas.dialog();
    let before = noted.lock().unwrap().len();

    probe.armed.store(true, Ordering::SeqCst);
    let bye = alice.bye().await;
    let (task, call_ref) = reached.await.expect("the BYE's turn logged its write");
    let discharge = s.b2bua.core().discharge_stuck(&call_ref, task, DISCHARGE_WITHIN).await;
    assert_ne!(discharge, StuckDischarge::TurnOver, "the turn was fenced off where it stood");
    probe.release.notify_one();
    s.h.advance(TIMER_F).await;
    s.alice.drain().await;
    assert_eq!(s.alice.drain_tu().await, 0, "her BYE drew nothing: it ends her dialog");
    drop(bye);
    bob.bye().await.expect(481).await;
    assert_eq!(noted.lock().unwrap().len(), before, "the fenced turn noted nothing");
    s.finish().await;
}
